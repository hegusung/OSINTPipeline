"""alterx tool — subdomain permutation + puredns DNS filtering.

Flow:
  1. Collect known subdomains from phase 0 context
  2. Run alterx to generate permutations (~600 per input domain)
  3. Run puredns resolve to filter — keep only permutations that have a DNS A/AAAA record
  4. Emit surviving domains to phase 2 (dnsx) for full record enumeration

This keeps dnsx's workload realistic even with thousands of permutations.
"""

from __future__ import annotations

import asyncio
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from config import DATA_DIR
from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult

ALTERX_BIN  = "alterx"
PUREDNS_BIN = "puredns"
RESOLVERS   = Path("/opt/resolvers/resolvers.txt")
ALTERX_TIMEOUT_S  = 120
PUREDNS_TIMEOUT_S = 300   # puredns can be slow on large lists

CONFIG_DIR = Path(__file__).parent.parent / "config"
ALTERX_CUSTOM_PATTERNS = CONFIG_DIR / "alterx-patterns.yaml"


class AlterxTool(BaseTool):
    name: str = "alterx"
    description: str = (
        "Subdomain permutation + DNS validation — "
        "generates mutations with alterx, then filters via puredns to keep only live domains"
    )
    category: ToolCategory = ToolCategory.ACTIVE_RECON
    requires_ai_filter: bool = False
    dependencies: list[str] = ["subfinder", "crtsh", "amass"]
    input_types: list[DataType]  = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.DOMAIN]
    phase: int = 2
    display_columns: list[str] = ['host']
    # generate_invocations() handles chunking (20 domains per Lambda → ~11k permutations)
    lambda_strategy: str = "single"
    lambda_batch_size: int = 20

    async def generate_invocations(self, target: str, inputs: list, context: dict):
        if not inputs:
            return
        for chunk in self._chunk(inputs, self.lambda_batch_size):
            yield {"items": chunk}

    # ── Helpers ───────────────────────────────────────────────────────────────

    async def _run_alterx(self, input_file: str) -> list[str]:
        """Run alterx and return all generated permutations."""
        permutations: list[str] = []
        seen: set[str] = set()

        async def handle_line(line: str) -> None:
            s = line.strip().lower()
            if s and s not in seen:
                seen.add(s)
                permutations.append(s)

        cmd = [ALTERX_BIN, "-list", input_file, "-silent"]
        try:
            await asyncio.wait_for(
                self._stream_subprocess(cmd, handle_line),
                timeout=ALTERX_TIMEOUT_S,
            )
        except asyncio.TimeoutError:
            pass

        if ALTERX_CUSTOM_PATTERNS.exists():
            cmd = [ALTERX_BIN, "-list", input_file, "-silent", "-enrich", "-p", str(ALTERX_CUSTOM_PATTERNS)]
            try:
                await asyncio.wait_for(
                    self._stream_subprocess(cmd, handle_line),
                    timeout=ALTERX_TIMEOUT_S,
                )
            except asyncio.TimeoutError:
                pass

        return permutations

    async def _run_puredns(self, domains: list[str]) -> set[str]:
        """
        Run puredns resolve on a list of domains.
        Returns the set of domains that have at least one A/AAAA record.
        Falls back to returning all domains if puredns is not available.
        """
        if not domains:
            return set()

        # Write candidate domains to temp file
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", dir=DATA_DIR, delete=False, prefix="puredns_input_"
        ) as f:
            f.write("\n".join(domains))
            candidates_file = f.name

        resolved: set[str] = set()

        async def handle_resolved(line: str) -> None:
            s = line.strip().lower()
            if s:
                resolved.add(s)

        resolvers_arg = str(RESOLVERS) if RESOLVERS.exists() else None
        cmd = [PUREDNS_BIN, "resolve", candidates_file, "-q"]
        if resolvers_arg:
            cmd += ["-r", resolvers_arg]

        try:
            await asyncio.wait_for(
                self._stream_subprocess(cmd, handle_resolved),
                timeout=PUREDNS_TIMEOUT_S,
            )
        except asyncio.TimeoutError:
            pass
        except FileNotFoundError:
            # puredns not available — return all candidates unfiltered
            return set(domains)
        except Exception:
            return set(domains)
        finally:
            Path(candidates_file).unlink(missing_ok=True)

        return resolved

    # ── Main ──────────────────────────────────────────────────────────────────

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()
        items: list[dict[str, Any]] = []

        # Step 1: Collect known subdomains — from payload chunk or full context
        known: set[str] = set()
        payload = context.get("_invocation_payload")
        if payload and "items" in payload:
            for item in payload["items"]:
                if isinstance(item, dict):
                    host = item.get("host") or item.get("domain") or item.get("value")
                    if host:
                        known.add(host.strip().lower())
        else:
            for tool_items in context.values():
                if not isinstance(tool_items, list): continue
                for item in tool_items:
                    if isinstance(item, dict) and item.get("_type") == "domain":
                        host = item.get("host") or item.get("domain") or item.get("value")
                        if host and target in host:
                            known.add(host.strip().lower())
        known.add(target)

        if not known:
            return ToolResult(
                tool=self.name,
                items=[],
                error="No subdomains to permute — run subfinder/crtsh first",
                duration_s=time.monotonic() - start,
            )

        # Step 2: Write input list and run alterx
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", dir=DATA_DIR, delete=False, prefix="alterx_input_"
        ) as f:
            f.write("\n".join(sorted(known)))
            input_file = f.name

        try:
            permutations = await self._run_alterx(input_file)
        finally:
            Path(input_file).unlink(missing_ok=True)

        # Exclude already-known domains — only new permutations
        new_permutations = [p for p in permutations
                            if p not in known
                            and (p.endswith(f".{target}") or p == target)]

        if not new_permutations:
            return ToolResult(tool=self.name, items=[], duration_s=time.monotonic() - start)

        # Step 3: Filter with puredns — keep only domains that resolve
        live_domains = await self._run_puredns(new_permutations)

        # Step 4: Emit surviving domains
        seen: set[str] = set(known)
        for subdomain in sorted(live_domains):
            if subdomain in seen:
                continue
            seen.add(subdomain)
            item = {
                "_type":   "domain",
                "host":    subdomain,
                "domain":  subdomain,
                "value":   subdomain,
                "_source": "alterx",
            }
            items.append(item)
            if on_result:
                await on_result(item)

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
        )

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        results = []
        seen: set[str] = set()
        for line in raw.splitlines():
            s = line.strip().lower()
            if s and s not in seen:
                seen.add(s)
                results.append({"_type": "domain", "host": s, "domain": s, "value": s})
        return results
