"""gotator tool — subdomain permutation via gotator + puredns DNS filtering.

Flow:
  1. Collect known subdomains from inputs (phase 0 context via generate_invocations)
  2. Run gotator to generate permutations
  3. Run puredns resolve to filter — keep only permutations that resolve
  4. Emit surviving domains to phase 2 (dnsx)

Runs in parallel with alterx (same phase 1).
gotator uses a different permutation strategy than alterx — running both maximises coverage.
"""

from __future__ import annotations

import asyncio
import logging
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from config import DATA_DIR
from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult

logger = logging.getLogger(__name__)

GOTATOR_BIN   = "gotator"
PUREDNS_BIN   = "puredns"
RESOLVERS     = Path("/opt/resolvers/resolvers.txt")
CONFIG_DIR    = Path(__file__).parent.parent / "config"

GOTATOR_TIMEOUT_S = 180
PUREDNS_TIMEOUT_S = 300

GOTATOR_CUSTOM_PATTERNS = CONFIG_DIR / "gotator-patterns.yaml"


class GotatorTool(BaseTool):
    name: str = "gotator"
    description: str = (
        "Subdomain permutation + DNS validation — "
        "generates mutations with gotator, then filters via puredns to keep only live domains"
    )
    category: ToolCategory = ToolCategory.ACTIVE_RECON
    phase: int = 2
    input_types:  list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.DOMAIN]
    display_columns: list[str] = ["host"]

    lambda_strategy:  str = "single"
    lambda_batch_size: int = 20

    async def generate_invocations(self, target: str, inputs: list, context: dict):
        if not inputs:
            return
        for chunk in self._chunk(inputs, self.lambda_batch_size):
            yield {"items": chunk}

    # ── gotator run ───────────────────────────────────────────────────────────

    async def _run_gotator(self, input_file: str) -> list[str]:
        permutations: list[str] = []
        seen: set[str] = set()

        async def handle_line(line: str) -> None:
            s = line.strip().lower()
            if s and s not in seen:
                seen.add(s)
                permutations.append(s)

        # Base command
        # -prefixes uses gotator's built-in permutation list (required if no -perm file)
        # -adv generates extra permutations from subdomains found in input
        # -mindup reduces duplicates
        # -md extracts parent domains from subdomains
        cmd = [GOTATOR_BIN, "-sub", input_file, "-prefixes", "-adv", "-mindup", "-md", "-silent"]

        # Add custom permutation wordlist if present (merges with -prefixes)
        if GOTATOR_CUSTOM_PATTERNS.exists():
            cmd += ["-perm", str(GOTATOR_CUSTOM_PATTERNS)]

        logger.info("[gotator] running: %s", " ".join(cmd))
        try:
            await asyncio.wait_for(
                self._stream_subprocess(cmd, handle_line),
                timeout=GOTATOR_TIMEOUT_S,
            )
            logger.info("[gotator] raw permutations generated: %d", len(permutations))
        except asyncio.TimeoutError:
            logger.warning("[gotator] timed out after %ds with %d permutations so far",
                           GOTATOR_TIMEOUT_S, len(permutations))
        except FileNotFoundError:
            logger.error("[gotator] binary not found — is gotator installed in the Lambda image?")
        return permutations

    # ── puredns resolve ───────────────────────────────────────────────────────

    async def _run_puredns(self, domains: list[str]) -> set[str]:
        if not domains:
            return set()

        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", dir=DATA_DIR, delete=False, prefix="gotator_puredns_"
        ) as f:
            f.write("\n".join(domains))
            candidates_file = f.name

        resolved: set[str] = set()

        async def handle_resolved(line: str) -> None:
            s = line.strip().lower()
            if s:
                resolved.add(s)

        cmd = [PUREDNS_BIN, "resolve", candidates_file, "-q"]
        if RESOLVERS.exists():
            cmd += ["-r", str(RESOLVERS)]

        try:
            await asyncio.wait_for(
                self._stream_subprocess(cmd, handle_resolved),
                timeout=PUREDNS_TIMEOUT_S,
            )
        except asyncio.TimeoutError:
            pass
        except FileNotFoundError:
            return set(domains)
        except Exception:
            return set(domains)
        finally:
            Path(candidates_file).unlink(missing_ok=True)

        return resolved

    # ── run ───────────────────────────────────────────────────────────────────

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()
        items: list[dict[str, Any]] = []

        # Read inputs from payload (Lambda dispatch) or full context
        payload = context.get("_invocation_payload")
        if payload and "items" in payload:
            input_items = payload["items"]
        else:
            input_items = self.iter_inputs(context)

        # Build known set
        known: set[str] = set()
        for item in input_items:
            if isinstance(item, dict):
                host = item.get("host") or item.get("domain") or item.get("value")
                if host:
                    known.add(host.strip().lower())
        known.add(target)

        if not known:
            return ToolResult(
                tool=self.name, items=[],
                error="No subdomains to permute — run subfinder/crtsh first",
                duration_s=time.monotonic() - start,
            )

        # Write input list for gotator
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", dir=DATA_DIR, delete=False, prefix="gotator_input_"
        ) as f:
            f.write("\n".join(sorted(known)))
            input_file = f.name

        try:
            permutations = await self._run_gotator(input_file)
        finally:
            Path(input_file).unlink(missing_ok=True)

        # Exclude already-known domains
        new_permutations = [p for p in permutations if p not in known]

        logger.info("[gotator] generated %d permutations, %d new after dedup",
                    len(permutations), len(new_permutations))

        if not new_permutations:
            return ToolResult(tool=self.name, items=[], duration_s=time.monotonic() - start)

        # Filter with puredns
        live_domains = await self._run_puredns(new_permutations)

        for subdomain in sorted(live_domains):
            item = {
                "_type":   "domain",
                "host":    subdomain,
                "domain":  subdomain,
                "value":   subdomain,
                "_source": "gotator",
            }
            items.append(item)
            if on_result:
                await on_result(item)

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
        )
