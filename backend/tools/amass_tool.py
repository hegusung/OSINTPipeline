"""Amass tool — deep subdomain enumeration in passive mode (active category)."""

from __future__ import annotations

import asyncio
import time
from typing import Any, Optional

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult

AMASS_BIN = "amass"
AMASS_TIMEOUT_S = 240  # 4 minutes hard limit (amass passive needs time)


class AmassTool(BaseTool):
    name: str = "amass"
    description: str = "Deep subdomain enumeration via Amass (passive mode)"
    category: ToolCategory = ToolCategory.ACTIVE_RECON
    requires_ai_filter: bool = False
    dependencies: list[str] = []
    input_types: list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.DOMAIN]
    phase: int = 0
    display_columns: list[str] = ['host', 'domain', 'subdomain']

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()
        items: list[dict[str, Any]] = []

        # Build a set of already-known subdomains from subfinder/crtsh context
        known: set[str] = set()
        for source in ("subfinder", "crtsh"):
            for entry in context.get(source, []):
                host = entry.get("host", "")
                if host:
                    known.add(host.lower())

        # amass v4: writes results to stdout, one subdomain per line
        cmd = [AMASS_BIN, "enum", "-passive", "-d", target, "-timeout", "3"]

        async def handle_line(line: str) -> None:
            parsed = self._parse_line(line, target, known)
            if parsed:
                items.append(parsed)
                known.add(parsed["subdomain"].lower())
                if on_result:
                    await on_result(parsed)

        raw_stdout = ""
        raw_stderr = ""
        returncode = 0
        try:
            raw_stdout, returncode, raw_stderr = await asyncio.wait_for(
                self._stream_subprocess(cmd, handle_line),
                timeout=AMASS_TIMEOUT_S,
            )
        except asyncio.TimeoutError:
            return ToolResult(
                tool=self.name,
                items=items,
                error=f"Amass timed out after {AMASS_TIMEOUT_S}s (partial results: {len(items)})",
                duration_s=time.monotonic() - start,
            )
        except FileNotFoundError:
            return ToolResult(
                tool=self.name,
                error=f"Binary not found: {AMASS_BIN}",
                duration_s=time.monotonic() - start,
            )
        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=str(exc),
                duration_s=time.monotonic() - start,
            )

        # Surface stderr as error if nothing found and process failed
        error = None
        if returncode != 0 and not items:
            error = f"amass exited {returncode}: {raw_stderr[:200]}" if raw_stderr else f"amass exited {returncode}"

        return ToolResult(
            tool=self.name,
            items=items,
            error=error,
            raw_stdout=raw_stdout,
            raw_stderr=raw_stderr,
            duration_s=time.monotonic() - start,
        )

    def _parse_line(
        self, line: str, target: str, known: set[str]
    ) -> Optional[dict[str, Any]]:
        """Parse a single amass output line.

        Amass v4 can output graph relations like:
          borrits.eu (fqdn) --> ns_record --> ns1.borrits.eu (fqdn)
        or simple hostnames:
          ns1.borrits.eu
        We extract all FQDNs from the line that are subdomains of target.
        """
        import re
        line = line.strip().lower()
        if not line:
            return None
        # Extract all tokens that look like FQDNs containing the target domain
        tokens = re.findall(r'[\w.-]+\.' + re.escape(target), line)
        # Also check if the line itself is a plain hostname
        if not tokens:
            plain = line.split()[0] if line.split() else ""
            if plain.endswith("." + target) or plain == target:
                tokens = [plain]
        for tok in tokens:
            tok = tok.strip(".")
            if tok and tok not in known and tok != target:
                known.add(tok)
                return {
                    "_type": "subdomain",
                    "subdomain": tok,
                    "host": tok,
                    "value": tok,
                    "domain": target,
                }
        return None

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        """Parse full amass output (used in non-streaming mode)."""
        results: list[dict[str, Any]] = []
        seen: set[str] = set()
        for line in raw.splitlines():
            subdomain = line.strip().lower()
            if subdomain and subdomain not in seen:
                seen.add(subdomain)
                results.append({"subdomain": subdomain, "domain": ""})
        return results

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ""  # No AI filter needed
