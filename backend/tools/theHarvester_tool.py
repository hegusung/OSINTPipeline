"""theHarvester tool — email/people OSINT (social category)."""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any, Optional

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult

_SOURCES_FULL = "bing,google,yahoo,linkedin"
_SOURCES_FALLBACK = "bing,google"


class TheHarvesterTool(BaseTool):
    name: str = "theharvester"
    description: str = "Email addresses, names, and hosts via theHarvester"
    category: ToolCategory = ToolCategory.SOCIAL
    requires_ai_filter: bool = False
    input_types: list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.EMAIL, DataType.PERSON]
    phase: int = 0
    display_columns: list[str] = ['value', 'source']

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()
        items: list[dict[str, Any]] = []

        scan_id = str(int(start * 1000))
        output_file = f"/tmp/harvester_{scan_id}"

        # Try main binary first, then python module fallback
        cmd = [
            "theHarvester",
            "-d", target,
            "-b", _SOURCES_FULL,
            "-f", output_file,
            "-l", "200",
        ]

        fallback_cmd = [
            "python3", "-m", "theHarvester",
            "-d", target,
            "-b", _SOURCES_FALLBACK,
            "-l", "100",
        ]

        stdout_text: str = ""
        returncode: int = 0

        try:
            stdout_text, returncode = await self._run_cmd(cmd)
        except FileNotFoundError:
            try:
                stdout_text, returncode = await self._run_cmd(fallback_cmd)
            except FileNotFoundError:
                return ToolResult(
                    tool=self.name,
                    error="theHarvester binary not found (tried 'theHarvester' and 'python3 -m theHarvester')",
                    duration_s=time.monotonic() - start,
                )
            except Exception as exc:
                return ToolResult(
                    tool=self.name,
                    error=f"theHarvester fallback failed: {exc}",
                    duration_s=time.monotonic() - start,
                )
        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=f"theHarvester failed: {exc}",
                duration_s=time.monotonic() - start,
            )

        parsed = await self.parse_output(stdout_text, target=target)
        for item in parsed:
            items.append(item)
            if on_result:
                await on_result(item)

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
        )

    async def _run_cmd(self, cmd: list[str]) -> tuple[str, int]:
        """Run command and return (stdout, returncode)."""
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        assert proc.stdout is not None
        stdout_bytes, _ = await proc.communicate()
        await proc.wait()
        return stdout_bytes.decode("utf-8", errors="replace"), proc.returncode or 0

    async def parse_output(self, raw: str, target: str = "") -> list[dict[str, Any]]:
        """Parse theHarvester stdout for emails, hosts, and IPs."""
        results: list[dict[str, Any]] = []
        seen: set[str] = set()

        # Email pattern anchored to target domain
        email_pattern = re.compile(
            r"[\w.\-+]+@" + re.escape(target), re.IGNORECASE
        ) if target else re.compile(r"[\w.\-+]+@[\w.\-]+\.\w+")

        # IP pattern
        ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue

            # Detect emails
            for match in email_pattern.findall(line):
                val = match.lower()
                key = f"email:{val}"
                if key not in seen:
                    seen.add(key)
                    results.append({"type": "email", "value": val, "source": "theharvester"})

            # Detect IPs (only if no email found on this line)
            if not email_pattern.search(line):
                for match in ip_pattern.findall(line):
                    key = f"ip:{match}"
                    if key not in seen:
                        seen.add(key)
                        results.append({"type": "ip", "value": match, "source": "theharvester"})

                # Detect hosts (lines that look like hostnames containing the target)
                if target and target in line.lower() and "." in line:
                    candidate = line.split()[-1] if line.split() else line
                    candidate = candidate.strip("[]():,")
                    if target in candidate.lower() and "." in candidate and "@" not in candidate:
                        key = f"host:{candidate}"
                        if key not in seen:
                            seen.add(key)
                            results.append({"type": "host", "value": candidate, "source": "theharvester"})

        return results

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ""  # No AI filter needed
