"""theHarvester tool — email/people OSINT (social category)."""

from __future__ import annotations

import asyncio
import ipaddress
import re
import time
from typing import Any, Optional

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult, make_result

_SOURCES_FULL = "all"
_SOURCES_FALLBACK = "bing,google"


class TheHarvesterTool(BaseTool):
    supports_lambda: bool = False
    name: str = "theharvester"
    description: str = "Email addresses, names, and hosts via theHarvester"
    category: ToolCategory = ToolCategory.SOCIAL
    requires_ai_filter: bool = False
    input_types: list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.ASN, DataType.EXPOSURE, DataType.IP, DataType.EMAIL, DataType.DOMAIN]
    phase: int = 1
    display_columns: list[str] = ['value', 'source', '_type']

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
        stderr_text: str = ""
        returncode: int = 0

        print(f"[theharvester] target={target} primary_cmd={' '.join(cmd)}", flush=True)
        try:
            stdout_text, stderr_text, returncode = await self._run_cmd(cmd)
        except FileNotFoundError:
            print(f"[theharvester] primary binary missing, fallback_cmd={' '.join(fallback_cmd)}", flush=True)
            try:
                stdout_text, stderr_text, returncode = await self._run_cmd(fallback_cmd)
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

        print(f"[theharvester] target={target} returncode={returncode} stdout_len={len(stdout_text)} stderr_len={len(stderr_text)}", flush=True)
        if stderr_text.strip():
            print(f"[theharvester] stderr={stderr_text[:500]}", flush=True)
        parsed = await self.parse_output(stdout_text, target=target)
        print(f"[theharvester] target={target} parsed_items={len(parsed)}", flush=True)
        for item in parsed:
            items.append(item)
            if on_result:
                await on_result(item)

        error: str | None = None
        if returncode != 0 and not items:
            error = (
                f"theHarvester exited with code {returncode}: "
                f"{(stderr_text or stdout_text).strip()[:300]}"
            )
        elif returncode != 0:
            error = f"theHarvester exited with code {returncode} but produced partial results"

        return ToolResult(
            tool=self.name,
            items=items,
            error=error,
            duration_s=time.monotonic() - start,
            raw_stdout=stdout_text,
            raw_stderr=stderr_text,
        )

    async def _run_cmd(self, cmd: list[str]) -> tuple[str, str, int]:
        """Run command and return (stdout, stderr, returncode)."""
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        stdout_bytes, stderr_bytes = await proc.communicate()
        await proc.wait()
        return (
            stdout_bytes.decode("utf-8", errors="replace"),
            stderr_bytes.decode("utf-8", errors="replace"),
            proc.returncode or 0,
        )

    async def parse_output(self, raw: str, target: str = "") -> list[dict[str, Any]]:
        """Parse theHarvester stdout into typed results.

        Expected buckets:
        - ASN -> asn
        - Interesting URLs -> exposure
        - IPs -> ip
        - Emails -> email
        - Hosts -> domain
        """
        results: list[dict[str, Any]] = []
        seen: set[str] = set()

        email_pattern = re.compile(
            r"[\w.\-+]+@" + re.escape(target), re.IGNORECASE
        ) if target else re.compile(r"[\w.\-+]+@[\w.\-]+\.\w+", re.IGNORECASE)
        ip_pattern = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
        url_pattern = re.compile(r"https?://[^\s>'\"]+", re.IGNORECASE)
        asn_pattern = re.compile(r"\bAS(?:N)?\s*(\d{1,10})\b", re.IGNORECASE)
        domain_pattern = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$", re.IGNORECASE)

        def add(item: dict[str, Any], key: str) -> None:
            if key in seen:
                return
            seen.add(key)
            results.append(item)

        def clean_domain(candidate: str) -> str:
            cand = candidate.strip().strip("[]():,;'\"<>")
            cand = cand.lstrip("*.")
            if ":" in cand:
                left, right = cand.split(":", 1)
                try:
                    ipaddress.ip_address(right.strip())
                    cand = left.strip()
                except ValueError:
                    pass
            return cand.rstrip(".").lower()

        current_section = ""
        for raw_line in raw.splitlines():
            line = raw_line.strip()
            if not line:
                continue

            lower = line.lower().strip(":")
            if "interesting urls" in lower:
                current_section = "interesting_urls"
                continue
            if lower in {"hosts found", "hosts", "host names", "hostnames"} or lower.startswith("hosts found"):
                current_section = "hosts"
                continue
            if lower in {"ips found", "ips", "ips found in search engines"} or lower.startswith("ips found"):
                current_section = "ips"
                continue
            if lower in {"emails found", "emails", "email addresses"} or lower.startswith("emails found"):
                current_section = "emails"
                continue
            if "asns" in lower or lower.startswith("asn"):
                current_section = "asns"
                continue

            for match in asn_pattern.findall(line):
                asn_value = f"AS{match}"
                add(make_result("asn", asn_value, source=self.name, asn=asn_value), f"asn:{asn_value}")

            for match in url_pattern.findall(line):
                add(make_result("exposure", match, source=self.name, url=match), f"url:{match}")

            for match in email_pattern.findall(line):
                val = match.lower()
                add(make_result("email", val, source=self.name, email=val), f"email:{val}")

            for match in ip_pattern.findall(line):
                try:
                    ipaddress.ip_address(match)
                except ValueError:
                    continue
                add(make_result("ip", match, source=self.name, ip=match), f"ip:{match}")

            tokens = re.split(r"\s+", line)
            for token in tokens:
                candidate = clean_domain(token)
                if not candidate or "@" in candidate:
                    continue
                if target and target.lower() not in candidate:
                    continue
                if not domain_pattern.fullmatch(candidate):
                    continue
                add(make_result("domain", candidate, source=self.name, domain=candidate), f"domain:{candidate}")

        return results

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ""  # No AI filter needed
