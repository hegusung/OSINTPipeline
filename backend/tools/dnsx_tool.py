"""dnsx tool — DNS record enumeration (active)."""

from __future__ import annotations

import asyncio
import json
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from config import DATA_DIR
from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult

DNSX_BIN = "dnsx"




class DnsxTool(BaseTool):
    name: str = "dnsx"
    description: str = "DNS record enumeration (A, AAAA, CNAME, MX, NS, TXT)"
    category: ToolCategory = ToolCategory.ACTIVE_RECON
    requires_ai_filter: bool = False
    dependencies: list[str] = ["subfinder", "amass", "crtsh", "alterx"]
    input_types: list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.DNS_A, DataType.DNS_AAAA, DataType.DNS_CNAME,
                                     DataType.DNS_MX, DataType.DNS_NS, DataType.DNS_TXT,
                                     DataType.IP]
    phase: int = 3
    display_columns: list[str] = ['host', 'a', 'aaaa', 'cname', 'mx', 'ns', 'txt']
    wait_for: list[str] = ['subfinder', 'amass', 'crtsh']
    lambda_strategy: str = "single"   # generate_invocations() handles chunking
    lambda_batch_size: int = 100      # chunk size for generate_invocations

    async def generate_invocations(self, target: str, inputs: list, context: dict):
        if not inputs:
            return
        for chunk in self._chunk(inputs, self.lambda_batch_size):
            yield {"items": chunk}

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        items: list[dict[str, Any]] = []
        start = time.monotonic()

        # If invoked via generate_invocations, use the payload's items directly.
        # Otherwise fall back to scanning the full context.
        payload = context.get("_invocation_payload")
        if payload and "items" in payload:
            hosts = [
                item.get("domain") or item.get("host") or item.get("value") or ""
                for item in payload["items"]
                if isinstance(item, dict)
            ]
            hosts = [h.split(":")[0].strip() for h in hosts if h]
        else:
            hosts = self._build_host_list(target, context)

        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".txt",
            dir=DATA_DIR,
            delete=False,
            prefix="dnsx_input_",
        ) as f:
            f.write("\n".join(hosts))
            input_file = f.name

        async def handle_line(line: str) -> None:
            for parsed in await self._parse_line(line):
                items.append(parsed)
                if on_result:
                    await on_result(parsed)

        cmd = [
            DNSX_BIN,
            "-l", input_file,
            "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt",
            "-json",
            "-silent",
        ]

        _raw_stdout = ''
        _raw_stderr = ''
        try:
            _raw_stdout, returncode, _raw_stderr = await self._stream_subprocess(cmd, handle_line)
        except FileNotFoundError:
            return ToolResult(
                tool=self.name,
                error=f"Binary not found: {DNSX_BIN}",
                duration_s=time.monotonic() - start,
            )
        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=str(exc),
                duration_s=time.monotonic() - start,
            )
        finally:
            Path(input_file).unlink(missing_ok=True)

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
            raw_stdout=_raw_stdout,
            raw_stderr=_raw_stderr,
        )

    async def run_single(
        self,
        target: str,
        input_item: dict[str, Any],
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        """Resolve a single domain from input_item["domain"]."""
        domain = input_item.get("domain", target)
        return await self.run_batch(target, [input_item], context, on_result)

    async def run_batch(
        self,
        target: str,
        input_items: list[dict[str, Any]],
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        """
        Resolve a batch of domains efficiently: write all to a temp file
        and run a single dnsx -l command.
        """
        domains: list[str] = []
        for item in input_items:
            d = item.get("domain") or item.get("host") or item.get("value")
            if d:
                domains.append(d)
        if not domains:
            return ToolResult(tool=self.name, items=[])

        items: list[dict[str, Any]] = []
        start = time.monotonic()


        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".txt",
            dir=DATA_DIR,
            delete=False,
            prefix="dnsx_batch_",
        ) as f:
            f.write("\n".join(domains))
            input_file = f.name

        async def handle_line(line: str) -> None:
            for parsed in await self._parse_line(line):
                items.append(parsed)
                if on_result:
                    await on_result(parsed)

        cmd = [
            DNSX_BIN,
            "-l", input_file,
            "-a", "-aaaa", "-cname", "-mx", "-ns", "-txt",
            "-json",
            "-silent",
        ]

        _raw_stdout = ''
        _raw_stderr = ''
        try:
            _raw_stdout, _rc, _raw_stderr = await self._stream_subprocess(cmd, handle_line)
        except FileNotFoundError:
            return ToolResult(
                tool=self.name,
                error=f"Binary not found: {DNSX_BIN}",
                duration_s=time.monotonic() - start,
            )
        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=str(exc),
                duration_s=time.monotonic() - start,
            )
        finally:
            Path(input_file).unlink(missing_ok=True)

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
            raw_stdout=_raw_stdout,
            raw_stderr=_raw_stderr,
        )

    def _build_host_list(self, target: str, context: dict[str, Any]) -> list[str]:
        """Collect all DOMAIN items from context (any tool).
        The base target is only added if it's not already present in context,
        to avoid resolving it once per batch chunk.
        """
        hosts: set[str] = set()
        for items in context.values():
            if not isinstance(items, list): continue
            for item in items:
                if item.get("_type") in ("domain", "target"):
                    host = item.get("domain") or item.get("host") or item.get("value")
                    if host:
                        host = host.split(":")[0].strip()
                        if host:
                            hosts.add(host)
        # Only add base target if not already covered by context items
        if not hosts or target not in hosts:
            hosts.add(target)
        return list(hosts)

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for line in raw.splitlines():
            results.extend(await self._parse_line(line))
        return results

    async def _parse_line(self, line: str) -> list[dict[str, Any]]:
        """Parse one dnsx JSON line and return typed DNS items."""
        line = line.strip()
        if not line:
            return []
        try:
            obj = json.loads(line)
            host = obj.get("host", "")
            a_records     = obj.get("a", [])
            aaaa_records  = obj.get("aaaa", [])
            cname_records = obj.get("cname", [])
            mx_records    = obj.get("mx", [])
            ns_records    = obj.get("ns", [])
            txt_records   = obj.get("txt", [])
            status_code   = obj.get("status_code", "")
            items: list[dict[str, Any]] = []

            if a_records:
                for ip in a_records:
                    items.append({
                        "_type": "dns_A",
                        "host": host,
                        "domain": host,
                        "ip": ip,
                        "value": host,
                    })
                    items.append({
                        "_type": "ip",
                        "value": ip,
                        "ip": ip,
                        "host": host,
                    })

            if aaaa_records:
                for ip in aaaa_records:
                    items.append({
                        "_type": "dns_AAAA",
                        "host": host,
                        "domain": host,
                        "ip": ip,
                        "value": host,
                    })
                    items.append({
                        "_type": "ip",
                        "value": ip,
                        "ip": ip,
                        "host": host,
                    })

            if cname_records:
                for cname in cname_records:
                    items.append({
                        "_type": "dns_CNAME",
                        "host": host,
                        "domain": host,
                        "cname": cname,
                        "value": cname,
                    })

            if mx_records:
                items.append({
                    "_type": "dns_MX",
                    "host": host,
                    "domain": host,
                    "mx": mx_records,
                    "value": host,
                })

            if ns_records:
                items.append({
                    "_type": "dns_NS",
                    "host": host,
                    "domain": host,
                    "ns": ns_records,
                    "value": host,
                })

            if txt_records:
                items.append({
                    "_type": "dns_TXT",
                    "host": host,
                    "domain": host,
                    "txt": txt_records,
                    "value": host,
                })

            # NXDOMAIN — silently drop, no actionable data

            return items
        except json.JSONDecodeError:
            return []

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ""  # dnsx results don't need AI filtering
