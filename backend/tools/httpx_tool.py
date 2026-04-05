"""httpx tool — HTTP probing with title, tech detection, and status codes."""

from __future__ import annotations

import asyncio
import json
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from config import DATA_DIR, HTTPX_BIN
from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult


class HttpxTool(BaseTool):
    name: str = "httpx"
    description: str = "HTTP probing — status codes, titles, and technology detection"
    category: ToolCategory = ToolCategory.ACTIVE_RECON
    requires_ai_filter: bool = False
    dependencies: list[str] = ["subfinder", "amass", "crtsh", "dnsx"]
    input_types: list[DataType] = [DataType.DNS_A, DataType.DNS_AAAA, DataType.DNS_CNAME, DataType.URL]
    output_types: list[DataType] = [DataType.HTTP_DATA]
    phase: int = 3
    display_columns: list[str] = ['url', 'status_code', 'title', 'technologies', 'webserver']
    wait_for: list[str] = ['subfinder', 'amass', 'crtsh', 'dnsx']

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        items: list[dict[str, Any]] = []
        start = time.monotonic()

        # Build the list of hosts to probe from subfinder output (if available)
        hosts: list[str] = self._build_host_list(target, context)
        if not hosts:
            return ToolResult(
                tool=self.name,
                items=[],
                error="No hosts to probe — run subfinder first or provide a target with subdomains",
                duration_s=time.monotonic() - start,
            )

        # Write hosts to a temp file
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".txt",
            dir=DATA_DIR,
            delete=False,
            prefix="httpx_input_",
        ) as f:
            f.write("\n".join(hosts))
            input_file = f.name

        async def handle_line(line: str) -> None:
            parsed = await self._parse_line(line)
            if parsed:
                items.append(parsed)
                if on_result:
                    await on_result(parsed)

        cmd = [
            HTTPX_BIN,
            "-l", input_file,
            "-json",
            "-title",
            "-tech-detect",
            "-status-code",
            "-silent",
        ]

        _raw_stdout = ''
        _raw_stderr = ''
        try:
            _raw_stdout, returncode, _raw_stderr = await self._stream_subprocess(cmd, handle_line)
        except FileNotFoundError:
            return ToolResult(
                tool=self.name,
                error=f"Binary not found: {HTTPX_BIN}",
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
        """Probe a single host from input_item["domain"]."""
        return await self.run_batch(target, [input_item], context, on_result)

    async def run_batch(
        self,
        target: str,
        input_items: list[dict[str, Any]],
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        """
        Probe a batch of hosts efficiently: write all to a temp file and run
        a single httpx -l command.
        """
        hosts: list[str] = []
        for item in input_items:
            h = item.get("domain") or item.get("host") or item.get("value")
            if h:
                hosts.append(h)
        if not hosts:
            return ToolResult(tool=self.name, items=[])

        items: list[dict[str, Any]] = []
        start = time.monotonic()

        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".txt",
            dir=DATA_DIR,
            delete=False,
            prefix="httpx_batch_",
        ) as f:
            f.write("\n".join(hosts))
            input_file = f.name

        async def handle_line(line: str) -> None:
            parsed = await self._parse_line(line)
            if parsed:
                items.append(parsed)
                if on_result:
                    await on_result(parsed)

        cmd = [
            HTTPX_BIN,
            "-l", input_file,
            "-json",
            "-title",
            "-tech-detect",
            "-status-code",
            "-silent",
        ]

        _raw_stdout = ''
        _raw_stderr = ''
        try:
            _raw_stdout, _rc, _raw_stderr = await self._stream_subprocess(cmd, handle_line)
        except FileNotFoundError:
            return ToolResult(
                tool=self.name,
                error=f"Binary not found: {HTTPX_BIN}",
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
        """Collect hosts to probe — only domains that actually resolved (dns_A / dns_AAAA / dns_CNAME),
        plus any URLs from wayback/dorks. Skips dns_NX domains."""
        hosts: set[str] = set()
        for items in context.values():
            if not isinstance(items, list): continue
            for item in items:
                t = item.get("_type")
                if t in ("dns_A", "dns_AAAA", "dns_CNAME"):
                    host = item.get("host") or item.get("domain") or item.get("value")
                    if host:
                        hosts.add(f"http://{host}")
                        hosts.add(f"https://{host}")
                elif t == "url":
                    url = item.get("url") or item.get("value")
                    if url:
                        hosts.add(url)
        # Fallback: if dnsx hasn't run yet (no dns_* items), accept plain domain items
        if not hosts:
            for items in context.values():
                if not isinstance(items, list): continue
                for item in items:
                    if item.get("_type") == "domain":
                        host = item.get("domain") or item.get("host") or item.get("value")
                        if host:
                            hosts.add(f"http://{host}")
                            hosts.add(f"https://{host}")
        return list(hosts) if hosts else [f"http://{target}", f"https://{target}"]

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for line in raw.splitlines():
            parsed = await self._parse_line(line)
            if parsed:
                results.append(parsed)
        return results

    async def _parse_line(self, line: str) -> Optional[dict[str, Any]]:
        line = line.strip()
        if not line:
            return None
        try:
            obj = json.loads(line)
            return {
                "_type": "http_data",
                "url": obj.get("url", ""),
                "host": obj.get("host", ""),
                "status_code": obj.get("status-code", obj.get("status_code")),
                "title": obj.get("title", ""),
                "technologies": obj.get("tech", obj.get("technologies", [])),
                "content_length": obj.get("content-length"),
                "webserver": obj.get("webserver", ""),
            }
        except json.JSONDecodeError:
            return None

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ""  # httpx results don't need AI filtering
