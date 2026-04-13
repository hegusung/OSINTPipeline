"""Nmap tool — port scanning with service detection (active)."""

from __future__ import annotations

import asyncio
import time
import xml.etree.ElementTree as ET
from typing import Any, Optional

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult

NMAP_BIN = "nmap"


class NmapTool(BaseTool):
    name: str = "nmap"
    description: str = "Nmap port scanning — top 100 ports, service detection"
    category: ToolCategory = ToolCategory.ACTIVE_RECON
    requires_ai_filter: bool = False
    dependencies: list[str] = ["dnsx"]
    input_types: list[DataType] = [DataType.IP]
    output_types: list[DataType] = [DataType.PORT, DataType.URL]
    phase: int = 4
    display_columns: list[str] = ['host', 'ip', 'port', 'protocol', 'service', 'version', 'state']
    lambda_strategy: str = "single"   # generate_invocations() handles per-item dispatch

    options: list = [
        {
            "key":     "profile",
            "label":   "Port range",
            "type":    "select",
            "default": "top100",
            "choices": [
                {"value": "top100",   "label": "Top 100 ports (fast, default)"},
                {"value": "top1000",  "label": "Top 1000 ports"},
                {"value": "allports", "label": "All 65535 ports (slow)"},
            ],
        }
    ]

    async def generate_invocations(self, target: str, inputs: list, context: dict):
        profile = context.get("_tool_options", {}).get(self.name, {}).get("profile", "top100")
        for item in inputs:
            yield {"item": item, "profile": profile}

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()
        items: list[dict[str, Any]] = []

        # Collect IP(s) — from payload (per-item dispatch) or full context
        ips: set[str] = set()
        payload = context.get("_invocation_payload")
        if payload and "item" in payload:
            item = payload["item"]
            ip = item.get("ip") or item.get("value")
            if ip:
                ips.add(ip)
        else:
            for tool_items in context.values():
                if not isinstance(tool_items, list): continue
                for item in tool_items:
                    if not isinstance(item, dict): continue
                    if item.get("_type") == "ip":
                        ip = item.get("ip") or item.get("value")
                        if ip:
                            ips.add(ip)
        targets = list(ips) if ips else [target]

        # Read profile from payload or tool options
        profile = "top100"
        if payload and "profile" in payload:
            profile = payload["profile"]
        else:
            profile = context.get("_tool_options", {}).get(self.name, {}).get("profile", "top100")

        if profile == "allports":
            port_args = ["-p-"]
        elif profile == "top1000":
            port_args = ["--top-ports", "1000"]
        else:  # top100
            port_args = ["--top-ports", "100"]

        # -sT = TCP connect scan (no raw sockets, works in Lambda/containers)
        cmd = [NMAP_BIN, "-sT", "-sV"] + port_args + ["-T4", "-oX", "-"] + targets

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError:
            return ToolResult(
                tool=self.name,
                error=f"Binary not found: {NMAP_BIN}",
                duration_s=time.monotonic() - start,
            )

        assert proc.stdout is not None
        assert proc.stderr is not None

        stdout_chunks: list[bytes] = []
        async for chunk in proc.stdout:
            stdout_chunks.append(chunk)
        await proc.wait()

        raw_xml = b"".join(stdout_chunks).decode("utf-8", errors="replace")

        try:
            parsed = await self.parse_output(raw_xml)
        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=f"Failed to parse nmap XML: {exc}",
                duration_s=time.monotonic() - start,
            )

        for item in parsed:
            items.append(item)
            if on_result:
                await on_result(item)

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
        )

    async def run_single(
        self,
        target: str,
        input_item: dict[str, Any],
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        """Scan a single IP from input_item["ip"]."""
        return await self.run_batch(target, [input_item], context, on_result)

    async def run_batch(
        self,
        target: str,
        input_items: list[dict[str, Any]],
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        """
        Scan a batch of IPs efficiently: pass all as space-separated args to
        a single nmap command (nmap handles multiple targets natively).
        """
        ips: list[str] = []
        for item in input_items:
            ip = item.get("ip") or item.get("host") or item.get("value")
            if ip:
                ips.append(ip)
        if not ips:
            return ToolResult(tool=self.name, items=[])

        start = time.monotonic()
        items: list[dict[str, Any]] = []

        # -sT = TCP connect scan (no raw sockets, works in Lambda/containers)
        cmd = [NMAP_BIN, "-sT", "-sV", "--top-ports", "100", "-T4", "-oX", "-"] + ips

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError:
            return ToolResult(
                tool=self.name,
                error=f"Binary not found: {NMAP_BIN}",
                duration_s=time.monotonic() - start,
            )

        assert proc.stdout is not None
        stdout_chunks: list[bytes] = []
        async for chunk in proc.stdout:
            stdout_chunks.append(chunk)
        await proc.wait()

        raw_xml = b"".join(stdout_chunks).decode("utf-8", errors="replace")

        try:
            parsed = await self.parse_output(raw_xml)
        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=f"Failed to parse nmap XML: {exc}",
                duration_s=time.monotonic() - start,
            )

        for item in parsed:
            items.append(item)
            if on_result:
                await on_result(item)

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
        )

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        """Parse nmap XML output and return open ports only."""
        if not raw.strip():
            return []

        try:
            root = ET.fromstring(raw)
        except ET.ParseError as exc:
            raise ValueError(f"Invalid XML from nmap: {exc}") from exc

        results: list[dict[str, Any]] = []

        for host_elem in root.findall("host"):
            # Get hostname/IP
            address_elem = host_elem.find("address[@addrtype='ipv4']")
            if address_elem is None:
                address_elem = host_elem.find("address")
            host_addr: str = address_elem.get("addr", "") if address_elem is not None else ""

            # Try to get a hostname as well
            hostnames_elem = host_elem.find("hostnames")
            hostname: str = ""
            if hostnames_elem is not None:
                hn = hostnames_elem.find("hostname")
                if hn is not None:
                    hostname = hn.get("name", "")

            # Always use IP as primary, keep hostname as extra info
            display_host = host_addr

            ports_elem = host_elem.find("ports")
            if ports_elem is None:
                continue

            for port_elem in ports_elem.findall("port"):
                state_elem = port_elem.find("state")
                if state_elem is None:
                    continue
                state: str = state_elem.get("state", "")
                if state != "open":
                    continue  # Only stream open ports

                port_num: int = int(port_elem.get("portid", 0))
                protocol: str = port_elem.get("protocol", "tcp")

                service_elem = port_elem.find("service")
                service_name: str = ""
                version: str = ""
                cpe: str = ""
                if service_elem is not None:
                    service_name = service_elem.get("name", "")
                    product = service_elem.get("product", "")
                    ver = service_elem.get("version", "")
                    extra = service_elem.get("extrainfo", "")
                    version = " ".join(filter(None, [product, ver, extra])).strip()
                    cpe_elem = service_elem.find("cpe")
                    if cpe_elem is not None and cpe_elem.text:
                        cpe = cpe_elem.text

                results.append({
                    "_type": "port",
                    "ip": host_addr,
                    "hostname": hostname,
                    "host": display_host,  # always the IP
                    "port": port_num,
                    "protocol": protocol,
                    "state": state,
                    "service": service_name,
                    "version": version,
                    "cpe": cpe,
                })

                # HTTP-like service → also emit URL entries (hidden from nmap display via _display=False)
                if service_name in ("http", "https", "http-alt", "http-proxy", "ssl/http"):
                    scheme = "https" if service_name in ("https", "ssl/http") or port_num in (443, 8443) else "http"
                    base = f"{scheme}://{host_addr}:{port_num}" if port_num not in (80, 443) else f"{scheme}://{host_addr}"
                    results.append({"_type": "url", "url": base, "value": base, "_source": "nmap", "_display": False})
                    if port_num in (80, 443):
                        alt_scheme = "https" if scheme == "http" else "http"
                        alt = f"{alt_scheme}://{host_addr}"
                        results.append({"_type": "url", "url": alt, "value": alt, "_source": "nmap", "_display": False})

        return results

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ""  # No AI filter needed
