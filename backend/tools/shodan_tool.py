"""Shodan tool — internet-wide scan data (passive, requires API key)."""

from __future__ import annotations

import os
import settings_cache
import time
from typing import Any, Optional

import aiohttp

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult


class ShodanTool(BaseTool):
    supports_lambda: bool = False
    name: str = "shodan"
    description: str = "Shodan internet-wide scan data (requires SHODAN_API_KEY)"
    category: ToolCategory = ToolCategory.PASSIVE_RECON
    requires_ai_filter: bool = False
    input_types: list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.IP, DataType.PORT]
    phase: int = 1
    api_keys: list = [{'key': 'SHODAN_API_KEY', 'label': 'Shodan API Key', 'hint_url': 'https://account.shodan.io/'}]
    display_columns: list[str] = ['ip', 'port', 'protocol', 'service', 'banner', 'vulns']

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()

        api_key = await settings_cache.get("SHODAN_API_KEY")
        if not api_key:
            return ToolResult(
                tool=self.name,
                error="SHODAN_API_KEY not configured",
                duration_s=time.monotonic() - start,
            )

        items: list[dict[str, Any]] = []

        try:
            async with aiohttp.ClientSession() as session:
                # Collect IPs from context (dnsx output), fallback to resolving target
                ctx_ips: set[str] = set()
                for tool_items in context.values():
                    if not isinstance(tool_items, list): continue
                    for item in tool_items:
                        if item.get("_type") == "ip":
                            ip = item.get("ip") or item.get("value")
                            if ip:
                                ctx_ips.add(ip)

                if ctx_ips:
                    ips: list[str] = list(ctx_ips)
                else:
                    # Step 1: resolve hostname → IPs
                    resolve_url = f"https://api.shodan.io/dns/resolve?hostnames={target}&key={api_key}"
                    async with session.get(resolve_url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                        resp.raise_for_status()
                        resolve_data: dict[str, str] = await resp.json()
                    ips = list(set(resolve_data.values()))

                # Step 2: fetch host info for each IP
                for ip in ips:
                    host_url = f"https://api.shodan.io/shodan/host/{ip}?key={api_key}"
                    try:
                        async with session.get(host_url, timeout=aiohttp.ClientTimeout(total=30)) as host_resp:
                            if host_resp.status == 404:
                                # No data for this IP — skip gracefully
                                continue
                            host_resp.raise_for_status()
                            host_data: dict[str, Any] = await host_resp.json()
                    except aiohttp.ClientResponseError as exc:
                        if exc.status == 404:
                            continue
                        raise

                    vulns: list[str] = list(host_data.get("vulns", {}).keys())
                    tags: list[str] = host_data.get("tags", [])

                    for port_entry in host_data.get("data", []):
                        item: dict[str, Any] = {
                            "ip": ip,
                            "port": port_entry.get("port", 0),
                            "protocol": port_entry.get("transport", "tcp"),
                            "service": port_entry.get("_shodan", {}).get("module", ""),
                            "banner": (port_entry.get("data", "") or "")[:500],  # truncate long banners
                            "vulns": vulns,
                            "tags": tags,
                        }
                        items.append(item)
                        if on_result:
                            await on_result(item)

        except aiohttp.ClientResponseError as exc:
            if exc.status == 401:
                msg = "Shodan authentication failed (invalid API key)"
            elif exc.status == 403:
                msg = "Shodan access denied (API key invalid or plan does not include this endpoint)"
            elif exc.status == 429:
                msg = "Shodan rate limit exceeded"
            else:
                msg = f"Shodan API error HTTP {exc.status}"
            print(f"[shodan] error={msg}", flush=True)
            return ToolResult(
                tool=self.name,
                error=msg,
                duration_s=time.monotonic() - start,
            )
        except Exception as exc:
            print(f"[shodan] unexpected_error={exc}", flush=True)
            return ToolResult(
                tool=self.name,
                error=f"Shodan API error: {type(exc).__name__}",
                duration_s=time.monotonic() - start,
            )

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
        )

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        """Not used (HTTP-based tool), but required by ABC."""
        return []

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ""  # No AI filter needed
