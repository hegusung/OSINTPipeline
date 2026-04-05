"""LeakIX tool — exposed services and data leak detection (passive)."""

from __future__ import annotations

import time
from typing import Any, Optional

import aiohttp

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult

_LEAKIX_BASE = "https://leakix.net/api"
_HEADERS = {"Accept": "application/json", "User-Agent": "osint-pipeline/1.0"}


class LeakixTool(BaseTool):
    name: str = "leakix"
    description: str = "LeakIX — exposed services and data leak detection"
    category: ToolCategory = ToolCategory.PASSIVE_RECON
    requires_ai_filter: bool = False
    input_types: list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.LEAK]
    phase: int = 0
    api_keys: list = [{'key': 'LEAKIX_API_KEY', 'label': 'LeakIX API Key', 'hint_url': 'https://leakix.net/settings'}]
    display_columns: list[str] = ['host', 'port', 'service', 'leak_type', 'severity', 'summary']
    severity_column: str = "severity"

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()
        items: list[dict[str, Any]] = []
        warnings: list[str] = []

        async with aiohttp.ClientSession(headers=_HEADERS) as session:
            # Query host endpoint
            host_items, host_warn = await self._fetch_host(session, target)
            items.extend(host_items)
            if host_warn:
                warnings.append(host_warn)

            # Query subdomains endpoint
            sub_items, sub_warn = await self._fetch_subdomains(session, target)
            items.extend(sub_items)
            if sub_warn:
                warnings.append(sub_warn)

        for item in items:
            if on_result:
                await on_result(item)

        error: Optional[str] = "; ".join(warnings) if warnings else None

        return ToolResult(
            tool=self.name,
            items=items,
            error=error,
            duration_s=time.monotonic() - start,
        )

    async def _fetch_host(
        self, session: aiohttp.ClientSession, target: str
    ) -> tuple[list[dict[str, Any]], Optional[str]]:
        url = f"{_LEAKIX_BASE}/host/{target}"
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                if resp.status == 429:
                    return [], "LeakIX rate limit hit (429) — host query skipped"
                if resp.status == 404:
                    return [], None
                resp.raise_for_status()
                data = await resp.json(content_type=None)
        except aiohttp.ClientResponseError as exc:
            if exc.status == 429:
                return [], "LeakIX rate limit hit (429) — host query skipped"
            return [], f"LeakIX host query failed: {exc}"
        except Exception as exc:
            return [], f"LeakIX host query failed: {exc}"

        return self._parse_entries(data), None

    async def _fetch_subdomains(
        self, session: aiohttp.ClientSession, target: str
    ) -> tuple[list[dict[str, Any]], Optional[str]]:
        url = f"{_LEAKIX_BASE}/subdomains/{target}"
        try:
            async with session.get(url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                if resp.status == 429:
                    return [], "LeakIX rate limit hit (429) — subdomains query skipped"
                if resp.status == 404:
                    return [], None
                resp.raise_for_status()
                data = await resp.json(content_type=None)
        except aiohttp.ClientResponseError as exc:
            if exc.status == 429:
                return [], "LeakIX rate limit hit (429) — subdomains query skipped"
            return [], f"LeakIX subdomains query failed: {exc}"
        except Exception as exc:
            return [], f"LeakIX subdomains query failed: {exc}"

        # Subdomains endpoint returns a list of subdomain entries
        if isinstance(data, list):
            return self._parse_entries(data), None
        return [], None

    def _parse_entries(self, data: Any) -> list[dict[str, Any]]:
        """Parse LeakIX API response into normalized items."""
        results: list[dict[str, Any]] = []
        entries = data if isinstance(data, list) else [data]
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            results.append({
                "host": entry.get("host", entry.get("ip", "")),
                "port": int(entry.get("port", 0) or 0),
                "service": entry.get("protocol", entry.get("service", "")),
                "leak_type": entry.get("event_type", entry.get("leak_type", "")),
                "severity": entry.get("severity", ""),
                "summary": entry.get("summary", entry.get("event_source", "")),
            })
        return results

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        """Not used (HTTP-based tool), but required by ABC."""
        return []

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ""  # No AI filter needed
