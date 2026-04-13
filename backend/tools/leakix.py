"""LeakIX tool — exposed services and data leak detection (passive)."""

from __future__ import annotations

import time
from typing import Any, Optional

import aiohttp
import settings_cache

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult, make_result

_LEAKIX_BASE = "https://leakix.net"
_HEADERS = {"Accept": "application/json", "User-Agent": "osint-pipeline/1.0"}


class LeakixTool(BaseTool):
    supports_lambda: bool = False
    name: str = "leakix"
    description: str = "LeakIX — exposed services and data leak detection"
    category: ToolCategory = ToolCategory.SOCIAL
    requires_ai_filter: bool = False
    input_types: list[DataType] = [DataType.DOMAIN, DataType.COMPANY]
    output_types: list[DataType] = [DataType.LEAK]
    phase: int = 0
    api_keys: list = [{'key': 'LEAKIX_API_KEY', 'label': 'LeakIX API Key', 'hint_url': 'https://leakix.net/settings'}]
    display_columns: list[str] = ['host', 'ip', 'port', 'service', 'event_source', 'leak_type', 'severity', 'summary', 'asn', 'network']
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

        headers = dict(_HEADERS)
        api_key = await settings_cache.get("LEAKIX_API_KEY")
        print(f"[leakix] target={target} api_key_configured={'yes' if bool(api_key) else 'no'}", flush=True)
        if api_key:
            headers["api-key"] = api_key

        async with aiohttp.ClientSession(headers=headers) as session:
            search_items, search_warn = await self._fetch_search(session, target)
            items.extend(search_items)
            if search_warn:
                warnings.append(search_warn)

        for item in items:
            if on_result:
                await on_result(item)

        return ToolResult(
            tool=self.name,
            items=items,
            error='; '.join(warnings) if warnings else None,
            duration_s=time.monotonic() - start,
        )

    async def _fetch_search(
        self, session: aiohttp.ClientSession, target: str
    ) -> tuple[list[dict[str, Any]], Optional[str]]:
        url = f"{_LEAKIX_BASE}/search"
        params = {"q": target, "scope": "leak"}
        print(f"[leakix] search_query target={target} scope=leak", flush=True)
        try:
            async with session.get(url, params=params, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                print(f"[leakix] search_status={resp.status}", flush=True)
                if resp.status == 429:
                    return [], "LeakIX rate limit hit (429) — search query skipped"
                if resp.status == 404:
                    return [], None
                if resp.status == 401:
                    return [], "LeakIX authentication failed (invalid API key)"
                if resp.status == 403:
                    return [], "LeakIX access denied"
                resp.raise_for_status()
                data = await resp.json(content_type=None)
        except aiohttp.ClientResponseError as exc:
            if exc.status == 429:
                return [], "LeakIX rate limit hit (429) — search query skipped"
            if exc.status == 401:
                return [], "LeakIX authentication failed (invalid API key)"
            if exc.status == 403:
                return [], "LeakIX access denied"
            return [], f"LeakIX search query failed: HTTP {exc.status}"
        except Exception as exc:
            return [], f"LeakIX search query failed: {exc}"

        parsed = self._parse_entries(data)
        print(f"[leakix] parsed_items={len(parsed)}", flush=True)
        return parsed, None

    def _parse_entries(self, data: Any) -> list[dict[str, Any]]:
        """Parse LeakIX API response into normalized items.

        Expected example (from user): a list of dicts with keys such as
        event_type, event_source, ip, host, port, protocol, summary, leak, network.
        """
        results: list[dict[str, Any]] = []

        if isinstance(data, dict):
            for key in ("results", "data", "items"):
                if isinstance(data.get(key), list):
                    data = data[key]
                    break

        entries = data if isinstance(data, list) else [data]
        for entry in entries:
            if not isinstance(entry, dict):
                continue

            host = entry.get("host") or entry.get("ip") or ""
            ip = entry.get("ip") or ""
            port_raw = entry.get("port", 0) or 0
            try:
                port = int(port_raw)
            except Exception:
                port = 0

            leak_meta = entry.get("leak") if isinstance(entry.get("leak"), dict) else {}
            network_meta = entry.get("network") if isinstance(entry.get("network"), dict) else {}
            leak_type = entry.get("event_type") or entry.get("leak_type") or ""
            event_source = entry.get("event_source") or ""
            service = entry.get("protocol") or entry.get("service") or ""
            severity = leak_meta.get("severity") or entry.get("severity") or ""
            summary = entry.get("summary") or event_source or ""
            asn = network_meta.get("asn") or ""
            network = network_meta.get("network") or ""

            primary = ":".join(str(x) for x in (host, port, leak_type) if x)
            if not any([host, ip, leak_type, summary, asn, network]):
                continue

            results.append(make_result(
                "leak",
                primary or host or ip or summary[:120],
                source=self.name,
                host=host,
                ip=ip,
                port=port,
                service=service,
                leak_type=leak_type,
                severity=severity,
                summary=summary,
                event_source=event_source,
                asn=asn,
                network=network,
            ))
        return results

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        return []

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ""
