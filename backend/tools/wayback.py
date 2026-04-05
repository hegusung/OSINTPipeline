"""Wayback Machine tool — historical URL discovery (passive)."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, Optional
from urllib.parse import urlparse

import aiohttp

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult

# Extensions to filter out (static assets, fonts, images)
_SKIP_EXTENSIONS = {".png", ".jpg", ".jpeg", ".gif", ".css", ".woff", ".woff2", ".ico", ".svg", ".ttf", ".eot"}

# Keywords that make a URL "interesting" for security purposes
_INTERESTING_KEYWORDS = {
    "api", "admin", "login", "config", "backup", "upload",
    ".env", ".git", "secret", "token", "key", "password", "debug",
}


class WaybackTool(BaseTool):
    name: str = "wayback"
    description: str = "Historical URLs from Wayback Machine / Web Archive"
    category: ToolCategory = ToolCategory.PASSIVE_RECON
    requires_ai_filter: bool = False
    input_types: list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.DOMAIN]
    phase: int = 0
    display_columns: list[str] = ['url', 'path', 'interesting']

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        items: list[dict[str, Any]] = []
        start = time.monotonic()

        url = (
            f"https://web.archive.org/cdx/search/cdx"
            f"?url=*.{target}&output=json&fl=original&collapse=urlkey&limit=500"
        )

        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(url, timeout=aiohttp.ClientTimeout(total=60)) as resp:
                    resp.raise_for_status()
                    raw = await resp.text()
        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=f"Wayback Machine request failed: {exc}",
                duration_s=time.monotonic() - start,
            )

        try:
            parsed_items = await self.parse_output(raw)
        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=f"Failed to parse Wayback response: {exc}",
                duration_s=time.monotonic() - start,
            )

        for item in parsed_items:
            items.append(item)
            if on_result:
                await on_result(item)

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
        )

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        """Parse CDX JSON response — array of arrays, first row is header."""
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return []

        if not data or len(data) < 2:
            return []

        # First row is the header (["original"]), skip it
        seen_urls: set[str] = set()
        seen_domains: set[str] = set()
        results: list[dict[str, Any]] = []

        for row in data[1:]:
            if not row:
                continue
            raw_url: str = row[0] if isinstance(row, list) else str(row)
            if raw_url in seen_urls:
                continue
            seen_urls.add(raw_url)

            parsed = urlparse(raw_url)
            path: str = parsed.path or "/"

            # Filter static assets by extension
            lower_path = path.lower()
            ext = "." + lower_path.rsplit(".", 1)[-1] if "." in lower_path.split("/")[-1] else ""
            if ext in _SKIP_EXTENSIONS:
                continue

            domain: str = parsed.hostname or ""  # hostname strips port, netloc keeps it

            # Mark as interesting if path contains sensitive keywords
            interesting: bool = any(kw in lower_path for kw in _INTERESTING_KEYWORDS)

            if not domain or domain in seen_domains:
                continue
            seen_domains.add(domain)

            results.append({
                "_type": "domain",
                "host": domain,
                "domain": domain,
                "value": domain,
                # Keep URL context for reference (not displayed as primary value)
                "_url": raw_url,
                "_path": path,
                "_interesting": interesting,
            })

        return results

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ""  # No AI filter needed
