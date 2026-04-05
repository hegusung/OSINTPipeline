"""Google Dorks tool — exposed assets via SerpAPI (passive, requires API key)."""

from __future__ import annotations

import asyncio
import json
import os
import settings_cache
import time
from typing import Any, Optional
from urllib.parse import quote_plus

import aiohttp

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult

DORKS: list[str] = [
    "site:{target} filetype:pdf",
    "site:{target} filetype:xlsx OR filetype:csv",
    "site:{target} inurl:admin OR inurl:login OR inurl:dashboard",
    'site:{target} "index of" OR "directory listing"',
    "site:{target} ext:env OR ext:config OR ext:bak",
    '"@{target}" email',
]


class GoogleDorksTool(BaseTool):
    name: str = "google_dorks"
    description: str = "Google Dork queries to find exposed assets (requires SERPAPI_KEY)"
    category: ToolCategory = ToolCategory.PASSIVE_RECON
    requires_ai_filter: bool = True
    input_types: list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.URL]
    phase: int = 0
    api_keys: list = [{'key': 'SERPAPI_KEY', 'label': 'SerpAPI Key', 'hint_url': 'https://serpapi.com/manage-api-key'}]
    display_columns: list[str] = ['title', 'url', 'snippet', 'dork']

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()

        api_key = await settings_cache.get("SERPAPI_KEY")
        if not api_key:
            return ToolResult(
                tool=self.name,
                error="SERPAPI_KEY not configured",
                duration_s=time.monotonic() - start,
            )

        items: list[dict[str, Any]] = []

        dorks = [d.replace("{target}", target) for d in DORKS]
        log_lines: list[str] = []

        try:
            async with aiohttp.ClientSession() as session:
                for dork in dorks:
                    encoded_dork = quote_plus(dork)
                    url = f"https://serpapi.com/search?q={encoded_dork}&api_key={api_key}&num=10"
                    try:
                        async with session.get(url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                            resp.raise_for_status()
                            data: dict[str, Any] = await resp.json()
                    except Exception as exc:
                        log_lines.append(f"[error dork={dork}]: {exc}")
                        continue

                    organic_results: list[dict[str, Any]] = data.get("organic_results", [])
                    for result in organic_results:
                        item: dict[str, Any] = {
                            "dork": dork,
                            "title": result.get("title", ""),
                            "url": result.get("link", ""),
                            "snippet": result.get("snippet", ""),
                        }
                        items.append(item)
                        log_lines.append(f"{item['url']}")
                        if on_result:
                            await on_result(item)

        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=f"SerpAPI error: {exc}",
                duration_s=time.monotonic() - start,
            )

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
            raw_stdout="\n".join(log_lines),
        )

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        """Not used (HTTP-based tool), but required by ABC."""
        return []

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        serialized = json.dumps(results, indent=2)
        return (
            "You are a security analyst reviewing Google Dork search results for an OSINT investigation.\n"
            "Filter the following results and keep ONLY those that reveal:\n"
            "- Sensitive or exposed files (PDFs with internal data, config files, .env, .bak, etc.)\n"
            "- Admin panels, login pages, or dashboards\n"
            "- Directory listings or open indexes\n"
            "- Leaked credentials, API keys, or tokens\n\n"
            "Remove generic marketing pages, blog posts, and irrelevant results.\n"
            "Return a JSON array of the filtered results with the same structure.\n\n"
            f"Results:\n{serialized}"
        )
