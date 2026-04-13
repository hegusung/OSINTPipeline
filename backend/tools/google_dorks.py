"""Google Dorks tool — exposed assets via SerpAPI (passive, requires API key)."""

from __future__ import annotations

import asyncio
import json
import settings_cache
import time
from typing import Any, Optional
from urllib.parse import quote_plus

import aiohttp

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult, make_result

# Dorks for domain targets — focused on high-value findings
DORKS: list[str] = [
    # Sensitive files
    "site:{target} ext:env OR ext:config OR ext:bak OR ext:backup OR ext:sql OR ext:log",
    "site:{target} filetype:xlsx OR filetype:xls OR filetype:csv OR filetype:sql",
    # Exposed interfaces
    "site:{target} inurl:admin OR inurl:dashboard OR inurl:panel OR inurl:phpmyadmin OR inurl:cpanel",
    "site:{target} inurl:api OR inurl:swagger OR inurl:graphql",
    "site:{target} inurl:backup OR inurl:dev OR inurl:staging OR inurl:.git OR inurl:.env",
    # Directory listings
    'site:{target} intitle:"index of"',
    # Exposed secrets
    'site:{target} "api_key" OR "api_secret" OR "access_token" OR "secret_key"',
    # Email exposure
    '"@{target}" email OR contact',
    # Errors revealing internals
    'site:{target} "SQL syntax" OR "stack trace" OR "ORA-" OR "mysql_fetch"',
]

# Dorks for company targets
DORKS_COMPANY: list[str] = [
    '"{target}" site:linkedin.com',
    '"{target}" filetype:pdf confidential OR internal OR report',
    '"{target}" "api_key" OR "api_secret" OR "access_token"',
    '"{target}" "password" OR "credentials" filetype:txt OR filetype:log',
    '"{target}" breach OR leak OR hack OR exposed',
    '"{target}" "internal use only" OR "confidential"',
    '"{target}" inurl:github.com',
    '"{target}" employee OR staff OR "org chart"',
]

# Dorks for person targets
DORKS_PERSON: list[str] = [
    '"{target}"',
    '"{target}" site:linkedin.com',
    '"{target}" site:twitter.com OR site:x.com',
    '"{target}" email OR contact OR "@"',
    '"{target}" resume OR CV OR curriculum',
    '"{target}" phone OR address',
    '"{target}" site:github.com',
]

# Dorks for email targets
DORKS_EMAIL: list[str] = [
    '"{target}"',
    '"{target}" password OR breach OR leak OR dump',
    '"{target}" site:pastebin.com',
    '"{target}" site:github.com',
    '"{target}" site:linkedin.com',
]


class GoogleDorksTool(BaseTool):
    name: str = "google_dorks"
    description: str = "Google Dork queries to find exposed assets (requires SERPAPI_KEY)"
    category: ToolCategory = ToolCategory.SOCIAL
    requires_ai_filter: bool = True
    input_types: list[DataType] = [DataType.DOMAIN, DataType.COMPANY, DataType.PERSON, DataType.EMAIL]
    output_types: list[DataType] = [DataType.EXPOSURE]
    phase: int = 0
    api_keys: list = [{'key': 'SERPAPI_KEY', 'label': 'SerpAPI Key', 'hint_url': 'https://serpapi.com/manage-api-key'}]
    display_columns: list[str] = ['title', 'url', 'snippet', 'dork']

    options: list = [
        {
            "key":     "max_results",
            "label":   "Results per dork",
            "type":    "select",
            "default": "100",
            "choices": [
                {"value": "100",  "label": "100 results"},
                {"value": "1000", "label": "1000 results"},
                {"value": "all",  "label": "All (no limit)"},
            ],
        }
    ]

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        t0 = time.monotonic()

        api_key = await settings_cache.get("SERPAPI_KEY")
        if not api_key:
            return ToolResult(
                tool=self.name,
                error="SERPAPI_KEY not configured",
                duration_s=time.monotonic() - t0,
            )

        items: list[dict[str, Any]] = []
        seen_urls: set[str] = set()

        # Read max_results option
        max_results_opt = context.get("_tool_options", {}).get(self.name, {}).get("max_results", "100")
        if max_results_opt == "all":
            max_results = None   # no limit
        else:
            max_results = int(max_results_opt)

        # Build dork list based on all mission inputs by type
        dork_queries: list[str] = []

        # Always run domain dorks on the main target
        for d in DORKS:
            dork_queries.append(d.replace("{target}", target))

        # Also run dorks for company/person/email inputs from mission context
        for src_items in context.values():
            if not isinstance(src_items, list):
                continue
            for item in src_items:
                if not isinstance(item, dict):
                    continue
                itype = item.get("_type", "")
                value = item.get("value") or item.get(itype) or ""
                if not value:
                    continue
                if itype == "company":
                    for d in DORKS_COMPANY:
                        dork_queries.append(d.replace("{target}", value))
                elif itype == "person":
                    for d in DORKS_PERSON:
                        dork_queries.append(d.replace("{target}", value))
                elif itype == "email":
                    for d in DORKS_EMAIL:
                        dork_queries.append(d.replace("{target}", value))

        # Dedup while preserving order
        seen_dorks: set[str] = set()
        dorks: list[str] = []
        for d in dork_queries:
            if d not in seen_dorks:
                seen_dorks.add(d)
                dorks.append(d)

        log_lines: list[str] = []
        RESULTS_PER_PAGE = 10   # Google returns max 10 per page via SerpAPI

        try:
            async with aiohttp.ClientSession() as session:
                for dork in dorks:
                    encoded_dork = quote_plus(dork)
                    dork_count = 0
                    page = 0

                    while True:
                        # Stop if we've reached the max_results limit for this dork
                        if max_results is not None and dork_count >= max_results:
                            break

                        # How many to request this page
                        remaining = (max_results - dork_count) if max_results is not None else RESULTS_PER_PAGE
                        num = min(remaining, RESULTS_PER_PAGE)
                        start_index = page * RESULTS_PER_PAGE

                        url = (f"https://serpapi.com/search"
                               f"?q={encoded_dork}"
                               f"&api_key={api_key}"
                               f"&num={num}"
                               f"&start={start_index}")
                        try:
                            async with session.get(url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                                resp.raise_for_status()
                                data: dict[str, Any] = await resp.json()
                        except Exception as exc:
                            log_lines.append(f"[error dork={dork} page={page}]: {exc}")
                            break

                        organic_results: list[dict[str, Any]] = data.get("organic_results", [])
                        if not organic_results:
                            break  # no more results for this dork

                        for result in organic_results:
                            result_url = result.get("link", "") or ""
                            if not result_url or result_url in seen_urls:
                                continue
                            seen_urls.add(result_url)
                            item = make_result(
                                "exposure",
                                result_url,
                                source=self.name,
                                dork=dork,
                                title=result.get("title", ""),
                                url=result_url,
                                snippet=result.get("snippet", ""),
                            )
                            items.append(item)
                            log_lines.append(result_url)
                            if on_result:
                                await on_result(item)

                        dork_count += len(organic_results)
                        page += 1

                        # Stop if fewer results than requested — last page
                        if len(organic_results) < num:
                            break

        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=f"SerpAPI error: {exc}",
                duration_s=time.monotonic() - t0,
            )

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - t0,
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
