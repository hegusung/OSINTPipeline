"""LinkedIn recon tool — employee discovery via Google dorking."""

from __future__ import annotations

import asyncio
import re
import settings_cache
import time
from typing import Any, Optional
from urllib.parse import quote_plus

import aiohttp

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult, make_result

_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36"
)

# Detect CAPTCHA / rate-limit pages
_CAPTCHA_MARKERS = [
    "unusual traffic",
    "captcha",
    "verify you're not a robot",
    "our systems have detected",
]


def _company_name(target: str) -> str:
    """Extract company name from domain (e.g. 'example' from 'example.com')."""
    parts = target.lower().split(".")
    return parts[0] if parts else target


def _parse_linkedin_results(html: str, dork: str) -> list[dict[str, Any]]:
    """Extract LinkedIn profile links and names from Google search HTML."""
    results: list[dict[str, Any]] = []
    seen: set[str] = set()

    # Find <a href="https://www.linkedin.com/in/...">...<h3>...</h3>...</a>
    # Google result block: <a href="..."><h3>Title</h3></a>
    # We match anchor tags containing linkedin.com/in and extract nested h3 text
    anchor_pattern = re.compile(
        r'<a[^>]+href=["\']([^"\']*linkedin\.com/in[^"\']*)["\'][^>]*>(.*?)</a>',
        re.IGNORECASE | re.DOTALL,
    )
    h3_pattern = re.compile(r"<h3[^>]*>(.*?)</h3>", re.IGNORECASE | re.DOTALL)
    tag_strip = re.compile(r"<[^>]+>")

    for m in anchor_pattern.finditer(html):
        url = m.group(1)
        inner = m.group(2)
        h3_match = h3_pattern.search(inner)
        if not h3_match:
            continue

        raw_title = tag_strip.sub("", h3_match.group(1)).strip()
        if not raw_title or url in seen:
            continue
        seen.add(url)

        # Parse "Name - Title - Company | LinkedIn" format
        name, title = _parse_name_title(raw_title)

        results.append(
            {
                "name": name,
                "title": title,
                "linkedin_url": url,
                "source_dork": dork,
            }
        )

    return results


def _parse_name_title(raw: str) -> tuple[str, str]:
    """Parse 'Name - Title - Company | LinkedIn' into (name, title)."""
    cleaned = re.sub(r"\s*[|\-]\s*LinkedIn.*$", "", raw, flags=re.IGNORECASE).strip()
    parts = [p.strip() for p in re.split(r"\s+-\s+", cleaned)]
    name = parts[0] if parts else raw
    title = parts[1] if len(parts) > 1 else ""
    return name, title


def _split_person_name(full_name: str) -> tuple[str, str, str]:
    cleaned = (full_name or "").strip()
    if not cleaned:
        return "", "", ""
    parts = [p for p in cleaned.split() if p]
    if len(parts) == 1:
        return parts[0], "", cleaned
    first = parts[0]
    last = " ".join(parts[1:])
    return first, last, cleaned


class LinkedInReconTool(BaseTool):
    supports_lambda: bool = False
    name: str = "linkedin_recon"
    description: str = "LinkedIn employee discovery via Google dorking (no API needed)"
    category: ToolCategory = ToolCategory.SOCIAL
    requires_ai_filter: bool = False
    input_types: list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.PERSON]
    phase: int = 0
    display_columns: list[str] = ['last_name', 'first_name', 'role', 'email', 'source', 'confidence', 'name', 'linkedin_url']
    api_keys: list = [{'key': 'SERPAPI_KEY', 'label': 'SerpAPI Key', 'hint_url': 'https://serpapi.com/manage-api-key'}]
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
        start = time.monotonic()
        items: list[dict[str, Any]] = []
        warnings: list[str] = []
        log_lines: list[str] = []
        seen_values: set[str] = set()
        company = _company_name(target)

        async def emit(item: dict[str, Any]) -> None:
            value = item.get("value", "")
            if value and value in seen_values:
                return
            if value:
                seen_values.add(value)
            items.append(item)
            if on_result:
                await on_result(item)

        dorks = [
            f'site:linkedin.com/in "{target}" employee',
            f'site:linkedin.com/in "{company}"',
        ]

        max_results_opt = context.get("_tool_options", {}).get(self.name, {}).get("max_results", "100")
        if max_results_opt == "all":
            max_results = None
        else:
            max_results = int(max_results_opt)

        headers = {
            "User-Agent": _USER_AGENT,
            "Accept-Language": "en-US,en;q=0.9",
        }
        serpapi_key = await settings_cache.get("SERPAPI_KEY")
        log_lines.append(f"SERPAPI configured={'yes' if bool(serpapi_key) else 'no'}")
        print(f"[linkedin_recon] target={target} serpapi_configured={'yes' if bool(serpapi_key) else 'no'}", flush=True)

        if not serpapi_key:
            return ToolResult(
                tool=self.name,
                error="SERPAPI_KEY not configured; linkedin_recon now requires SerpAPI for debugging",
                duration_s=time.monotonic() - start,
                raw_stdout='\n'.join(log_lines),
            )

        try:
            async with aiohttp.ClientSession(headers=headers) as session:
                for i, dork in enumerate(dorks):
                    if i > 0:
                        await asyncio.sleep(2)

                    try:
                        collected = 0
                        page = 0
                        page_size = 10  # Google/SerpAPI organic_results are page-sized, typically 10
                        while True:
                            if max_results is not None and collected >= max_results:
                                break
                            remaining = (max_results - collected) if max_results is not None else page_size
                            num = min(remaining, page_size)
                            start_index = page * page_size
                            log_lines.append(f"dork={dork} path=serpapi attempt={page + 1} start={start_index} num={num}")
                            print(f"[linkedin_recon] dork={dork} path=serpapi attempt={page + 1} start={start_index} num={num}", flush=True)
                            serp_url = (
                                "https://serpapi.com/search"
                                f"?q={quote_plus(dork)}"
                                f"&api_key={serpapi_key}"
                                f"&num={num}"
                                f"&start={start_index}"
                            )
                            async with session.get(serp_url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                                log_lines.append(f"dork={dork} path=serpapi status={resp.status} start={start_index}")
                                print(f"[linkedin_recon] dork={dork} path=serpapi status={resp.status} start={start_index}", flush=True)
                                resp.raise_for_status()
                                data = await resp.json()
                            search_info = data.get("search_information", {}) if isinstance(data, dict) else {}
                            organic_results = data.get("organic_results", []) or []
                            total_results = search_info.get("total_results")
                            log_lines.append(f"dork={dork} path=serpapi organic_results={len(organic_results)} total_results={total_results} start={start_index}")
                            print(f"[linkedin_recon] dork={dork} path=serpapi organic_results={len(organic_results)} total_results={total_results} start={start_index}", flush=True)
                            if not organic_results:
                                break
                            linkedin_hits = 0
                            for result in organic_results:
                                link = result.get("link", "") or ""
                                if "linkedin.com/in/" not in link:
                                    continue
                                linkedin_hits += 1
                                title_raw = result.get("title", "") or ""
                                name, title = _parse_name_title(title_raw)
                                first_name, last_name, full_name = _split_person_name(name)
                                person = make_result(
                                    "person",
                                    link or f"{full_name.lower()}|{target.lower()}",
                                    source=self.name,
                                    name=full_name,
                                    first_name=first_name,
                                    last_name=last_name,
                                    role=title,
                                    email="",
                                    linkedin_url=link,
                                    source_dork=dork,
                                    confidence="medium",
                                )
                                await emit(person)
                            log_lines.append(f"dork={dork} path=serpapi linkedin_hits={linkedin_hits} start={start_index}")
                            print(f"[linkedin_recon] dork={dork} path=serpapi linkedin_hits={linkedin_hits} start={start_index}", flush=True)
                            collected += len(organic_results)
                            if len(organic_results) < page_size:
                                break
                            page += 1
                    except Exception as exc:
                        log_lines.append(f"dork={dork} path=serpapi failed={exc}")
                        print(f"[linkedin_recon] dork={dork} path=serpapi failed={exc}", flush=True)
                        warnings.append(f"SerpAPI failed for dork {dork}: {exc}")

        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=f"linkedin_recon unexpected error: {exc}",
                duration_s=time.monotonic() - start,
            )

        return ToolResult(
            tool=self.name,
            items=items,
            error='; '.join(warnings) if warnings else None,
            duration_s=time.monotonic() - start,
            raw_stdout='\n'.join(log_lines),
        )

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        """Not used — results parsed directly from HTTP responses."""
        return []

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ""
