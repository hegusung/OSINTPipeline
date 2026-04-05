"""LinkedIn recon tool — employee discovery via Google dorking."""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any, Optional
from urllib.parse import quote_plus

import aiohttp

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult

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
    # Strip trailing "| LinkedIn" or "- LinkedIn"
    cleaned = re.sub(r"\s*[|\-]\s*LinkedIn.*$", "", raw, flags=re.IGNORECASE).strip()
    parts = [p.strip() for p in re.split(r"\s+-\s+", cleaned)]
    name = parts[0] if parts else raw
    title = parts[1] if len(parts) > 1 else ""
    return name, title


class LinkedInReconTool(BaseTool):
    name: str = "linkedin_recon"
    description: str = "LinkedIn employee discovery via Google dorking (no API needed)"
    category: ToolCategory = ToolCategory.SOCIAL
    requires_ai_filter: bool = False
    input_types: list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.PERSON]
    phase: int = 0
    display_columns: list[str] = ['name', 'title', 'linkedin_url', 'source_dork']

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()
        items: list[dict[str, Any]] = []
        company = _company_name(target)

        dorks = [
            f'site:linkedin.com/in "{target}" employee',
            f'site:linkedin.com/in "{company}"',
        ]

        headers = {
            "User-Agent": _USER_AGENT,
            "Accept-Language": "en-US,en;q=0.9",
        }

        try:
            async with aiohttp.ClientSession(headers=headers) as session:
                for i, dork in enumerate(dorks):
                    if i > 0:
                        await asyncio.sleep(2)

                    url = f"https://www.google.com/search?q={quote_plus(dork)}&num=20"
                    try:
                        async with session.get(
                            url, timeout=aiohttp.ClientTimeout(total=20)
                        ) as resp:
                            if resp.status == 429:
                                items.append(
                                    {
                                        "type": "error",
                                        "message": f"Google rate-limited (429) on dork: {dork}",
                                        "source_dork": dork,
                                    }
                                )
                                continue

                            html = await resp.text()

                            # Check for CAPTCHA
                            lower_html = html.lower()
                            if any(marker in lower_html for marker in _CAPTCHA_MARKERS):
                                items.append(
                                    {
                                        "type": "error",
                                        "message": f"Google CAPTCHA triggered on dork: {dork}",
                                        "source_dork": dork,
                                    }
                                )
                                continue

                            parsed = _parse_linkedin_results(html, dork)
                            for item in parsed:
                                items.append(item)
                                if on_result:
                                    await on_result(item)

                    except asyncio.TimeoutError:
                        items.append(
                            {
                                "type": "error",
                                "message": f"Timeout on dork: {dork}",
                                "source_dork": dork,
                            }
                        )
                    except aiohttp.ClientError as exc:
                        items.append(
                            {
                                "type": "error",
                                "message": f"Request error on dork {dork}: {exc}",
                                "source_dork": dork,
                            }
                        )

        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=f"linkedin_recon unexpected error: {exc}",
                duration_s=time.monotonic() - start,
            )

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
        )

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        """Not used — results parsed directly from HTTP responses."""
        return []

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ""
