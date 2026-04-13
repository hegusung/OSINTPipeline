"""Hunter.io tool — email address discovery via Hunter.io API."""

from __future__ import annotations

import settings_cache
import time
from typing import Any, Optional

import aiohttp

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult, make_result


class HunterIoTool(BaseTool):
    supports_lambda: bool = False
    name: str = "hunter_io"
    description: str = "Email address discovery via Hunter.io API (requires HUNTER_API_KEY)"
    category: ToolCategory = ToolCategory.SOCIAL
    requires_ai_filter: bool = False
    input_types: list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.EMAIL, DataType.PERSON]
    phase: int = 0
    api_keys: list = [{'key': 'HUNTER_API_KEY', 'label': 'Hunter.io API Key', 'hint_url': 'https://hunter.io/api-keys'}]
    display_columns: list[str] = ['last_name', 'first_name', 'role', 'email', 'source', 'confidence', 'name', 'linkedin_url']

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()
        items: list[dict[str, Any]] = []
        seen_values: set[str] = set()

        async def emit(item: dict[str, Any]) -> None:
            value = item.get("value", "")
            if value and value in seen_values:
                return
            if value:
                seen_values.add(value)
            items.append(item)
            if on_result:
                await on_result(item)

        def split_name(first: str, last: str, fallback_full: str = "") -> tuple[str, str, str]:
            first = (first or "").strip()
            last = (last or "").strip()
            full = " ".join(x for x in [first, last] if x).strip() or fallback_full.strip()
            return first, last, full

        api_key = await settings_cache.get("HUNTER_API_KEY")
        if not api_key:
            return ToolResult(
                tool=self.name,
                error="HUNTER_API_KEY not configured",
                duration_s=time.monotonic() - start,
            )

        try:
            async with aiohttp.ClientSession() as session:
                # 1. Domain search
                search_url = (
                    f"https://api.hunter.io/v2/domain-search"
                    f"?domain={target}&api_key={api_key}&limit=10"
                )
                async with session.get(search_url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                    if resp.status != 200:
                        text = await resp.text()
                        if resp.status == 401:
                            err = "Hunter.io authentication failed (invalid API key)"
                        elif resp.status == 403:
                            err = "Hunter.io access denied"
                        elif resp.status == 429:
                            err = "Hunter.io rate limit or quota exceeded"
                        else:
                            err = f"Hunter.io domain-search returned HTTP {resp.status}: {text[:200]}"
                        return ToolResult(
                            tool=self.name,
                            error=err,
                            duration_s=time.monotonic() - start,
                        )
                    data = await resp.json()

                emails_data: list[dict[str, Any]] = (
                    data.get("data", {}).get("emails", []) or []
                )
                for entry in emails_data:
                    email = entry.get("value", "") or ""
                    if not email:
                        continue
                    first, last, full_name = split_name(
                        entry.get("first_name", "") or "",
                        entry.get("last_name", "") or "",
                    )
                    role = entry.get("position", "") or ""
                    confidence = entry.get("confidence", 0)
                    linkedin_url = entry.get("linkedin", "") or ""

                    email_item = make_result(
                        "email",
                        email,
                        source=self.name,
                        email=email,
                        email_type=entry.get("type", ""),
                        first_name=first,
                        last_name=last,
                        name=full_name,
                        role=role,
                        confidence=confidence,
                        linkedin_url=linkedin_url,
                    )
                    await emit(email_item)

                    if full_name:
                        person_value = f"{full_name.lower()}|{email.lower()}|{target.lower()}"
                        person_item = make_result(
                            "person",
                            person_value,
                            source=self.name,
                            name=full_name,
                            first_name=first,
                            last_name=last,
                            role=role,
                            email=email,
                            related_email=email,
                            confidence=confidence,
                            linkedin_url=linkedin_url,
                        )
                        await emit(person_item)

                # 2. Email count summary
                count_url = (
                    f"https://api.hunter.io/v2/email-count"
                    f"?domain={target}&api_key={api_key}"
                )
                async with session.get(count_url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                    if resp.status == 200:
                        count_data = await resp.json()
                        meta = count_data.get("data", {})
                        summary = make_result(
                            "exposure",
                            f"hunter-summary:{target}",
                            source=self.name,
                            display=False,
                            kind="summary",
                            total=meta.get("total", 0),
                            personal=meta.get("personal_emails", 0),
                            generic=meta.get("generic_emails", 0),
                            domain=target,
                        )
                        await emit(summary)
                    elif resp.status == 401:
                        return ToolResult(
                            tool=self.name,
                            items=items,
                            error="Hunter.io authentication failed (invalid API key)",
                            duration_s=time.monotonic() - start,
                        )
                    elif resp.status == 429:
                        return ToolResult(
                            tool=self.name,
                            items=items,
                            error="Hunter.io rate limit or quota exceeded",
                            duration_s=time.monotonic() - start,
                        )

        except aiohttp.ClientError as exc:
            return ToolResult(
                tool=self.name,
                error=f"Hunter.io request failed: {exc}",
                duration_s=time.monotonic() - start,
            )
        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=f"hunter_io unexpected error: {exc}",
                duration_s=time.monotonic() - start,
            )

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
        )

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        """Not used — results parsed directly from API JSON."""
        return []

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ""
