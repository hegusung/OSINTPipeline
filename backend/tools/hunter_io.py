"""Hunter.io tool — email address discovery via Hunter.io API."""

from __future__ import annotations

import os
import settings_cache
import time
from typing import Any, Optional

import aiohttp

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult


class HunterIoTool(BaseTool):
    name: str = "hunter_io"
    description: str = "Email address discovery via Hunter.io API (requires HUNTER_API_KEY)"
    category: ToolCategory = ToolCategory.SOCIAL
    requires_ai_filter: bool = False
    input_types: list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.EMAIL, DataType.PERSON]
    phase: int = 0
    api_keys: list = [{'key': 'HUNTER_API_KEY', 'label': 'Hunter.io API Key', 'hint_url': 'https://hunter.io/api-keys'}]
    display_columns: list[str] = ['email', 'first_name', 'last_name', 'position', 'email_type', 'confidence']

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()
        items: list[dict[str, Any]] = []

        api_key = await settings_cache.get("HUNTER_API_KEY")
        if not api_key:
            return ToolResult(
                tool=self.name,
                error="HUNTER_API_KEY environment variable not set",
                duration_s=time.monotonic() - start,
            )

        try:
            async with aiohttp.ClientSession() as session:
                # 1. Domain search
                search_url = (
                    f"https://api.hunter.io/v2/domain-search"
                    f"?domain={target}&api_key={api_key}&limit=100"
                )
                async with session.get(search_url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                    if resp.status != 200:
                        text = await resp.text()
                        return ToolResult(
                            tool=self.name,
                            error=f"Hunter.io domain-search returned HTTP {resp.status}: {text[:200]}",
                            duration_s=time.monotonic() - start,
                        )
                    data = await resp.json()

                emails_data: list[dict[str, Any]] = (
                    data.get("data", {}).get("emails", []) or []
                )
                for entry in emails_data:
                    item: dict[str, Any] = {
                        "type": "email",
                        "email": entry.get("value", ""),
                        "email_type": entry.get("type", ""),
                        "first_name": entry.get("first_name", ""),
                        "last_name": entry.get("last_name", ""),
                        "position": entry.get("position", ""),
                        "confidence": entry.get("confidence", 0),
                        "linkedin": entry.get("linkedin", ""),
                    }
                    items.append(item)
                    if on_result:
                        await on_result(item)

                # 2. Email count summary
                count_url = (
                    f"https://api.hunter.io/v2/email-count"
                    f"?domain={target}&api_key={api_key}"
                )
                async with session.get(count_url, timeout=aiohttp.ClientTimeout(total=30)) as resp:
                    if resp.status == 200:
                        count_data = await resp.json()
                        meta = count_data.get("data", {})
                        summary: dict[str, Any] = {
                            "type": "summary",
                            "total": meta.get("total", 0),
                            "personal": meta.get("personal_emails", 0),
                            "generic": meta.get("generic_emails", 0),
                        }
                        items.append(summary)
                        if on_result:
                            await on_result(summary)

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
