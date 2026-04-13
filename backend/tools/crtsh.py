"""crt.sh tool — Certificate Transparency log lookup (passive)."""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any, Optional

import urllib.request
import urllib.error

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult

logger = logging.getLogger(__name__)

CRTSH_MAX_RETRIES = 4
CRTSH_RETRY_DELAYS = [2, 5, 15, 30]  # seconds between attempts


class CrtshTool(BaseTool):
    name: str = "crtsh"
    supports_lambda: bool = False  # crt.sh rate-limits AWS IPs — run locally
    description: str = "Certificate Transparency log lookup via crt.sh"
    category: ToolCategory = ToolCategory.PASSIVE_RECON
    requires_ai_filter: bool = False
    input_types: list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.DOMAIN]
    phase: int = 1
    display_columns: list[str] = ['host', 'issuer', 'not_before', 'not_after']

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        items: list[dict[str, Any]] = []
        start = time.monotonic()

        url = f"https://crt.sh/?q=%.{target}&output=json"

        raw = None
        last_error = None
        for attempt in range(CRTSH_MAX_RETRIES):
            try:
                raw = await asyncio.get_event_loop().run_in_executor(None, self._fetch, url)
                break  # success
            except Exception as exc:
                last_error = exc
                if attempt < CRTSH_MAX_RETRIES - 1:
                    delay = CRTSH_RETRY_DELAYS[attempt]
                    logger.warning(
                        "[crtsh] attempt %d/%d failed: %s — retrying in %ds",
                        attempt + 1, CRTSH_MAX_RETRIES, exc, delay,
                    )
                    await asyncio.sleep(delay)
                else:
                    logger.error("[crtsh] all %d attempts failed: %s", CRTSH_MAX_RETRIES, exc)

        if raw is None:
            return ToolResult(
                tool=self.name,
                error=f"crt.sh request failed after {CRTSH_MAX_RETRIES} attempts: {last_error}",
                duration_s=time.monotonic() - start,
            )

        try:
            entries = json.loads(raw)
        except json.JSONDecodeError as exc:
            return ToolResult(
                tool=self.name,
                error=f"Failed to parse crt.sh response: {exc}",
                duration_s=time.monotonic() - start,
            )

        seen: set[str] = set()
        for entry in entries:
            name_value = entry.get("name_value", "")
            # name_value can contain newline-separated names
            for name in name_value.splitlines():
                name = name.strip().lower()
                # Filter out wildcards, already-seen, and out-of-scope entries
                if not name or name.startswith("*") or name in seen:
                    continue
                if name != target and not name.endswith(f".{target}"):
                    continue
                seen.add(name)
                item: dict[str, Any] = {
                    "host": name,
                    "issuer": entry.get("issuer_name", ""),
                    "not_before": entry.get("not_before", ""),
                    "not_after": entry.get("not_after", ""),
                }
                items.append(item)
                if on_result:
                    await on_result(item)

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
        )

    def _fetch(self, url: str) -> str:
        req = urllib.request.Request(url, headers={"User-Agent": "osint-pipeline/1.0"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            return resp.read().decode("utf-8", errors="replace")

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        """Not used (HTTP-based tool), but required by ABC."""
        try:
            entries = json.loads(raw)
        except json.JSONDecodeError:
            return []
        seen: set[str] = set()
        results: list[dict[str, Any]] = []
        for entry in entries:
            name_value = entry.get("name_value", "")
            for name in name_value.splitlines():
                name = name.strip().lower()
                if not name or name.startswith("*") or name in seen:
                    continue
                # parse_output doesn't have target context — skip scope filter here
                seen.add(name)
                results.append({
                    "host": name,
                    "issuer": entry.get("issuer_name", ""),
                    "not_before": entry.get("not_before", ""),
                    "not_after": entry.get("not_after", ""),
                })
        return results
