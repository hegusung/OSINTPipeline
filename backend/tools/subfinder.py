"""Subfinder tool — passive subdomain enumeration."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, Optional

from config import SUBFINDER_BIN
from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult


class SubfinderTool(BaseTool):
    name: str = "subfinder"
    description: str = "Passive subdomain enumeration via subfinder"
    category: ToolCategory = ToolCategory.ACTIVE_RECON
    requires_ai_filter: bool = False
    dependencies: list[str] = []
    input_types: list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.DOMAIN]
    phase: int = 0
    display_columns: list[str] = ['host', 'source']

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        items: list[dict[str, Any]] = []
        start = time.monotonic()

        async def handle_line(line: str) -> None:
            parsed = await self._parse_line(line)
            if parsed:
                items.append(parsed)
                if on_result:
                    await on_result(parsed)

        cmd = [SUBFINDER_BIN, "-d", target, "-silent", "-json", "-recursive"]
        _raw_stdout = ''
        _raw_stderr = ''
        try:
            _raw_stdout, returncode, _raw_stderr = await self._stream_subprocess(cmd, handle_line)
        except FileNotFoundError:
            return ToolResult(
                tool=self.name,
                error=f"Binary not found: {SUBFINDER_BIN}",
                duration_s=time.monotonic() - start,
            )
        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=str(exc),
                duration_s=time.monotonic() - start,
            )

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
            raw_stdout=_raw_stdout,
            raw_stderr=_raw_stderr,
        )

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for line in raw.splitlines():
            parsed = await self._parse_line(line)
            if parsed:
                results.append(parsed)
        return results

    async def _parse_line(self, line: str) -> Optional[dict[str, Any]]:
        line = line.strip()
        if not line:
            return None
        try:
            obj = json.loads(line)
            # subfinder -json outputs: {"host": "sub.example.com", "input": "example.com", "source": [...]}
            return {
                "host": obj.get("host", obj.get("subdomain", "")),
                "input": obj.get("input", ""),
                "source": obj.get("source", []),
            }
        except json.JSONDecodeError:
            # Fallback: plain text line (subfinder sometimes outputs bare hostnames)
            if line and "." in line:
                return {"host": line, "input": "", "source": []}
        return None

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ""  # subfinder results don't need AI filtering
