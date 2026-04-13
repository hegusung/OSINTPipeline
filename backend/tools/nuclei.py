"""Nuclei tool — vulnerability scanning with AI-assisted false-positive filtering."""

from __future__ import annotations

import asyncio
import json
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from config import DATA_DIR, NUCLEI_BIN
from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult


class NucleiTool(BaseTool):
    name: str = "nuclei"
    description: str = "Vulnerability scanning — medium / high / critical severity findings"
    category: ToolCategory = ToolCategory.VULNERABILITY
    requires_ai_filter: bool = True
    dependencies: list[str] = ["httpx"]
    input_types: list[DataType] = [DataType.URL, DataType.HTTP_DATA]
    output_types: list[DataType] = [DataType.VULN]
    phase: int = 6
    display_columns: list[str] = ['severity', 'name', 'template_id', 'url', 'matcher_name']
    severity_column: str = "severity"
    lambda_strategy: str = "single"   # generate_invocations() handles per-item dispatch

    async def generate_invocations(self, target: str, inputs: list, context: dict):
        for item in inputs:
            yield {"item": item}

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        items: list[dict[str, Any]] = []
        start = time.monotonic()

        # Build list of URLs — from payload (per-item dispatch) or full context
        payload = context.get("_invocation_payload")
        if payload and "item" in payload:
            item = payload["item"]
            url = item.get("url") or item.get("value") or item.get("host") or ""
            urls = [url] if url else []
        else:
            urls = self._build_url_list(target, context)
        if not urls:
            return ToolResult(
                tool=self.name,
                items=[],
                error="No URLs to scan — run httpx or subfinder first",
                duration_s=time.monotonic() - start,
            )

        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            suffix=".txt",
            dir=DATA_DIR,
            delete=False,
            prefix="nuclei_input_",
        ) as f:
            f.write("\n".join(urls))
            input_file = f.name

        async def handle_line(line: str) -> None:
            parsed = await self._parse_line(line)
            if parsed:
                items.append(parsed)
                if on_result:
                    await on_result(parsed)

        cmd = [
            NUCLEI_BIN,
            "-l", input_file,
            "-json",
            "-severity", "medium,high,critical",
            "-silent",
        ]

        _raw_stdout = ''
        _raw_stderr = ''
        try:
            _raw_stdout, returncode, _raw_stderr = await self._stream_subprocess(cmd, handle_line)
        except FileNotFoundError:
            return ToolResult(
                tool=self.name,
                error=f"Binary not found: {NUCLEI_BIN}",
                duration_s=time.monotonic() - start,
            )
        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=str(exc),
                duration_s=time.monotonic() - start,
            )
        finally:
            Path(input_file).unlink(missing_ok=True)

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
            raw_stdout=_raw_stdout,
            raw_stderr=_raw_stderr,
        )

    def _build_url_list(self, target: str, context: dict[str, Any]) -> list[str]:
        # Prefer httpx URLs (already probed, have real status codes)
        httpx_items: list[dict[str, Any]] = context.get("httpx", [])
        if httpx_items:
            return [item["url"] for item in httpx_items if item.get("url")]

        # Fall back to subfinder hosts
        subfinder_items: list[dict[str, Any]] = context.get("subfinder", [])
        if subfinder_items:
            return [item["host"] for item in subfinder_items if item.get("host")]

        return [target]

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
            info = obj.get("info", {})
            return {
                "template_id": obj.get("template-id", ""),
                "name": info.get("name", ""),
                "severity": info.get("severity", ""),
                "description": info.get("description", ""),
                "url": obj.get("matched-at", obj.get("host", "")),
                "type": obj.get("type", ""),
                "tags": info.get("tags", []),
                "reference": info.get("reference", []),
                "matcher_name": obj.get("matcher-name", ""),
                "extracted_results": obj.get("extracted-results", []),
            }
        except json.JSONDecodeError:
            return None

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        results_json = json.dumps(results, indent=2)
        return f"""You are a senior penetration tester reviewing automated vulnerability scan results.
Your task is to identify FALSE POSITIVES in the following Nuclei scan findings.

A false positive is a finding that is NOT a real vulnerability — e.g.:
- Generic informational templates that fired incorrectly
- Tech fingerprints mistakenly classified as vulnerabilities
- Findings with no real security impact
- Duplicate or noise results

Return ONLY valid JSON in this exact format, no other text:
{{
  "keep": [<list of finding indices (0-based) that are REAL findings>],
  "filtered": [<list of finding indices (0-based) that are FALSE POSITIVES>],
  "reason": "<brief explanation of your filtering decisions>"
}}

Nuclei findings to review:
{results_json}
"""
