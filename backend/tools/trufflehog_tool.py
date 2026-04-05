"""TruffleHog tool — secret scanning in public GitHub repos."""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any, Optional

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult


def _org_name(target: str) -> str:
    """Extract org name from domain (e.g. 'example' from 'example.com')."""
    parts = target.lower().split(".")
    return parts[0] if parts else target


class TruffleHogTool(BaseTool):
    name: str = "trufflehog"
    description: str = "Secret scanning in public GitHub repos via TruffleHog"
    category: ToolCategory = ToolCategory.SOCIAL
    requires_ai_filter: bool = False
    input_types: list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.SECRET, DataType.CREDENTIAL]
    phase: int = 0
    api_keys: list = [{'key': 'GITHUB_TOKEN', 'label': 'GitHub Token', 'hint_url': 'https://github.com/settings/tokens'}]
    display_columns: list[str] = ['repo', 'file', 'detector', 'verified', 'raw']

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()
        items: list[dict[str, Any]] = []
        org = _org_name(target)

        # Build command variants to try
        base_args = ["github", f"--org={org}", "--only-verified", "--json"]
        cmds = [
            ["trufflehog"] + base_args,
            ["python3", "-m", "trufflehog"] + base_args,
        ]

        proc: Optional[asyncio.subprocess.Process] = None
        for cmd in cmds:
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                break
            except FileNotFoundError:
                proc = None
                continue

        if proc is None:
            return ToolResult(
                tool=self.name,
                error="trufflehog binary not found",
                duration_s=time.monotonic() - start,
            )

        try:
            assert proc.stdout is not None
            async for raw_line in proc.stdout:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                except json.JSONDecodeError:
                    continue

                # Only emit verified=true results
                if not data.get("Verified", False) and not data.get("verified", False):
                    continue

                # Normalise field names (TruffleHog uses PascalCase in some versions)
                source_meta_raw = data.get("SourceMetadata", data.get("source_metadata", {}))
                source_meta: dict[str, Any] = {}
                if isinstance(source_meta_raw, dict):
                    inner = source_meta_raw.get("Data", source_meta_raw)
                    if isinstance(inner, dict):
                        github_data = inner.get("Github", inner)
                        source_meta = {
                            "repo": github_data.get("repository", github_data.get("repo", "")),
                            "file": github_data.get("file", ""),
                            "line": github_data.get("line", 0),
                        }

                item: dict[str, Any] = {
                    "detector": data.get("DetectorName", data.get("detector", "")),
                    "verified": True,
                    "raw": data.get("Raw", data.get("raw", "")),
                    "source_metadata": source_meta,
                }
                items.append(item)
                if on_result:
                    await on_result(item)

            await proc.wait()

        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=f"trufflehog execution error: {exc}",
                duration_s=time.monotonic() - start,
            )

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
        )

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        """Parse trufflehog JSON output (one JSON object per line)."""
        results: list[dict[str, Any]] = []
        for line in raw.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                data = json.loads(line)
                if data.get("Verified", data.get("verified", False)):
                    results.append(data)
            except json.JSONDecodeError:
                continue
        return results

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ""
