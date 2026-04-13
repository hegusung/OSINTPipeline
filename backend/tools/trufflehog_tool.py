"""TruffleHog tool — secret scanning in public GitHub repos."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import time
from typing import Any, Optional

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult, make_result


def _org_name(target: str) -> str:
    """Extract org name from domain (e.g. 'example' from 'example.com')."""
    parts = target.lower().split(".")
    return parts[0] if parts else target


class TruffleHogTool(BaseTool):
    supports_lambda: bool = False
    name: str = "trufflehog"
    description: str = "Secret scanning in public GitHub repos via TruffleHog"
    category: ToolCategory = ToolCategory.SOCIAL
    requires_ai_filter: bool = False
    input_types: list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.SECRET, DataType.CREDENTIAL]
    phase: int = 0
    api_keys: list = [{'key': 'GITHUB_TOKEN', 'label': 'GitHub Token', 'hint_url': 'https://github.com/settings/tokens'}]
    options: list = [
        {
            "key": "finding_mode",
            "label": "Findings mode",
            "type": "select",
            "default": "verified_only",
            "choices": [
                {"value": "verified_only", "label": "verified findings only"},
                {"value": "all", "label": "all findings"},
            ],
        }
    ]
    display_columns: list[str] = ['repo', 'file', 'line', 'detector', 'verified', 'raw_preview']

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()
        items: list[dict[str, Any]] = []
        org = _org_name(target)
        print(f"[trufflehog] target={target} org={org}", flush=True)

        finding_mode = context.get("_tool_options", {}).get(self.name, {}).get("finding_mode", "verified_only")
        verified_only = (finding_mode != "all")

        # Build command variants to try
        base_args = ["github", f"--org={org}", "--json"]
        if verified_only:
            base_args.insert(2, "--only-verified")
        env = os.environ.copy()
        print(f"[trufflehog] finding_mode={finding_mode} verified_only={verified_only}", flush=True)
        cmds = [
            ["trufflehog"] + base_args,
            ["python3", "-m", "trufflehog"] + base_args,
        ]

        token = context.get("_settings", {}).get("GITHUB_TOKEN") if isinstance(context.get("_settings"), dict) else None
        if not token:
            try:
                import settings_cache
                token = await settings_cache.get("GITHUB_TOKEN")
            except Exception:
                token = None
        if token:
            env["GITHUB_TOKEN"] = token

        proc: Optional[asyncio.subprocess.Process] = None
        for cmd in cmds:
            try:
                proc = await asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                    env=env,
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

        stderr_text = ""
        try:
            assert proc.stdout is not None
            assert proc.stderr is not None

            async def _read_stderr() -> str:
                data = await proc.stderr.read()
                return data.decode("utf-8", errors="replace")

            stderr_task = asyncio.create_task(_read_stderr())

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

                detector = data.get("DetectorName", data.get("detector", ""))
                raw_secret = data.get("Raw", data.get("raw", "")) or ""
                raw_hash = hashlib.sha256(raw_secret.encode("utf-8", errors="ignore")).hexdigest() if raw_secret else ""
                raw_preview = (raw_secret[:4] + "…" + raw_secret[-4:]) if len(raw_secret) > 10 else (raw_secret[:2] + "…" if raw_secret else "")
                repo = source_meta.get("repo", "")
                file_path = source_meta.get("file", "")
                line_no = source_meta.get("line", 0)
                primary_value = ":".join(str(x) for x in (repo, file_path, line_no, detector, raw_hash) if x)
                item = make_result(
                    "secret",
                    primary_value,
                    source=self.name,
                    repo=repo,
                    file=file_path,
                    line=line_no,
                    detector=detector,
                    verified=True,
                    raw_preview=raw_preview,
                    raw_sha256=raw_hash,
                    secret_redacted=True,
                )
                items.append(item)
                if on_result:
                    await on_result(item)

            await proc.wait()
            stderr_text = await stderr_task
            print(f"[trufflehog] returncode={proc.returncode} items={len(items)} stderr_len={len(stderr_text)}", flush=True)
            if stderr_text.strip():
                print(f"[trufflehog] stderr={stderr_text[:500]}", flush=True)

        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=f"trufflehog execution error: {exc}",
                duration_s=time.monotonic() - start,
            )

        error = None
        if (proc.returncode or 0) != 0 and not items:
            error = f"trufflehog exited with code {proc.returncode}: {stderr_text[:300]}"
        elif (proc.returncode or 0) != 0:
            error = f"trufflehog exited with code {proc.returncode} but produced partial results"

        return ToolResult(
            tool=self.name,
            items=items,
            error=error,
            duration_s=time.monotonic() - start,
            raw_stderr=stderr_text,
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
