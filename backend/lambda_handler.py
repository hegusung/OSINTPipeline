"""
AWS Lambda entry point.
Deployed as a container image from the same Dockerfile.
Invoked with:  {"tool": "subfinder", "target": "example.com", "context": {...}, "env": {...}}
Returns:       {"items": [...], "error": null, "raw_stdout": "...", "raw_stderr": "..."}
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from typing import Any

# Configure logging so Python log output appears in CloudWatch
logging.basicConfig(
    level=logging.INFO,
    format="%(levelname)s\t%(name)s\t%(message)s",
    stream=sys.stdout,
    force=True,
)


def handler(event: dict[str, Any], context: Any) -> dict[str, Any]:
    # Inject forwarded env vars (API keys, etc.)
    for k, v in event.get("env", {}).items():
        if v:
            os.environ[k] = v

    tool_name:       str            = event["tool"]
    target:          str            = event["target"]
    ctx_snapshot:    dict[str, Any] = event.get("context", {})

    return asyncio.run(_run(tool_name, target, ctx_snapshot))


async def _run(tool_name: str, target: str, ctx_snapshot: dict[str, Any]) -> dict[str, Any]:
    import time
    sys.path.insert(0, "/app/backend")

    try:
        from tools import REGISTRY
    except Exception as e:
        return {"items": [], "error": f"Failed to load registry: {e}", "raw_stdout": "", "raw_stderr": ""}

    tool = REGISTRY.get(tool_name)
    if not tool:
        return {"items": [], "error": f"Unknown tool: {tool_name}", "raw_stdout": "", "raw_stderr": ""}

    items: list[dict[str, Any]] = []
    start = time.monotonic()

    async def collect(item: dict[str, Any]) -> None:
        items.append(item)

    try:
        result = await tool.run(target, ctx_snapshot, on_result=collect)
        return {
            "items":      result.items or items,
            "error":      result.error,
            "raw_stdout": result.raw_stdout,
            "raw_stderr": result.raw_stderr,
            "duration_s": result.duration_s,
        }
    except Exception as exc:
        return {
            "items":      items,
            "error":      str(exc),
            "raw_stdout": "",
            "raw_stderr": str(exc),
            "duration_s": time.monotonic() - start,
        }
