"""Lambda executor — runs OSINT tools via Lambda (remote) or Lambda RIE (local)."""
from __future__ import annotations

import asyncio
import json
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import settings_cache

# Dedicated thread pool for boto3 (blocking I/O) — sized for max Lambda concurrency.
# Default ThreadPoolExecutor = min(32, cpu+4) = 8 on Pi 5, not enough for 10+ parallel calls.
# Configurable via pipeline_config.LAMBDA_BOTO3_THREADS.
try:
    from pipeline_config import LAMBDA_BOTO3_THREADS as _max_boto3_threads
except ImportError:
    _max_boto3_threads = 32

_boto3_executor = ThreadPoolExecutor(max_workers=_max_boto3_threads, thread_name_prefix="boto3")


# ── Mode detection ────────────────────────────────────────────────────────────

async def get_mode() -> str:
    """Return 'remote', 'local', or 'disabled'."""
    # DB setting takes precedence over pipeline_config default
    mode = await settings_cache.get("LAMBDA_MODE", "")
    if mode in ("remote", "local", "disabled"):
        return mode
    # Fall back to pipeline_config
    try:
        from pipeline_config import LAMBDA_MODE
        return LAMBDA_MODE
    except ImportError:
        return "remote"


async def is_enabled() -> bool:
    return await get_mode() != "disabled"


# ── Payload builder ───────────────────────────────────────────────────────────

async def _build_payload(
    tool_name: str,
    target: str,
    context_snapshot: dict[str, Any],
) -> bytes:
    # Collect all API key setting names declared by all tools
    from tools import REGISTRY
    all_api_key_names: set[str] = set()
    for tool in REGISTRY.values():
        for entry in getattr(tool, "api_keys", []):
            if entry.get("key"):
                all_api_key_names.add(entry["key"])

    # Also include the legacy hardcoded keys
    all_api_key_names.update([
        "SHODAN_API_KEY", "SERPAPI_KEY", "HUNTER_API_KEY",
        "GITHUB_TOKEN", "LEAKIX_API_KEY",
    ])

    # Fetch all values (skip empty ones to keep payload lean)
    env: dict[str, str] = {}
    for key in all_api_key_names:
        value = await settings_cache.get(key)
        if value:
            env[key] = value

    return json.dumps({
        "tool":    tool_name,
        "target":  target,
        "context": context_snapshot,
        "env":     env,
    }).encode()


def _parse_response(body: dict[str, Any], duration: float) -> dict[str, Any]:
    if "statusCode" in body:
        body = json.loads(body.get("body", "{}"))
    return {
        "items":      body.get("items", []),
        "error":      body.get("error"),
        "raw_stdout": body.get("raw_stdout", ""),
        "raw_stderr": body.get("raw_stderr", ""),
        "duration_s": body.get("duration_s", duration),
    }


# ── Remote invocation (boto3 → AWS Lambda) ────────────────────────────────────

async def _invoke_remote(
    tool_name: str,
    target: str,
    context_snapshot: dict[str, Any],
) -> dict[str, Any]:
    import lambda_deploy
    deployed, deploy_msg = await lambda_deploy.ensure_deployed()
    if not deployed:
        return {"items": [], "error": f"Lambda not available: {deploy_msg}",
                "raw_stdout": "", "raw_stderr": deploy_msg}

    access_key = await settings_cache.get("AWS_ACCESS_KEY_ID")
    secret_key = await settings_cache.get("AWS_SECRET_ACCESS_KEY")
    region     = await settings_cache.get("AWS_REGION", "eu-west-1")
    func_name  = await settings_cache.get("AWS_LAMBDA_FUNCTION_NAME", "osint-pipeline-runner")

    if not access_key or not secret_key:
        return {"items": [], "error": "AWS credentials not configured",
                "raw_stdout": "", "raw_stderr": ""}

    payload = await _build_payload(tool_name, target, context_snapshot)

    try:
        import boto3  # type: ignore
    except ImportError:
        return {"items": [], "error": "boto3 not installed",
                "raw_stdout": "", "raw_stderr": ""}

    def _invoke() -> dict[str, Any]:
        from botocore.config import Config  # type: ignore
        client = boto3.client(
            "lambda",
            region_name=region,
            aws_access_key_id=access_key,
            aws_secret_access_key=secret_key,
            config=Config(read_timeout=900, connect_timeout=10, retries={"max_attempts": 0}),
        )
        response = client.invoke(
            FunctionName=func_name,
            InvocationType="RequestResponse",
            Payload=payload,
        )
        return json.loads(response["Payload"].read())

    loop = asyncio.get_running_loop()
    start = time.monotonic()
    try:
        body = await loop.run_in_executor(_boto3_executor, _invoke)
        return _parse_response(body, time.monotonic() - start)
    except Exception as exc:
        return {"items": [], "error": f"Lambda invocation failed: {exc}",
                "raw_stdout": "", "raw_stderr": str(exc),
                "duration_s": time.monotonic() - start}


# ── Local invocation (HTTP → Lambda RIE) ─────────────────────────────────────

async def _invoke_local(
    tool_name: str,
    target: str,
    context_snapshot: dict[str, Any],
) -> dict[str, Any]:
    try:
        from pipeline_config import LAMBDA_LOCAL_URL
    except ImportError:
        LAMBDA_LOCAL_URL = "http://osint-lambda:9000/2015-03-31/functions/function/invocations"

    payload = await _build_payload(tool_name, target, context_snapshot)
    start = time.monotonic()

    try:
        import aiohttp  # type: ignore
        async with aiohttp.ClientSession() as session:
            async with session.post(
                LAMBDA_LOCAL_URL,
                data=payload,
                headers={"Content-Type": "application/json"},
                timeout=aiohttp.ClientTimeout(total=900),
            ) as resp:
                body = await resp.json(content_type=None)
        return _parse_response(body, time.monotonic() - start)
    except (aiohttp.ClientConnectorError, aiohttp.ServerConnectionError,
            aiohttp.ClientError, OSError, ConnectionError) as exc:
        return {
            "items": [], "raw_stdout": "", "raw_stderr": str(exc),
            "duration_s": time.monotonic() - start,
            "error": (
                f"Local Lambda container not available at {LAMBDA_LOCAL_URL}. "
                f"Start it with: docker compose --profile local-lambda up osint-lambda -d\n"
                f"({exc})"
            ),
        }
    except Exception as exc:
        return {"items": [], "error": f"Local Lambda invocation failed: {exc}",
                "raw_stdout": "", "raw_stderr": str(exc),
                "duration_s": time.monotonic() - start}


# ── Public interface ──────────────────────────────────────────────────────────

async def invoke_tool(
    tool_name: str,
    target: str,
    context_snapshot: dict[str, Any],
) -> dict[str, Any]:
    """Invoke a tool via Lambda (remote) or RIE (local), based on current mode."""
    mode = await get_mode()
    if mode == "local":
        return await _invoke_local(tool_name, target, context_snapshot)
    elif mode == "remote":
        return await _invoke_remote(tool_name, target, context_snapshot)
    else:
        return {"items": [], "error": "Lambda disabled", "raw_stdout": "", "raw_stderr": ""}
