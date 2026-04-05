"""AI false-positive filtering via litellm (OpenAI / Anthropic / Ollama compatible)."""

from __future__ import annotations

import json
import logging
from typing import Any

import litellm

from ai.prompts import JSON_FORMAT_REMINDER, SYSTEM_PROMPT
from config import AI_API_KEY, AI_BASE_URL, AI_MODEL, AI_TIMEOUT

logger = logging.getLogger(__name__)

# Silence noisy litellm logs unless debugging
litellm.suppress_debug_info = True


class FilterResult:
    """Structured output from the AI filter."""

    def __init__(
        self,
        keep: list[int],
        filtered: list[int],
        reason: str,
        raw_response: str = "",
    ) -> None:
        self.keep = keep
        self.filtered = filtered
        self.reason = reason
        self.raw_response = raw_response

    @property
    def kept_count(self) -> int:
        return len(self.keep)

    @property
    def filtered_count(self) -> int:
        return len(self.filtered)


async def run_ai_filter(
    tool_name: str,
    results: list[dict[str, Any]],
    prompt: str,
) -> FilterResult:
    """
    Send *results* to the configured LLM and return a FilterResult.

    On any error (LLM unavailable, bad JSON, etc.) the function returns a
    FilterResult that keeps everything, so scans are never blocked by AI issues.
    """
    if not results:
        return FilterResult(keep=[], filtered=[], reason="No results to filter")

    full_prompt = prompt + JSON_FORMAT_REMINDER

    try:
        response = await litellm.acompletion(
            model=AI_MODEL,
            messages=[
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": full_prompt},
            ],
            api_key=AI_API_KEY,
            api_base=AI_BASE_URL,
            timeout=AI_TIMEOUT,
            temperature=0.1,
        )
        raw = response.choices[0].message.content or ""
        return _parse_filter_response(raw, results)

    except litellm.exceptions.AuthenticationError as exc:
        logger.warning("[ai_filter] Authentication error for %s: %s", tool_name, exc)
        return _keep_all(results, reason=f"AI auth error: {exc}")
    except litellm.exceptions.APIConnectionError as exc:
        logger.warning("[ai_filter] Cannot reach AI backend for %s: %s", tool_name, exc)
        return _keep_all(results, reason=f"AI unreachable: {exc}")
    except Exception as exc:  # noqa: BLE001
        logger.warning("[ai_filter] Unexpected error for %s: %s", tool_name, exc)
        return _keep_all(results, reason=f"AI error: {exc}")


def _parse_filter_response(raw: str, results: list[dict[str, Any]]) -> FilterResult:
    """Parse the LLM JSON response into a FilterResult."""
    raw = raw.strip()
    # Strip markdown code fences if present
    if raw.startswith("```"):
        lines = raw.splitlines()
        raw = "\n".join(
            l for l in lines if not l.startswith("```")
        ).strip()

    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        logger.warning("[ai_filter] Failed to parse LLM response as JSON: %s\nRaw: %s", exc, raw[:500])
        return _keep_all(results, reason="LLM returned invalid JSON — keeping all results")

    keep: list[int] = data.get("keep", [])
    filtered: list[int] = data.get("filtered", [])
    reason: str = data.get("reason", "")

    # Validate indices
    valid_range = range(len(results))
    keep = [i for i in keep if i in valid_range]
    filtered = [i for i in filtered if i in valid_range]

    # If AI gave us nothing sensible, keep everything
    if not keep and not filtered:
        return _keep_all(results, reason=reason or "LLM returned empty lists — keeping all")

    return FilterResult(keep=keep, filtered=filtered, reason=reason, raw_response=raw)


def _keep_all(results: list[dict[str, Any]], reason: str = "") -> FilterResult:
    return FilterResult(
        keep=list(range(len(results))),
        filtered=[],
        reason=reason,
    )
