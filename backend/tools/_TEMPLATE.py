"""
Tool template — copy this file to create a new OSINT tool.

Naming convention: <toolname>_tool.py  (or just <toolname>.py)
The tool is auto-discovered at startup — no need to edit __init__.py or any JS/CSS.

Quick checklist:
  [x] Rename the class (MyTool → YourTool)
  [x] Set name, description, category, phase
  [x] Set input_types / output_types
  [x] Set display_columns (columns shown in the results table)
  [x] Implement run()
  [x] (Optional) Override generate_invocations() for parallel Lambda dispatch
  [x] Done — restart the container
"""

from __future__ import annotations

import asyncio
import time
from typing import Any, Optional

from tools.base import (
    BaseTool,
    DataType,
    StreamCallback,
    ToolCategory,
    ToolResult,
    make_result,
)


class MyTool(BaseTool):
    # ── Identity ──────────────────────────────────────────────────────────────

    name: str = "my_tool"
    """Unique snake_case identifier. Used as key in REGISTRY and in the UI."""

    description: str = "One-line description shown in the tool picker and Tools page."

    # ── Classification ────────────────────────────────────────────────────────

    category: ToolCategory = ToolCategory.PASSIVE_RECON
    """
    Available categories are auto-built from `backend/pipeline_config.py → TOOL_CATEGORIES`.
    Current defaults include:
      PASSIVE_RECON    — external surface discovery / passive enrichment
      ACTIVE_RECON     — active DNS, HTTP and infrastructure validation
      SOCIAL           — public intel, leaks, people, GitHub, search traces
      VULNERABILITY    — vulnerability scanning
    """

    phase: int = 0
    """
    Execution phase — controls ordering in the pipeline.
    Phase labels/descriptions live in `backend/pipeline_config.py → PHASES`.

    Current defaults are:
      0  Exposure / Public Intel
      1  Surface Discovery
      2  DNS Permutation
      3  DNS Validation
      4  Infra Enrichment
      5  Service Probing
      6  Vulnerability Scan

    All tools in phase N run in parallel.
    Phase N+1 starts only after ALL tools in phase N are done.
    Your tool sees all results from previous phases in `context`.
    """

    # ── I/O types ─────────────────────────────────────────────────────────────

    input_types: list[DataType] = [DataType.DOMAIN]
    """
    What this tool consumes from the pipeline context.
    Available DataType values (tools/base.py):
      DOMAIN, IP, URL, PORT, EMAIL, PERSON,
      DNS_A, DNS_AAAA, DNS_CNAME, DNS_MX, DNS_NS, DNS_TXT,
      HTTP_DATA, WHOIS, VULN, LEAK, SECRET, CREDENTIAL
    Use [] if the tool only needs the base target (e.g. whois).
    """

    output_types: list[DataType] = [DataType.DOMAIN]
    """What this tool produces. Used for documentation and the Tools page DAG."""

    # ── UI hints ──────────────────────────────────────────────────────────────

    display_columns: list[str] = ["host", "source"]
    """
    Columns shown in the results table for this tool.
    These are keys from the `data` dict you emit in run().
    [] = auto (all non-underscore keys in data).
    """

    severity_column: str = ""
    """
    If your tool emits a severity field (e.g. 'severity' with values
    critical/high/medium/low/info), set it here → the UI colors it automatically.
    Example: severity_column = "severity"
    """

    # ── Lambda config ─────────────────────────────────────────────────────────

    supports_lambda: bool = True
    """Set False if the tool can't run inside AWS Lambda (e.g. needs huge disk)."""

    lambda_strategy: str = "single"
    """
    Fallback invocation strategy when generate_invocations() is not defined:
      "single" — one Lambda call with the full context (default, fine for most tools)

    For parallel/chunked dispatch, override generate_invocations() instead (see below).
    """

    lambda_batch_size: int = 100
    """Chunk size used in generate_invocations() when splitting inputs into batches."""

    # ── Optional flags ────────────────────────────────────────────────────────

    requires_ai_filter: bool = False
    """
    Set True to run results through an AI relevance filter after the tool completes.
    Useful for tools that return noisy/generic data (e.g. Google dorks).
    """

    # ── API keys ──────────────────────────────────────────────────────────────

    api_keys: list = []
    """
    API keys required by this tool.
    Declaring them here makes them appear automatically in the Settings page UI.

    Each entry must have:
      - key      : the environment variable / settings key name (e.g. "MY_API_KEY")
      - label    : human-readable label shown in Settings
      - hint_url : (optional) link to the API key management page

    Example:
      api_keys: list = [
          {
              "key":      "MY_SERVICE_API_KEY",
              "label":    "My Service API Key",
              "hint_url": "https://myservice.com/dashboard/api-keys",
          }
      ]

    Important: the key must also be persisted in backend/database.py → SETTINGS_KEYS.

    Read the key at runtime in run():
      from settings_cache import settings_cache
      api_key = await settings_cache.get("MY_SERVICE_API_KEY")
      if not api_key:
          return ToolResult(tool=self.name, error="MY_SERVICE_API_KEY not configured")
    """

    # ── Lambda parallel dispatch (optional) ───────────────────────────────────

    # Uncomment and adapt one of the patterns below if your tool benefits from
    # parallel Lambda invocations. The runner will call Lambda once per yielded
    # payload; run() reads it via context.get("_invocation_payload").
    #
    # The runner calls generate_invocations(target, inputs, context) where:
    #   - inputs : deduplicated items matching self.input_types (pre-computed by runner)
    #   - context: full pipeline context (for edge cases)
    #
    # Pattern A — batch (split inputs into chunks):
    #
    #   async def generate_invocations(self, target, inputs, context):
    #       if not inputs:
    #           return
    #       for chunk in self._chunk(inputs, self.lambda_batch_size):
    #           yield {"items": chunk}
    #
    #   Then in run(), read the chunk:
    #       payload = context.get("_invocation_payload")
    #       if payload and "items" in payload:
    #           items_to_process = payload["items"]
    #       else:
    #           items_to_process = self.iter_inputs(context)   # local/disabled mode
    #
    # Pattern B — per-item (one Lambda call per input, e.g. heavy per-target scan):
    #
    #   async def generate_invocations(self, target, inputs, context):
    #       for item in inputs:
    #           yield {"item": item}
    #
    #   Then in run():
    #       payload = context.get("_invocation_payload")
    #       if payload and "item" in payload:
    #           item = payload["item"]
    #       else:
    #           item = self.iter_inputs(context)[0]   # local/disabled mode fallback
    #
    # Pattern C — custom sharding per domain (e.g. wordlist chunks):
    #
    #   async def generate_invocations(self, target, inputs, context):
    #       data = self._load_something()
    #       domains = [i.get("domain") or i.get("value") for i in inputs] or [target]
    #       for domain in domains:
    #           for chunk in self._chunk(data, CHUNK_SIZE):
    #               yield {"domain": domain, "chunk": chunk}

    # ── Implementation ────────────────────────────────────────────────────────

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        """
        Main entry point. Called by the pipeline runner.

        Args:
            target   : the scan's root target (e.g. "example.com")
            context  : dict of tool_name → list[item] for all previously completed tools.
                       Also contains:
                         "_input"          → [{"_type": "domain", "value": target, ...}]
                         "_tool_options"   → dict of all tool options for the scan
                                              (read yours with `.get(self.name, {})`)
                         "_invocation_payload" → set when called via generate_invocations()
            on_result: async callback — call it for each item you discover so the UI
                       updates in real time. Optional but strongly recommended.

        Returns:
            ToolResult with all discovered items.

        Reading inputs (recommended):
            Use self.iter_inputs(context) to get deduplicated items matching input_types:
                for item in self.iter_inputs(context):
                    domain = item.get("domain") or item.get("value")

        Emitting results:
            Each item must have:
              "_type"  : one of the DataType values (as string, e.g. "domain", "ip", "url")
              "value"  : the primary string value (used for deduplication and display)
              + any extra keys you want displayed (must match display_columns above)

            Prefer using `make_result()` for consistent payloads.

            Example item:
              make_result(
                  "domain",
                  "dev.example.com",
                  source=self.name,
                  host="dev.example.com",
              )
        """
        items: list[dict[str, Any]] = []
        start = time.monotonic()

        # ── Read inputs ───────────────────────────────────────────────────────
        # If invoked via generate_invocations (Lambda batch), read from payload.
        # Otherwise read from full context (local / disabled mode).
        payload = context.get("_invocation_payload")
        tool_options = context.get("_tool_options", {}).get(self.name, {})

        if payload and "items" in payload:
            inputs = payload["items"]
        else:
            inputs = self.iter_inputs(context) or [
                make_result("domain", target, source="input", domain=target)
            ]

        # Example: read a per-tool option
        profile = tool_options.get("profile", "standard")

        # ── Example: run an external binary for each input ────────────────────
        for item in inputs:
            domain = item.get("domain") or item.get("value") or target

            proc = await asyncio.create_subprocess_exec(
                "echo", domain,  # replace with your actual command
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, _ = await proc.communicate()

            for line in stdout.decode().splitlines():
                line = line.strip()
                if not line:
                    continue

                result = make_result(
                    "domain",
                    line,
                    source=self.name,
                    host=line,
                    profile=profile,
                )
                items.append(result)

                if on_result:
                    await on_result(result)

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
        )
