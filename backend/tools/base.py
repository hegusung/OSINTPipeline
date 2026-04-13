"""Abstract base class that every OSINT tool must implement."""

from __future__ import annotations

import asyncio
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, AsyncIterator, Callable, Optional

# ── Load pipeline config ──────────────────────────────────────────────────────
# All user-editable values (data types, categories, phase labels) live in
# pipeline_config.py — edit that file instead of this one.
try:
    from pipeline_config import DATA_TYPES, TOOL_CATEGORIES
except ImportError:
    DATA_TYPES = {}
    TOOL_CATEGORIES = {}


# ── DataType ──────────────────────────────────────────────────────────────────
# Kept as an Enum for backwards compatibility (tools declare DataType.DOMAIN etc.)
# but now auto-built from pipeline_config.DATA_TYPES.
# To add a new type: edit pipeline_config.py → DATA_TYPES. No code change here.

def _make_data_type_enum() -> type:
    # Map config keys to valid Enum member names (uppercase, replace non-alnum with _)
    members = {}
    for key in DATA_TYPES:
        member_name = key.upper().replace("-", "_").replace(".", "_")
        members[member_name] = key
    # Always include a fallback UNKNOWN so old code never breaks
    members.setdefault("UNKNOWN", "unknown")
    return Enum("DataType", members, type=str)  # type: ignore[return-value]


DataType = _make_data_type_enum()  # type: ignore[assignment,misc]


# ── ToolCategory ──────────────────────────────────────────────────────────────
# Same pattern — auto-built from pipeline_config.TOOL_CATEGORIES.

def _make_tool_category_enum() -> type:
    members = {k.upper(): k for k in TOOL_CATEGORIES}
    members.setdefault("UNKNOWN", "unknown")
    return Enum("ToolCategory", members, type=str)  # type: ignore[return-value]


ToolCategory = _make_tool_category_enum()  # type: ignore[assignment,misc]

# Convenience lookups used by routes.py (same API as before)
CATEGORY_LABELS: dict[Any, str] = {
    ToolCategory(k): v["label"]
    for k, v in TOOL_CATEGORIES.items()
}
CATEGORY_DESCRIPTIONS: dict[Any, str] = {
    ToolCategory(k): v["description"]
    for k, v in TOOL_CATEGORIES.items()
}


@dataclass
class ToolResult:
    """Structured result returned after a tool run."""

    tool: str
    items: list[dict[str, Any]] = field(default_factory=list)
    error: Optional[str] = None
    duration_s: float = 0.0
    raw_stdout: str = ""
    raw_stderr: str = ""

    @property
    def success(self) -> bool:
        return self.error is None

    @property
    def total(self) -> int:
        return len(self.items)


# Callback type: receives each parsed item as it arrives
StreamCallback = Callable[[dict[str, Any]], asyncio.Future[None]]


def make_result(
    data_type: str,
    value: Any,
    *,
    source: str,
    display: bool = True,
    **fields: Any,
) -> dict[str, Any]:
    """Create a normalized result payload shared by tools.

    Ensures `_type`, `value`, and `source` are consistently present.
    `value` is always stringified for stable dedup/storage.
    """
    item: dict[str, Any] = {
        "_type": data_type,
        "value": "" if value is None else str(value),
        "source": source,
    }
    if not display:
        item["_display"] = False
    item.update(fields)
    return item


class BaseTool(ABC):
    """Every OSINT tool must subclass this."""
    supports_lambda: bool = True  # Can this tool run remotely on Lambda?
    lambda_strategy: str = "single"   # "single" | "batch" | "per_item"
    lambda_batch_size: int = 100      # Used when lambda_strategy="batch"

    name: str
    description: str
    category: ToolCategory          # required — each tool must declare its category
    requires_ai_filter: bool = False

    # Tools that must complete before this one can start.
    # Empty = no dependencies (runs immediately / in parallel with other independent tools).
    dependencies: list[str] = []

    # Whether this tool can start processing as soon as the first result
    # arrives from a dependency (streaming), vs waiting for full completion.
    stream_from_dependencies: bool = False

    # Typed I/O (for documentation/UI only — not used for execution ordering)
    input_types: list[DataType] = []
    output_types: list[DataType] = []
    stream_inputs: bool = False  # kept for UI/docs compatibility
    wait_for: list[str] = []    # kept for backwards compat

    # Per-scan options — displayed in the UI next to the tool checkbox.
    # Each entry:
    #   { "key": "profile", "label": "Wordlist", "type": "select",
    #     "default": "standard",
    #     "choices": [{"value": "quick", "label": "Quick (5k)"},
    #                 {"value": "standard", "label": "Standard (18k)"},
    #                 {"value": "full", "label": "Full (2M)"}] }
    # Accessible in run() via:  context.get("_tool_options", {}).get("profile", "standard")
    options: list[dict] = []

    # API keys required by this tool.
    # Each entry: {"key": "ENV_VAR_NAME", "label": "Human label", "hint_url": "https://..."}
    # Exposed via GET /tools → used to build the Settings page dynamically.
    # The key must also be listed in database.py → SETTINGS_KEYS to be persisted.
    api_keys: list[dict] = []

    # Preferred columns to display in the results table.
    # Empty list = auto (all non-underscore fields in the data).
    # The UI reads this from the API — no JS changes needed to add a new tool.
    display_columns: list[str] = []

    # Column that carries a severity/criticality value (colored in the UI).
    # Empty string = none.
    severity_column: str = ""

    # Execution phase — tools in the same phase run in parallel.
    # Phase N+1 starts only after all tools in phase N complete.
    # Context accumulates across phases — later phases see all prior results.
    # Phase 0: base discovery (subfinder, crtsh, whois, etc.)
    # Phase 1: resolution (dnsx, httpx — need domains from phase 0)
    # Phase 2: port/service scanning (nmap, shodan — need IPs from phase 1)
    # Phase 3: exploitation/deep scan (nuclei, crosslinked)
    phase: int = 0

    @abstractmethod
    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        """
        Execute the tool against *target*.

        :param target:    The primary scan target (domain / IP).
        :param context:   Outputs from previously-run tools keyed by tool name.
        :param on_result: Optional async callback called for each item as it arrives.
        :returns:         Aggregated ToolResult.
        """

    @staticmethod
    def iter_context_items(context: dict[str, Any]):
        """Iterate all result items from context, skipping non-list entries
        (e.g. _tool_options, _invocation_payload which are dicts, not item lists)."""
        for v in context.values():
            if isinstance(v, list):
                for item in v:
                    if isinstance(item, dict):
                        yield item

    def iter_inputs(self, context: dict[str, Any]) -> list[dict[str, Any]]:
        """Return deduplicated input items matching this tool's input_types.

        Covers both exact type match and dns_X variants (e.g. DataType.DOMAIN
        also matches items with _type="dns_CNAME" etc.).
        """
        accepted = {dt.value for dt in self.input_types}
        # Also accept dns_X variants for DOMAIN inputs
        dns_variants = {f"dns_{dt.value.upper()}" for dt in self.input_types}
        seen: set[str] = set()
        result: list[dict[str, Any]] = []
        for item in self.iter_context_items(context):
            t = item.get("_type", "")
            if t not in accepted and t not in dns_variants:
                continue
            pv = (
                item.get("value")
                or item.get("host")
                or item.get("domain")
                or item.get("ip")
                or item.get("url")
                or ""
            )
            if pv and pv not in seen:
                seen.add(pv)
                result.append(item)
        return result

    @staticmethod
    def _chunk(lst: list, size: int):
        """Split a list into chunks of at most `size` elements."""
        for i in range(0, len(lst), size):
            yield lst[i:i + size]

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        """Parse raw stdout — override if your tool needs it. Default: no-op."""
        return []

    async def generate_invocations(
        self,
        target: str,
        inputs: list[dict[str, Any]],
        context: dict[str, Any],
    ):
        """
        Optional async generator — yield one payload dict per Lambda invocation.

        Called by the runner before dispatching to Lambda. If defined, the runner
        calls Lambda once per yielded payload instead of using lambda_strategy.
        Each payload is injected as context["_invocation_payload"] and readable
        in run() via:

            payload = context.get("_invocation_payload", {})

        Args:
            target : root scan target (e.g. "example.com")
            inputs : deduplicated items matching this tool's input_types,
                     pre-computed by the runner via self.iter_inputs(context).
                     Iterate over these instead of calling iter_inputs() yourself.
            context: full pipeline context (available for edge cases)

        Patterns:

            # Batch — split inputs into chunks:
            async def generate_invocations(self, target, inputs, context):
                for chunk in self._chunk(inputs, self.lambda_batch_size):
                    yield {"items": chunk}

            # Per-item — one Lambda per input:
            async def generate_invocations(self, target, inputs, context):
                for item in inputs:
                    yield {"item": item}

            # Per-target + custom sharding (e.g. wordlist chunks per domain):
            async def generate_invocations(self, target, inputs, context):
                words = self._load_wordlist()
                for item in inputs:
                    domain = item.get("domain") or item.get("value")
                    for chunk in self._chunk(words, CHUNK_SIZE):
                        yield {"domain": domain, "words": chunk}

        Return None (default) to fall back to lambda_strategy.
        """
        return  # Default: no custom invocation generator (use lambda_strategy)
        yield   # Make this an async generator (never reached)

    async def run_single(
        self,
        target: str,
        input_item: dict[str, Any],
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> "ToolResult":
        """
        Process a single input item.  Default implementation builds a minimal
        context containing only this item and delegates to run().
        Override for custom single-item processing.
        """
        item_type = input_item.get("_type", "")
        single_context = dict(context)
        single_context[f"_input_{item_type}"] = input_item
        return await self.run(target, single_context, on_result)

    async def run_batch(
        self,
        target: str,
        input_items: list[dict[str, Any]],
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> "ToolResult":
        """
        Process a batch of input items.
        Default: calls run_single() for each item sequentially.
        Override for tools that can handle multiple inputs more efficiently
        (e.g. dnsx, httpx, nmap — write all to a file, single subprocess).
        """
        all_items: list[dict[str, Any]] = []
        for item in input_items:
            result = await self.run_single(target, item, context, on_result)
            all_items.extend(result.items)
        return ToolResult(tool=self.name, items=all_items)

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        """
        Return the prompt to send to the AI for false-positive filtering.
        Only relevant when requires_ai_filter=True.
        """
        return ""

    # ── Helpers ───────────────────────────────────────────────────────────────

    async def _stream_subprocess(
        self,
        cmd: list[str],
        on_line: Callable[[str], asyncio.Future[None]],
    ) -> tuple[str, int, str]:
        """
        Run *cmd* asynchronously, calling *on_line* for every stdout line.
        Returns (full_stdout, returncode, full_stderr).
        """
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        lines: list[str] = []
        assert proc.stdout is not None

        async def _drain_stderr() -> str:
            assert proc.stderr is not None
            data = await proc.stderr.read()
            return data.decode("utf-8", errors="replace")

        stderr_task = asyncio.create_task(_drain_stderr())

        async for raw_line in proc.stdout:
            line = raw_line.decode("utf-8", errors="replace").rstrip()
            if line:
                lines.append(line)
                await on_line(line)
        await proc.wait()
        stderr_out = await stderr_task
        return "\n".join(lines), proc.returncode or 0, stderr_out
