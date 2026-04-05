"""Tool registry — auto-discovers all BaseTool subclasses in this package.

To add a new tool:
  1. Create backend/tools/my_tool.py with a class inheriting BaseTool
  2. That's it — it will be auto-registered on next startup.

No need to edit this file, routes.py, or any JS/CSS.
"""

import importlib
import inspect
import pkgutil
import sys
from pathlib import Path

from tools.base import (
    BaseTool,
    DataType,
    ToolCategory,
    ToolResult,
    CATEGORY_LABELS,
    CATEGORY_DESCRIPTIONS,
)

# ── Auto-discover all BaseTool subclasses in this package ─────────────────────

def _auto_discover() -> dict[str, BaseTool]:
    package_dir = Path(__file__).parent
    registry: dict[str, BaseTool] = {}

    for module_info in pkgutil.iter_modules([str(package_dir)]):
        # Skip base class, registry, and files starting with _ (templates, private)
        if module_info.name in ("base", "__init__"):
            continue
        if module_info.name.startswith("_"):
            continue
        try:
            mod = importlib.import_module(f"tools.{module_info.name}")
        except Exception as exc:
            import logging
            logging.getLogger(__name__).warning(
                "tools: failed to import %s: %s", module_info.name, exc
            )
            continue

        for _name, obj in inspect.getmembers(mod, inspect.isclass):
            if (
                issubclass(obj, BaseTool)
                and obj is not BaseTool
                and obj.__module__ == mod.__name__
            ):
                try:
                    instance = obj()
                    registry[instance.name] = instance
                except Exception as exc:
                    import logging
                    logging.getLogger(__name__).warning(
                        "tools: failed to instantiate %s: %s", obj.__name__, exc
                    )

    # Sort by phase then by name for deterministic ordering
    return dict(sorted(registry.items(), key=lambda kv: (getattr(kv[1], "phase", 0), kv[0])))


REGISTRY: dict[str, BaseTool] = _auto_discover()


# ── Public helpers ────────────────────────────────────────────────────────────

def get_tool(name: str) -> BaseTool | None:
    return REGISTRY.get(name)


def available_tools() -> list[str]:
    return list(REGISTRY.keys())


def tools_by_category() -> dict[ToolCategory, list[BaseTool]]:
    result: dict[ToolCategory, list[BaseTool]] = {}
    for tool in REGISTRY.values():
        result.setdefault(tool.category, []).append(tool)
    return result


__all__ = [
    "BaseTool",
    "DataType",
    "ToolCategory",
    "ToolResult",
    "CATEGORY_LABELS",
    "CATEGORY_DESCRIPTIONS",
    "REGISTRY",
    "get_tool",
    "available_tools",
    "tools_by_category",
]
