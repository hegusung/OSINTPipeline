"""Runtime settings cache — merges DB settings over env vars."""
from __future__ import annotations
import asyncio
import os
from typing import Optional

_cache: Optional[dict[str, str]] = None
_lock = asyncio.Lock()


async def get(key: str, default: str = "") -> str:
    """Get a setting value (DB > env > default)."""
    global _cache
    # Lazy load
    if _cache is None:
        async with _lock:
            if _cache is None:
                try:
                    import database as db
                    _cache = await db.get_settings()
                except Exception:
                    _cache = {}
    return _cache.get(key) or os.getenv(key, default)


def invalidate() -> None:
    """Call after settings are updated to force re-read on next access."""
    global _cache
    _cache = None
