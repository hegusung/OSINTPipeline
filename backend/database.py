"""Async SQLite database layer using aiosqlite directly (no ORM)."""

from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any, Optional

import aiosqlite

from config import DB_PATH


# ── Schema ─────────────────────────────────────────────────────────────────────

CREATE_MISSIONS = """
CREATE TABLE IF NOT EXISTS missions (
    id          TEXT PRIMARY KEY,
    name        TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    scope       TEXT NOT NULL DEFAULT '',
    targets     TEXT NOT NULL DEFAULT '[]',  -- JSON list (legacy)
    created_at  TEXT NOT NULL
)
"""

CREATE_MISSION_INPUTS = """
CREATE TABLE IF NOT EXISTS mission_inputs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id TEXT NOT NULL REFERENCES missions(id) ON DELETE CASCADE,
    type       TEXT NOT NULL,
    value      TEXT NOT NULL
)
"""

CREATE_SCANS = """
CREATE TABLE IF NOT EXISTS scans (
    id          TEXT PRIMARY KEY,
    target      TEXT NOT NULL,
    tools       TEXT NOT NULL,   -- JSON list
    status      TEXT NOT NULL DEFAULT 'pending',
    mission_id  TEXT REFERENCES missions(id),
    created_at  TEXT NOT NULL,
    updated_at  TEXT NOT NULL
)
"""

CREATE_TOOL_RUNS = """
CREATE TABLE IF NOT EXISTS tool_runs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       TEXT NOT NULL REFERENCES scans(id),
    tool          TEXT NOT NULL,
    invocation_id TEXT,           -- nullable; set for per-invocation rows
    status        TEXT NOT NULL DEFAULT 'pending',
    total         INTEGER DEFAULT 0,
    duration_s    REAL,
    error         TEXT,
    inputs_json   TEXT,           -- JSON list of input descriptions
    raw_stdout    TEXT,           -- captured stdout from subprocess
    raw_stderr    TEXT,           -- captured stderr from subprocess
    created_at    TEXT NOT NULL,
    updated_at    TEXT NOT NULL
)
"""

# Migration: add invocation_id to existing tables (idempotent)
ALTER_TOOL_RUNS_INVOCATION_ID = """
ALTER TABLE tool_runs ADD COLUMN invocation_id TEXT
"""

# Migration: add inputs_json to existing tables (idempotent)
ALTER_TOOL_RUNS_INPUTS_JSON = """
ALTER TABLE tool_runs ADD COLUMN inputs_json TEXT
"""

ALTER_TOOL_RUNS_STDOUT = "ALTER TABLE tool_runs ADD COLUMN raw_stdout TEXT"
ALTER_TOOL_RUNS_STDERR = "ALTER TABLE tool_runs ADD COLUMN raw_stderr TEXT"
ALTER_SCANS_TOOL_OPTIONS = "ALTER TABLE scans ADD COLUMN tool_options TEXT NOT NULL DEFAULT '{}'"

CREATE_RESULTS = """
CREATE TABLE IF NOT EXISTS results (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id           TEXT NOT NULL REFERENCES scans(id),
    mission_id        TEXT REFERENCES missions(id),
    tool              TEXT NOT NULL,
    data_type         TEXT NOT NULL DEFAULT '',
    value             TEXT NOT NULL DEFAULT '',   -- primary value for dedup (domain, ip, url, etc.)
    data              TEXT NOT NULL,              -- full JSON item
    ai_filtered       INTEGER NOT NULL DEFAULT 0,
    is_false_positive INTEGER NOT NULL DEFAULT 0,
    created_at        TEXT NOT NULL
)
"""

# Migration: add value column to existing results table (idempotent)
ALTER_RESULTS_VALUE = "ALTER TABLE results ADD COLUMN value TEXT NOT NULL DEFAULT ''"

# Migration: add mission_id column to existing results table (idempotent)
ALTER_RESULTS_MISSION_ID = "ALTER TABLE results ADD COLUMN mission_id TEXT"

# Dedup index: within a mission, (mission_id, tool, data_type, value) is unique
CREATE_RESULTS_IDX = """
CREATE UNIQUE INDEX IF NOT EXISTS idx_results_dedup
ON results (mission_id, tool, data_type, value)
WHERE mission_id IS NOT NULL AND value != ''
"""

# Dedup index for scans without a mission
CREATE_RESULTS_SCAN_DEDUP_IDX = """
CREATE UNIQUE INDEX IF NOT EXISTS idx_results_scan_dedup
ON results (scan_id, tool, data_type, value)
WHERE mission_id IS NULL AND value != ''
"""

CREATE_PROCESSED_INPUTS = """
CREATE TABLE IF NOT EXISTS processed_inputs (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id         TEXT NOT NULL REFERENCES missions(id),
    tool               TEXT NOT NULL,
    data_type          TEXT NOT NULL,
    value              TEXT NOT NULL,
    first_seen_scan_id TEXT NOT NULL,
    created_at         TEXT NOT NULL,
    UNIQUE(mission_id, tool, data_type, value)
)
"""

CREATE_SETTINGS = """
CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
)
"""

CREATE_MISSION_KNOWLEDGE_VIEW = """
CREATE VIEW IF NOT EXISTS mission_knowledge AS
SELECT
    mission_id,
    data_type,
    value,
    MIN(created_at) AS first_seen,
    MAX(created_at) AS last_seen,
    GROUP_CONCAT(DISTINCT tool) AS discovered_by,
    GROUP_CONCAT(DISTINCT scan_id) AS seen_in_scans,
    COUNT(*) AS occurrence_count
FROM results
WHERE mission_id IS NOT NULL AND value != ''
GROUP BY mission_id, data_type, value
"""


@asynccontextmanager
async def _connect():
    """Open a DB connection with WAL mode and busy timeout."""
    async with aiosqlite.connect(DB_PATH, timeout=30) as db:
        await db.execute("PRAGMA journal_mode=WAL")
        await db.execute("PRAGMA busy_timeout=10000")  # 10s retry on lock
        yield db


async def init_db() -> None:
    """Create tables if they don't exist and run idempotent migrations."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    async with _connect() as db:
        await db.execute("PRAGMA journal_mode=WAL")
        await db.execute(CREATE_MISSIONS)
        await db.execute(CREATE_MISSION_INPUTS)
        await db.execute(CREATE_SCANS)
        await db.execute(CREATE_TOOL_RUNS)
        await db.execute(CREATE_RESULTS)
        await db.execute(CREATE_PROCESSED_INPUTS)
        await db.execute(CREATE_SETTINGS)

        # Drop old json_extract-based index if it exists
        try:
            await db.execute("DROP INDEX IF EXISTS idx_results_mission_dedup")
        except Exception:
            pass

        # Create new dedup indexes
        try:
            await db.execute(CREATE_RESULTS_IDX)
        except Exception:
            pass
        try:
            await db.execute(CREATE_RESULTS_SCAN_DEDUP_IDX)
        except Exception:
            pass
        # Perf index: fast lookup by scan_id + tool (for lazy loading per tool)
        try:
            await db.execute(
                "CREATE INDEX IF NOT EXISTS idx_results_scan_tool ON results(scan_id, tool)"
            )
        except Exception:
            pass

        # Drop and recreate view (now uses explicit value column)
        try:
            await db.execute("DROP VIEW IF EXISTS mission_knowledge")
        except Exception:
            pass
        try:
            await db.execute(CREATE_MISSION_KNOWLEDGE_VIEW)
        except Exception:
            pass

        # Idempotent migrations: add columns if missing
        for stmt in [ALTER_TOOL_RUNS_INVOCATION_ID, ALTER_TOOL_RUNS_INPUTS_JSON, ALTER_TOOL_RUNS_STDOUT, ALTER_TOOL_RUNS_STDERR, ALTER_RESULTS_VALUE, ALTER_RESULTS_MISSION_ID, ALTER_SCANS_TOOL_OPTIONS]:
            try:
                await db.execute(stmt)
            except Exception:
                pass  # column already exists

        # New migrations: scope on missions, is_false_positive on results
        try:
            await db.execute("ALTER TABLE missions ADD COLUMN scope TEXT NOT NULL DEFAULT ''")
        except Exception:
            pass
        try:
            await db.execute("ALTER TABLE results ADD COLUMN is_false_positive INTEGER NOT NULL DEFAULT 0")
        except Exception:
            pass

        await db.commit()


def _now() -> str:
    return datetime.utcnow().isoformat()


# ── Missions ───────────────────────────────────────────────────────────────────

async def create_mission(
    mission_id: str,
    name: str,
    description: str = "",
    targets: list[str] | None = None,
    scope: str = "",
) -> dict[str, Any]:
    now = _now()
    targets = targets or []
    async with _connect() as db:
        await db.execute(
            "INSERT INTO missions (id, name, description, scope, targets, created_at) VALUES (?,?,?,?,?,?)",
            (mission_id, name, description, scope, json.dumps(targets), now),
        )
        await db.commit()
    return await get_mission(mission_id)  # type: ignore[return-value]


async def list_missions() -> list[dict[str, Any]]:
    async with _connect() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("""
            SELECT m.*,
                   COUNT(DISTINCT mi.id) AS input_count
            FROM missions m
            LEFT JOIN mission_inputs mi ON mi.mission_id = m.id
            GROUP BY m.id
            ORDER BY m.created_at DESC
        """) as cur:
            rows = await cur.fetchall()
        # Also fetch inputs per mission for the card display
        async with db.execute("SELECT mission_id, id, type, value FROM mission_inputs") as cur:
            all_inputs = await cur.fetchall()
    inputs_by_mission: dict[str, list] = {}
    for row in all_inputs:
        mid = row["mission_id"]
        inputs_by_mission.setdefault(mid, []).append({"id": row["id"], "type": row["type"], "value": row["value"]})
    result = []
    for row in rows:
        d = dict(row)
        d["targets"] = json.loads(d["targets"])
        d.setdefault("scope", "")
        d["inputs"] = inputs_by_mission.get(d["id"], [])
        result.append(d)
    return result


async def get_mission(mission_id: str) -> Optional[dict[str, Any]]:
    async with _connect() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM missions WHERE id=?", (mission_id,)) as cur:
            row = await cur.fetchone()
    if not row:
        return None
    d = dict(row)
    d["targets"] = json.loads(d["targets"])
    d.setdefault("scope", "")
    return d


async def get_mission_knowledge(
    mission_id: str,
    data_type: Optional[str] = None,
    exclude_false_positives: bool = True,
) -> list[dict[str, Any]]:
    """Return aggregated knowledge for a mission from all scans."""
    query = """
        SELECT
            r.id,
            r.data_type,
            r.value,
            r.tool,
            r.data,
            r.is_false_positive,
            MIN(r.created_at) AS first_seen,
            GROUP_CONCAT(DISTINCT r.tool) AS discovered_by,
            GROUP_CONCAT(DISTINCT r.scan_id) AS seen_in_scans
        FROM results r
        WHERE r.mission_id = ?
          AND r.value != ''
    """
    params: list[Any] = [mission_id]
    if data_type:
        query += " AND r.data_type = ?"
        params.append(data_type)
    if exclude_false_positives:
        query += " AND r.is_false_positive = 0"
    query += " GROUP BY r.data_type, r.value"
    query += " ORDER BY r.data_type, first_seen"

    async with _connect() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(query, params) as cur:
            rows = await cur.fetchall()
    result = []
    for r in rows:
        d = dict(r)
        try:
            d["data"] = json.loads(d.get("data") or "{}")
        except (json.JSONDecodeError, TypeError):
            d["data"] = {}
        result.append(d)
    return result


async def get_mission_scans(mission_id: str) -> list[dict[str, Any]]:
    """Return all scans for a mission, most recent first."""
    async with _connect() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM scans WHERE mission_id = ? ORDER BY created_at DESC",
            (mission_id,),
        ) as cur:
            rows = await cur.fetchall()
    result = []
    for row in rows:
        d = dict(row)
        d["tools"] = json.loads(d["tools"])
        result.append(d)
    return result


async def get_mission_results_by_type(mission_id: str) -> dict[str, list[dict[str, Any]]]:
    """Return all unique results grouped by data_type for a mission."""
    query = """
        SELECT
            r.data_type,
            r.value,
            r.tool,
            r.data,
            MIN(r.created_at) AS first_seen,
            GROUP_CONCAT(DISTINCT r.tool)     AS discovered_by,
            GROUP_CONCAT(DISTINCT r.scan_id)  AS seen_in_scans,
            COUNT(*) AS occurrences
        FROM results r
        WHERE r.mission_id = ?
          AND r.value != ''
          AND (r.ai_filtered = 0 OR r.ai_filtered IS NULL)
        GROUP BY r.data_type, r.value
        ORDER BY r.data_type, first_seen
    """
    async with _connect() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(query, (mission_id,)) as cur:
            rows = await cur.fetchall()

    by_type: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        d = dict(row)
        dt = d.pop("data_type", "unknown")
        try:
            d["data"] = json.loads(d.get("data") or "{}")
        except (json.JSONDecodeError, TypeError):
            d["data"] = {}
        by_type.setdefault(dt, []).append(d)
    return by_type


async def delete_mission(mission_id: str) -> int:
    """Delete a mission and all associated scans, tool_runs, results, processed_inputs.
    Returns number of scans deleted."""
    async with _connect() as db:
        # Get scan IDs first
        async with db.execute("SELECT id FROM scans WHERE mission_id = ?", (mission_id,)) as cur:
            scan_ids = [r[0] for r in await cur.fetchall()]

        for scan_id in scan_ids:
            await db.execute("DELETE FROM tool_runs WHERE scan_id = ?", (scan_id,))
            await db.execute("DELETE FROM results WHERE scan_id = ?", (scan_id,))

        await db.execute("DELETE FROM processed_inputs WHERE mission_id = ?", (mission_id,))
        await db.execute("DELETE FROM results WHERE mission_id = ?", (mission_id,))
        await db.execute("DELETE FROM scans WHERE mission_id = ?", (mission_id,))
        await db.execute("DELETE FROM missions WHERE id = ?", (mission_id,))
        await db.commit()
    return len(scan_ids)


# ── Mission inputs ────────────────────────────────────────────────────────────

async def add_mission_input(mission_id: str, type: str, value: str) -> dict[str, Any]:
    async with _connect() as db:
        cur = await db.execute(
            "INSERT INTO mission_inputs (mission_id, type, value) VALUES (?,?,?)",
            (mission_id, type, value),
        )
        await db.commit()
        row_id = cur.lastrowid
    async with _connect() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM mission_inputs WHERE id=?", (row_id,)) as cur:
            row = await cur.fetchone()
    return dict(row) if row else {"id": row_id, "mission_id": mission_id, "type": type, "value": value}


async def get_mission_inputs(mission_id: str) -> list[dict[str, Any]]:
    async with _connect() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM mission_inputs WHERE mission_id=? ORDER BY id", (mission_id,)
        ) as cur:
            rows = await cur.fetchall()
    return [dict(r) for r in rows]


async def delete_mission_input(input_id: int) -> bool:
    async with _connect() as db:
        cur = await db.execute("DELETE FROM mission_inputs WHERE id=?", (input_id,))
        await db.commit()
        return cur.rowcount > 0


async def set_false_positive(result_id: int, value: bool) -> bool:
    async with _connect() as db:
        cur = await db.execute(
            "UPDATE results SET is_false_positive=? WHERE id=?",
            (int(value), result_id),
        )
        await db.commit()
        return cur.rowcount > 0


# ── Scans ──────────────────────────────────────────────────────────────────────

async def create_scan(
    scan_id: str,
    target: str,
    tools: list[str],
    mission_id: Optional[str] = None,
    tool_options: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    now = _now()
    async with _connect() as db:
        await db.execute(
            "INSERT INTO scans (id, target, tools, tool_options, status, mission_id, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?)",
            (scan_id, target, json.dumps(tools), json.dumps(tool_options or {}), "pending", mission_id, now, now),
        )
        await db.commit()
    return await get_scan(scan_id)  # type: ignore[return-value]


async def update_scan_status(scan_id: str, status: str) -> None:
    async with _connect() as db:
        await db.execute(
            "UPDATE scans SET status=?, updated_at=? WHERE id=?",
            (status, _now(), scan_id),
        )
        await db.commit()


async def get_scan(scan_id: str) -> Optional[dict[str, Any]]:
    async with _connect() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM scans WHERE id=?", (scan_id,)) as cur:
            row = await cur.fetchone()
    if not row:
        return None
    d = dict(row)
    d["tools"] = json.loads(d["tools"])
    d["tool_options"] = json.loads(d.get("tool_options") or "{}")
    d["tool_runs"] = await get_tool_runs(scan_id)
    return d


async def get_active_scan_for_mission(mission_id: str) -> Optional[dict[str, Any]]:
    """Return a running scan for the given mission, or None."""
    async with _connect() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM scans WHERE mission_id = ? AND status = 'running' LIMIT 1",
            (mission_id,),
        ) as cur:
            row = await cur.fetchone()
    if row is None:
        return None
    d = dict(row)
    d["tools"] = json.loads(d["tools"])
    d["tool_options"] = json.loads(d.get("tool_options") or "{}")
    return d


async def list_scans() -> list[dict[str, Any]]:
    async with _connect() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT * FROM scans ORDER BY created_at DESC") as cur:
            rows = await cur.fetchall()
    result = []
    for row in rows:
        d = dict(row)
        d["tools"] = json.loads(d["tools"])
        d["tool_options"] = json.loads(d.get("tool_options") or "{}")
        result.append(d)
    return result


# ── Tool runs ──────────────────────────────────────────────────────────────────

async def create_tool_run(
    scan_id: str,
    tool: str,
    invocation_id: Optional[str] = None,
    inputs: list[str] | None = None,
    input_count: Optional[int] = None,
) -> int:
    now = _now()
    stored = inputs or []
    # If input_count > len(stored), append a sentinel so the log can show the real total
    if input_count and input_count > len(stored):
        stored = list(stored) + [f"… +{input_count - len(stored)} more"]
    inputs_json = json.dumps(stored)
    async with _connect() as db:
        cur = await db.execute(
            "INSERT INTO tool_runs (scan_id, tool, invocation_id, status, inputs_json, created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
            (scan_id, tool, invocation_id, "pending", inputs_json, now, now),
        )
        await db.commit()
        return cur.lastrowid  # type: ignore[return-value]


async def update_tool_run(
    run_id: int,
    *,
    status: Optional[str] = None,
    total: Optional[int] = None,
    duration_s: Optional[float] = None,
    error: Optional[str] = None,
    raw_stdout: Optional[str] = None,
    raw_stderr: Optional[str] = None,
) -> None:
    fields: list[str] = ["updated_at=?"]
    values: list[Any] = [_now()]
    if status is not None:
        fields.append("status=?")
        values.append(status)
    if total is not None:
        fields.append("total=?")
        values.append(total)
    if duration_s is not None:
        fields.append("duration_s=?")
        values.append(duration_s)
    if error is not None:
        fields.append("error=?")
        values.append(error)
    if raw_stdout is not None:
        fields.append("raw_stdout=?")
        values.append(raw_stdout[:50_000])  # cap at 50KB
    if raw_stderr is not None:
        fields.append("raw_stderr=?")
        values.append(raw_stderr[:20_000])  # cap at 20KB
    values.append(run_id)
    async with _connect() as db:
        await db.execute(f"UPDATE tool_runs SET {', '.join(fields)} WHERE id=?", values)
        await db.commit()


async def get_tool_runs(scan_id: str) -> list[dict[str, Any]]:
    async with _connect() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(
            "SELECT * FROM tool_runs WHERE scan_id=? ORDER BY created_at", (scan_id,)
        ) as cur:
            rows = await cur.fetchall()
    return [dict(r) for r in rows]


# ── Results ────────────────────────────────────────────────────────────────────

async def insert_result(
    scan_id: str,
    tool: str,
    data: dict[str, Any],
    ai_filtered: bool = False,
    mission_id: Optional[str] = None,
    data_type: str = "",
    value: str = "",
) -> Optional[int]:
    """INSERT OR IGNORE into results (deduplication via unique index)."""
    now = _now()
    async with _connect() as db:
        cur = await db.execute(
            "INSERT OR IGNORE INTO results "
            "(scan_id, mission_id, tool, data_type, value, data, ai_filtered, created_at) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (scan_id, mission_id, tool, data_type or "", value or "", json.dumps(data), int(ai_filtered), now),
        )
        await db.commit()
        return cur.lastrowid


async def mark_results_filtered(scan_id: str, tool: str, filtered_indices: list[int]) -> None:
    """Mark specific result rows as AI-filtered by their DB ids."""
    if not filtered_indices:
        return
    placeholders = ",".join("?" * len(filtered_indices))
    async with _connect() as db:
        await db.execute(
            f"UPDATE results SET ai_filtered=1 WHERE scan_id=? AND tool=? AND id IN ({placeholders})",
            [scan_id, tool, *filtered_indices],
        )
        await db.commit()


async def get_results(
    scan_id: str,
    tool: Optional[str] = None,
    include_filtered: bool = True,
    limit: Optional[int] = None,
    offset: int = 0,
) -> list[dict[str, Any]]:
    query = "SELECT * FROM results WHERE scan_id=?"
    params: list[Any] = [scan_id]
    if tool:
        query += " AND tool=?"
        params.append(tool)
    if not include_filtered:
        query += " AND ai_filtered=0"
    query += " ORDER BY created_at"
    if limit is not None:
        query += f" LIMIT {int(limit)} OFFSET {int(offset)}"
    async with _connect() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute(query, params) as cur:
            rows = await cur.fetchall()
    result = []
    for row in rows:
        d = dict(row)
        d["data"] = json.loads(d["data"])
        d["ai_filtered"] = bool(d["ai_filtered"])
        result.append(d)
    return result


# ── Processed inputs (mission-level dedup) ─────────────────────────────────────

async def has_processed_input(
    mission_id: str,
    tool: str,
    data_type: str,
    value: str,
) -> bool:
    """Check if this tool has already processed this input in this mission."""
    async with _connect() as db:
        async with db.execute(
            "SELECT 1 FROM processed_inputs WHERE mission_id=? AND tool=? AND data_type=? AND value=?",
            (mission_id, tool, data_type, value),
        ) as cur:
            row = await cur.fetchone()
    return row is not None


async def mark_processed_input(
    mission_id: str,
    tool: str,
    data_type: str,
    value: str,
    scan_id: str,
) -> None:
    """Record that this tool has processed this input. INSERT OR IGNORE (idempotent)."""
    now = _now()
    async with _connect() as db:
        await db.execute(
            "INSERT OR IGNORE INTO processed_inputs "
            "(mission_id, tool, data_type, value, first_seen_scan_id, created_at) "
            "VALUES (?,?,?,?,?,?)",
            (mission_id, tool, data_type, value, scan_id, now),
        )
        await db.commit()


# ── Settings ───────────────────────────────────────────────────────────────────

SETTINGS_KEYS = [
    "SHODAN_API_KEY",
    "SERPAPI_KEY",
    "HUNTER_API_KEY",
    "ROCKETREACH_API_KEY",
    "APOLLO_API_KEY",
    "GITHUB_TOKEN",
    "AI_MODEL",
    "AI_BASE_URL",
    "AI_API_KEY",
    # AWS Lambda execution
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_REGION",
    "AWS_LAMBDA_FUNCTION_NAME",
    "AWS_LAMBDA_ENABLED",
    "AWS_LAMBDA_ROLE_ARN",
    # Execution mode: "remote" | "local" | "disabled"
    "LAMBDA_MODE",
    "LEAKIX_API_KEY",
]

async def get_settings() -> dict[str, str]:
    """Return all settings: everything in SETTINGS_KEYS + anything stored in DB."""
    async with _connect() as db:
        db.row_factory = aiosqlite.Row
        async with db.execute("SELECT key, value FROM settings") as cur:
            rows = await cur.fetchall()
    stored = {r["key"]: r["value"] for r in rows}
    # Start with static known keys (with env fallback)
    result = {}
    for key in SETTINGS_KEYS:
        result[key] = stored.get(key, os.getenv(key, ""))
    # Add any extra keys stored in DB (e.g. tool api_keys added dynamically)
    for key, value in stored.items():
        if key not in result:
            result[key] = value
    return result

async def set_settings(updates: dict[str, str]) -> None:
    """Upsert settings values. Accepts any key — SETTINGS_KEYS is just the default list for GET."""
    now = _now()
    async with _connect() as db:
        for key, value in updates.items():
            if not key or not key.replace("_", "").isalnum():
                continue  # Basic sanity check — skip obviously invalid keys
            await db.execute(
                "INSERT INTO settings (key, value, updated_at) VALUES (?,?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                (key, value, now),
            )
        await db.commit()
