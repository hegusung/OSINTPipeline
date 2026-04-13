"""REST API routes and the scan execution engine (DAG-driven, per-invocation model)."""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
import uuid
from typing import Any, Optional

from fastapi import APIRouter, BackgroundTasks, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse

import database as db
from ai.filter import run_ai_filter
from api.ws import manager
from config import BATCH_WINDOW_S, BATCH_MAX_SIZE
from models import MissionCreate, ScanCreate
from tools import (
    REGISTRY,
    available_tools,
    tools_by_category,
    CATEGORY_LABELS,
    CATEGORY_DESCRIPTIONS,
    ToolCategory,
)
from tools.base import DataType

logger = logging.getLogger(__name__)
router = APIRouter()

# ── Stop flags ────────────────────────────────────────────────────────────────
# Set of scan_ids that have been requested to stop.
# Checked before each phase and before each Lambda batch invocation.
_stop_requested: set[str] = set()


# ── WebSocket ──────────────────────────────────────────────────────────────────

@router.websocket("/ws/{scan_id}")
async def websocket_endpoint(websocket: WebSocket, scan_id: str) -> None:
    await manager.connect(scan_id, websocket)
    try:
        # Send current scan status immediately on connect so the frontend
        # doesn't miss events that were broadcast before it connected.
        scan = await db.get_scan(scan_id)
        if scan:
            status = scan.get("status", "unknown")
            if status == "completed":
                await websocket.send_text(
                    json.dumps({"event": "scan_completed", "scan_id": scan_id})
                )
            elif status in ("stopped", "interrupted"):
                await websocket.send_text(
                    json.dumps({"event": "scan_stopped", "scan_id": scan_id})
                )
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        manager.disconnect(scan_id, websocket)


# ── Tools catalogue ────────────────────────────────────────────────────────────

@router.get("/settings")
async def get_settings_endpoint() -> dict[str, str]:
    settings = await db.get_settings()
    # Mask key values for display (show only last 4 chars)
    return {
        k: ("•" * max(0, len(v) - 4) + v[-4:]) if v and "KEY" in k or "TOKEN" in k else v
        for k, v in settings.items()
    }

@router.post("/settings/lambda/deploy")
async def trigger_lambda_deploy(force: bool = False) -> dict[str, Any]:
    """Check / auto-deploy Lambda. Pass ?force=true to rebuild+update image."""
    try:
        import lambda_deploy
        lambda_deploy.invalidate_cache()
        if force:
            ok, msg = await lambda_deploy._force_update()
        else:
            ok, msg = await lambda_deploy.ensure_deployed()
        return {"ok": ok, "message": msg}
    except Exception as exc:
        # Never let a deploy error crash into a 500 — always return JSON
        err = str(exc)
        if "InvalidClientTokenId" in err or "security token" in err.lower():
            msg = "AWS credentials are invalid or expired. Update them in Settings."
        elif "AccessDenied" in err:
            msg = "AWS access denied. Check that your IAM user has ECR and Lambda permissions."
        elif "NoCredentialsError" in err or "not configured" in err.lower():
            msg = "AWS credentials not configured. Fill in Access Key ID and Secret in Settings."
        else:
            msg = f"Deploy failed: {err}"
        return {"ok": False, "message": msg}


@router.put("/settings")
async def update_settings(body: dict[str, str]) -> dict[str, Any]:
    import settings_cache, lambda_deploy

    # Drop masked values (displayed as ••••...xxxx) — user didn't change them,
    # saving them would overwrite the real secret with the masked placeholder.
    # A masked value contains at least one bullet character — if any • is present,
    # the user didn't retype the field, so we skip it.
    filtered = {
        k: v for k, v in body.items()
        if v and "•" not in v and "·" not in v
    }

    if filtered:
        await db.set_settings(filtered)
        settings_cache.invalidate()
        if any(k.startswith("AWS_") for k in filtered):
            lambda_deploy.invalidate_cache()

    return {"ok": True, "updated": list(filtered.keys())}


@router.get("/tools")
async def list_tools() -> dict[str, Any]:
    """Return all available tools grouped by category."""
    by_cat = tools_by_category()
    categories = []
    for cat in ToolCategory:
        cat_tools = by_cat.get(cat, [])
        if not cat_tools:
            continue
        categories.append({
            "id": cat.value,
            "label": CATEGORY_LABELS[cat],
            "description": CATEGORY_DESCRIPTIONS[cat],
            "tools": [
                {
                    "name": t.name,
                    "description": t.description,
                    "requires_ai_filter": t.requires_ai_filter,
                    "input_types": [dt.value for dt in t.input_types],
                    "output_types": [dt.value for dt in t.output_types],
                    "stream_inputs": t.stream_inputs,
                    "phase": t.phase,
                    "category": cat.value,
                    "display_columns": t.display_columns,
                    "severity_column": t.severity_column,
                    "supports_lambda": t.supports_lambda,
                    "api_keys": t.api_keys,
                    "options": t.options,
                }
                for t in cat_tools
            ],
        })
    # Expose phase labels from pipeline_config so the JS reads them dynamically
    # Expose phase labels and pipeline settings from pipeline_config
    try:
        from pipeline_config import PHASES, PHASE_LABEL_DEFAULT, RESULTS_PAGE_SIZE, \
                                    APP_NAME, SCAN_INPUT_TYPES, DATA_TYPE_COLUMNS
        phases = {
            str(n): {"label": p["label"], "description": p.get("description", "")}
            for n, p in PHASES.items()
        }
    except ImportError:
        phases = {}
        RESULTS_PAGE_SIZE = 200
        APP_NAME = "OSINT Pipeline"
        SCAN_INPUT_TYPES = {
            "domain": {"label": "Domain", "placeholder": "example.com"},
            "ip":     {"label": "IP",     "placeholder": "192.168.1.1"},
            "url":    {"label": "URL",    "placeholder": "https://example.com"},
        }
        DATA_TYPE_COLUMNS = {}

    return {
        "categories": categories,
        "phases": phases,
        "page_size": RESULTS_PAGE_SIZE,
        "app_name": APP_NAME,
        "scan_input_types": SCAN_INPUT_TYPES,
        "data_type_columns": DATA_TYPE_COLUMNS,
    }


# ── Missions ───────────────────────────────────────────────────────────────────

@router.post("/missions", status_code=201)
async def create_mission(body: MissionCreate) -> dict[str, Any]:
    mission_id = str(uuid.uuid4())
    mission = await db.create_mission(
        mission_id,
        name=body.name,
        description=body.description,
        scope=body.scope,
        targets=body.targets,
    )
    for inp in body.inputs:
        inp_type = inp.get("type", "domain")
        inp_value = inp.get("value", "").strip()
        if inp_value:
            await db.add_mission_input(mission_id, inp_type, inp_value)
    # Include inputs in response
    mission["inputs"] = await db.get_mission_inputs(mission_id)
    return mission


@router.get("/missions")
async def list_missions() -> list[dict[str, Any]]:
    return await db.list_missions()


@router.get("/missions/{mission_id}")
async def get_mission(mission_id: str) -> dict[str, Any]:
    mission = await db.get_mission(mission_id)
    if not mission:
        raise HTTPException(status_code=404, detail="Mission not found")
    mission["inputs"] = await db.get_mission_inputs(mission_id)
    return mission


@router.get("/missions/{mission_id}/dashboard")
async def get_mission_dashboard(mission_id: str) -> dict[str, Any]:
    """Aggregate all results for a mission, grouped by data_type."""
    mission = await db.get_mission(mission_id)
    if not mission:
        raise HTTPException(status_code=404, detail="Mission not found")
    scans = await db.get_mission_scans(mission_id)
    by_type = await db.get_mission_results_by_type(mission_id)
    return {
        "mission": mission,
        "scans": scans,
        "by_type": by_type,
    }


@router.get("/missions/{mission_id}/knowledge")
async def get_mission_knowledge(
    mission_id: str,
    data_type: Optional[str] = None,
    exclude_fp: bool = False,
) -> list[dict[str, Any]]:
    mission = await db.get_mission(mission_id)
    if not mission:
        raise HTTPException(status_code=404, detail="Mission not found")
    return await db.get_mission_knowledge(mission_id, data_type=data_type,
                                          exclude_false_positives=exclude_fp)


@router.get('/artifacts/{filename}')
async def download_artifact(filename: str):
    safe_name = os.path.basename(filename)
    artifact_path = os.path.join('/data/reports', safe_name)
    if not os.path.isfile(artifact_path):
        raise HTTPException(status_code=404, detail='Artifact not found')
    return FileResponse(artifact_path, filename=safe_name, media_type='application/octet-stream')


@router.delete("/missions/{mission_id}", status_code=200)
async def delete_mission(mission_id: str) -> dict[str, Any]:
    mission = await db.get_mission(mission_id)
    if not mission:
        raise HTTPException(status_code=404, detail="Mission not found")
    scans_deleted = await db.delete_mission(mission_id)
    return {"ok": True, "mission_id": mission_id, "scans_deleted": scans_deleted}


@router.post("/missions/{mission_id}/inputs", status_code=201)
async def add_mission_input(mission_id: str, body: dict) -> dict[str, Any]:
    mission = await db.get_mission(mission_id)
    if not mission:
        raise HTTPException(status_code=404, detail="Mission not found")
    inp_type = body.get("type", "domain")
    inp_value = (body.get("value") or "").strip()
    if not inp_value:
        raise HTTPException(status_code=400, detail="value is required")
    inp = await db.add_mission_input(mission_id, inp_type, inp_value)
    return inp


@router.delete("/missions/{mission_id}/inputs/{input_id}", status_code=200)
async def delete_mission_input(mission_id: str, input_id: int) -> dict[str, Any]:
    mission = await db.get_mission(mission_id)
    if not mission:
        raise HTTPException(status_code=404, detail="Mission not found")
    deleted = await db.delete_mission_input(input_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Input not found")
    return {"ok": True}


@router.patch("/results/{result_id}/false-positive", status_code=200)
async def set_false_positive(result_id: int, body: dict) -> dict[str, Any]:
    value = bool(body.get("value", True))
    updated = await db.set_false_positive(result_id, value)
    if not updated:
        raise HTTPException(status_code=404, detail="Result not found")
    return {"ok": True}


# ── REST scans ─────────────────────────────────────────────────────────────────

@router.post("/scans", status_code=201)
async def create_scan(body: ScanCreate, background_tasks: BackgroundTasks) -> dict[str, Any]:
    # mission_id is required
    mission = await db.get_mission(body.mission_id)
    if not mission:
        raise HTTPException(status_code=404, detail="Mission not found")

    # Block if a scan is already running in this mission
    active = await db.get_active_scan_for_mission(body.mission_id)
    if active:
        raise HTTPException(
            status_code=409,
            detail=f"Scan {active['id']} is already running in this mission. Wait for it to complete.",
        )

    # Derive target and input_type from first mission input
    mission_inputs_list = await db.get_mission_inputs(body.mission_id)
    if mission_inputs_list:
        first_input = mission_inputs_list[0]
        target = first_input["value"]
        input_type = first_input["type"]
    else:
        raise HTTPException(
            status_code=400,
            detail="Mission has no inputs. Add at least one input (domain/IP/URL) before scanning.",
        )

    # Resolve which tools to run
    if body.tools is not None:
        tools = body.tools
        unknown = [t for t in tools if t not in available_tools()]
        if unknown:
            raise HTTPException(
                status_code=400,
                detail=f"Unknown tools: {unknown}. Available: {available_tools()}",
            )
    elif body.categories is not None:
        by_cat = tools_by_category()
        tools = []
        unknown_cats = []
        for cat_str in body.categories:
            try:
                cat = ToolCategory(cat_str)
            except ValueError:
                unknown_cats.append(cat_str)
                continue
            tools.extend(t.name for t in by_cat.get(cat, []))
        if unknown_cats:
            valid = [c.value for c in ToolCategory]
            raise HTTPException(
                status_code=400,
                detail=f"Unknown categories: {unknown_cats}. Valid: {valid}",
            )
        if not tools:
            raise HTTPException(
                status_code=400,
                detail="No tools found for the requested categories.",
            )
    else:
        tools = available_tools()

    # Filter tools reachable from the declared input_type.
    # A tool is reachable if ALL its input_types are reachable
    # (starting from {input_type}, expanding via output_types of reachable tools).
    try:
        seed_type = DataType(input_type)
    except ValueError:
        seed_type = DataType.DOMAIN

    reachable_types: set[DataType] = {seed_type}

    # Also consider data types already present in the mission knowledge.
    # This allows reporting/post-processing tools (e.g. reconroyale) to run
    # against existing mission results even when selected alone.
    try:
        existing_by_type = await db.get_mission_results_by_type(body.mission_id)
        for dt_str, rows in (existing_by_type or {}).items():
            if not rows:
                continue
            try:
                reachable_types.add(DataType(dt_str))
            except ValueError:
                continue
    except Exception:
        pass

    changed = True
    while changed:
        changed = False
        for tname in tools:
            tool = REGISTRY.get(tname)
            if not tool:
                continue
            if tool.input_types and all(dt in reachable_types for dt in tool.input_types):
                new = set(tool.output_types) - reachable_types
                if new:
                    reachable_types |= new
                    changed = True

    # Keep tools reachable from seed type
    tools = [
        t for t in tools
        if (tool := REGISTRY.get(t)) is None
        or not tool.input_types
        or any(dt in reachable_types for dt in tool.input_types)
    ]

    scan_id = str(uuid.uuid4())
    _tool_opts: dict = dict(body.tool_options or {})
    scan = await db.create_scan(scan_id, target, tools, mission_id=body.mission_id, tool_options=_tool_opts)
    try:
        background_tasks.add_task(
            run_scan, scan_id, target, tools, body.mission_id, input_type,
            None,  # resumed_from
            _tool_opts,
        )
    except Exception as exc:
        logger.exception("[scan:%s] add_task failed: %s", scan_id, exc)
        # Fallback: schedule without tool_options
        background_tasks.add_task(
            run_scan, scan_id, target, tools, body.mission_id, input_type,
        )
    return scan


@router.get("/scans")
async def list_scans() -> list[dict[str, Any]]:
    return await db.list_scans()


@router.get("/scans/{scan_id}")
async def get_scan(scan_id: str) -> dict[str, Any]:
    scan = await db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return scan


@router.post("/scans/{scan_id}/stop")
async def stop_scan(scan_id: str) -> dict[str, Any]:
    """Request a running scan to stop after the current tool/phase completes."""
    scan = await db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan["status"] not in ("running",):
        raise HTTPException(status_code=400, detail=f"Scan is not running (status: {scan['status']})")
    _stop_requested.add(scan_id)
    await db.update_scan_status(scan_id, "stopping")
    await manager.broadcast(scan_id, {"event": "scan_stopping", "scan_id": scan_id})
    return {"ok": True, "message": "Stop requested — scan will stop after the current tool finishes."}


@router.post("/scans/{scan_id}/resume")
async def resume_scan(
    scan_id: str,
    background_tasks: BackgroundTasks,
) -> dict[str, Any]:
    """Resume a stopped/interrupted scan in-place — same scan ID, runs only the missing tools."""
    scan = await db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    if scan["status"] not in ("stopped", "interrupted", "failed"):
        raise HTTPException(status_code=400, detail=f"Scan cannot be resumed (status: {scan['status']})")

    # Find which tools already completed successfully
    tool_runs = scan.get("tool_runs", [])
    completed_tools = {r["tool"] for r in tool_runs if r["status"] == "completed"}
    all_tools = scan.get("tools", [])
    remaining_tools = [t for t in all_tools if t not in completed_tools]

    if not remaining_tools:
        raise HTTPException(status_code=400, detail="All tools already completed — nothing to resume.")

    # Resume in-place: same scan_id, run only remaining tools.
    # Prior results stay in DB and are visible in the UI.
    # Pre-load completed results as context via resumed_from=scan_id.
    background_tasks.add_task(
        run_scan, scan_id, scan["target"], remaining_tools, scan.get("mission_id"),
        "domain", scan_id,  # resumed_from = self, to load prior results as context
    )

    return {
        "ok": True,
        "scan_id": scan_id,
        "target": scan["target"],
        "tools": remaining_tools,
        "skipped": list(completed_tools),
    }


@router.get("/scans/{scan_id}/results")
async def get_scan_results(
    scan_id: str,
    tool: str | None = None,
    include_filtered: bool = True,
    limit: int | None = None,
    offset: int = 0,
) -> list[dict[str, Any]]:
    scan = await db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return await db.get_results(scan_id, tool=tool, include_filtered=include_filtered,
                                 limit=limit, offset=offset)


@router.get("/scans/{scan_id}/log")
async def get_scan_log(scan_id: str) -> list[dict[str, Any]]:
    """Return chronological log of all tool invocations with inputs and outputs."""
    import json as _json
    import aiosqlite
    from config import DB_PATH

    scan = await db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    query = """
        SELECT
            tr.id, tr.tool, tr.invocation_id, tr.status, tr.duration_s, tr.error,
            tr.inputs_json, tr.raw_stdout, tr.raw_stderr, tr.created_at, tr.updated_at,
            COUNT(r.id) as output_count
        FROM tool_runs tr
        LEFT JOIN results r ON r.scan_id = tr.scan_id AND r.tool = tr.tool
        WHERE tr.scan_id = ?
        GROUP BY tr.id
        ORDER BY tr.created_at ASC
    """

    async with aiosqlite.connect(DB_PATH) as conn:
        conn.row_factory = aiosqlite.Row
        async with conn.execute(query, (scan_id,)) as cur:
            rows = await cur.fetchall()

    # For each tool run, fetch a sample of its outputs (up to 50)
    result = []
    async with aiosqlite.connect(DB_PATH) as conn:
        conn.row_factory = aiosqlite.Row
        for row in rows:
            d = dict(row)
            # Parse inputs
            try:
                inputs_list = _json.loads(d.get("inputs_json") or "[]")
            except Exception:
                inputs_list = []

            # Fetch output samples for this tool (grouped by invocation would be ideal,
            # but results don't store invocation_id, so we use tool)
            async with conn.execute(
                "SELECT data, data_type FROM results WHERE scan_id=? AND tool=? ORDER BY created_at ASC LIMIT 50",
                (scan_id, d["tool"])
            ) as rcur:
                result_rows = await rcur.fetchall()

            outputs = []
            for rr in result_rows:
                try:
                    item = _json.loads(rr["data"])
                    if rr["data_type"]:
                        item["_type"] = rr["data_type"]
                    outputs.append(item)
                except Exception:
                    pass

            result.append({
                "invocation_id": d["invocation_id"] or f"{d['tool']}#1",
                "tool": d["tool"],
                "status": d["status"],
                "duration_s": d["duration_s"],
                "error": d["error"],
                "input_count": len(inputs_list),
                "inputs": inputs_list,
                "output_count": d["output_count"],
                "outputs": outputs[:20],  # cap at 20 for response size
                "started_at": d["created_at"],
                "completed_at": d["updated_at"],
                "raw_stdout": d.get("raw_stdout") or "",
                "raw_stderr": d.get("raw_stderr") or "",
            })

    return result


@router.get("/scans/{scan_id}/log/{invocation_id}/results")
async def get_invocation_results(scan_id: str, invocation_id: str) -> list[dict[str, Any]]:
    """Return all results for a specific invocation (matched by tool name)."""
    import json as _json
    import aiosqlite
    from config import DB_PATH

    scan = await db.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")

    # Extract tool name from invocation_id (format: toolname#N)
    tool_name = invocation_id.split("#")[0] if "#" in invocation_id else invocation_id

    async with aiosqlite.connect(DB_PATH) as conn:
        conn.row_factory = aiosqlite.Row
        async with conn.execute(
            "SELECT * FROM results WHERE scan_id=? AND tool=? ORDER BY created_at ASC",
            (scan_id, tool_name)
        ) as cur:
            rows = await cur.fetchall()

    result = []
    for row in rows:
        d = dict(row)
        try:
            d["data"] = _json.loads(d["data"])
        except Exception:
            pass
        d["ai_filtered"] = bool(d["ai_filtered"])
        result.append(d)
    return result


# ── DAG engine helpers ─────────────────────────────────────────────────────────

def _primary_value(item: dict) -> str:
    """Extract the primary dedup value from a result item."""
    for field in ("domain", "ip", "url", "email", "value", "host", "subdomain", "port"):
        if item.get(field):
            return str(item[field])
    return str(sorted((k, str(v)) for k, v in item.items() if not k.startswith("_")))


def _input_key(item: dict) -> str:
    """Stable dedup key for an input item arriving on a channel."""
    item_type = item.get("_type", "")
    for field in ("domain", "ip", "url", "host", "value", "email", "subdomain"):
        if item.get(field):
            return f"{item_type}:{item[field]}"
    return f"{item_type}:{sorted(item.items())}"


def build_dag(tool_names: list[str]) -> dict[str, list[str]]:
    """Build DAG based on phases: each tool depends on all tools in earlier phases.

    This matches the phase-based pipeline runner — tools in phase N wait for
    all tools in phases 0..N-1 to complete before starting.
    """
    dag: dict[str, list[str]] = {}
    for name in tool_names:
        tool = REGISTRY.get(name)
        if not tool:
            dag[name] = []
            continue
        my_phase = getattr(tool, "phase", 0)
        # Deps = all selected tools in strictly earlier phases
        deps = [
            other for other in tool_names
            if other != name
            and REGISTRY.get(other)
            and getattr(REGISTRY[other], "phase", 0) < my_phase
        ]
        dag[name] = deps
    return dag


def _all_upstreams_done(
    tool_name: str,
    dag: dict[str, list[str]],
    completion_events: dict[str, asyncio.Event],
    domain_producers: list[str] | None = None,
) -> bool:
    """Return True when every upstream tool for tool_name has completed.
    For DOMAIN-consuming streaming tools, also wait for all batch DOMAIN producers to finish.
    """
    for dep in dag.get(tool_name, []):
        ev = completion_events.get(dep)
        if ev and not ev.is_set():
            return False
    # Extra: if this tool consumes DOMAIN, wait for all batch domain producers
    if domain_producers:
        for prod in domain_producers:
            ev = completion_events.get(prod)
            if ev and not ev.is_set():
                return False
    return True


async def _collect_batch(
    channels: dict[DataType, asyncio.Queue],
    input_types: list[DataType],
    window_s: float,
    max_size: int,
    upstreams_done_fn: "Callable[[], bool] | None" = None,
) -> list[dict]:
    """
    Collect up to *max_size* items from *input_types* channels within *window_s* seconds.
    Returns early if:
    - max_size is reached, OR
    - window expires, OR
    - upstreams_done_fn() returns True AND all queues are empty (no more items coming)
    """
    batch: list[dict] = []
    loop = asyncio.get_event_loop()
    deadline = loop.time() + window_s

    while True:
        remaining = deadline - loop.time()
        if remaining <= 0 or len(batch) >= max_size:
            break
        got_any = False
        for dt in input_types:
            ch = channels[dt]
            try:
                item = await asyncio.wait_for(ch.get(), timeout=min(0.5, max(0.001, remaining)))
                batch.append(item)
                got_any = True
                if len(batch) >= max_size:
                    break
            except asyncio.TimeoutError:
                continue
        # Re-check remaining after each round
        if not got_any:
            # No items this round — check if upstreams are done AND queues are empty
            if upstreams_done_fn and upstreams_done_fn():
                all_empty = all(
                    channels[dt].empty()
                    for dt in input_types
                    if dt in channels
                )
                if all_empty:
                    break  # Nothing more will ever arrive — exit early
            await asyncio.sleep(0)

    return batch


# ── DAG scan engine ────────────────────────────────────────────────────────────

async def run_scan(
    scan_id: str,
    target: str,
    tool_names: list[str],
    mission_id: Optional[str] = None,
    input_type: str = "domain",
    resumed_from: Optional[str] = None,
    tool_options: Optional[dict] = None,
) -> None:
    """Background task: run tools."""
    logger.info("[scan:%s] run_scan started tool_options=%s", scan_id, list((tool_options or {}).keys()))
    try:
        await _run_scan_inner(scan_id, target, tool_names, mission_id,
                              input_type=input_type, resumed_from=resumed_from,
                              tool_options=tool_options or {})
    except Exception as exc:
        logger.exception("[scan:%s] run_scan crashed: %s", scan_id, exc)
        await db.update_scan_status(scan_id, "failed")


async def _run_scan_inner(
    scan_id: str,
    target: str,
    tool_names: list[str],
    mission_id: Optional[str] = None,
    input_type: str = "domain",
    resumed_from: Optional[str] = None,
    tool_options: Optional[dict] = None,
) -> None:
    tool_options = tool_options or {}
    await db.update_scan_status(scan_id, "running")
    # Build DAG
    dag = build_dag(tool_names)

    # Emit scan_started + scan_dag events with typed edge info
    dag_nodes = []
    for tname in tool_names:
        t = REGISTRY.get(tname)
        if t:
            # Build edges: for each dep, show which DataTypes flow on the edge
            edges = []
            for dep_name in dag.get(tname, []):
                dep_tool = REGISTRY.get(dep_name)
                if dep_tool:
                    shared_types = [
                        dt.value
                        for dt in dep_tool.output_types
                        if dt in t.input_types
                    ]
                    edges.append({
                        "from": dep_name,
                        "data_types": shared_types,
                    })
            dag_nodes.append({
                "tool": tname,
                "input_types": [dt.value for dt in t.input_types],
                "output_types": [dt.value for dt in t.output_types],
                "deps": dag.get(tname, []),
                "edges": edges,
                "stream_inputs": t.stream_inputs,
            })

    await manager.broadcast(scan_id, {
        "event": "scan_started",
        "scan_id": scan_id,
        "target": target,
        "tools": tool_names,
    })
    await manager.broadcast(scan_id, {
        "event": "scan_dag",
        "nodes": dag_nodes,
    })

    # Load mission knowledge for dedup (known values from prior scans, excluding FP)
    mission_known: set[str] = set()
    if mission_id:
        _dedup_knowledge = await db.get_mission_knowledge(mission_id, exclude_false_positives=True)
        for entry in _dedup_knowledge:
            if entry.get("value"):
                mission_known.add(str(entry["value"]))

    # ── Channel system (pub/sub) ────────────────────────────────────────────
    # Each DataType has a list of per-subscriber queues.
    # When a tool publishes an item, it is pushed to ALL subscriber queues.
    # This ensures dnsx and httpx both receive every DOMAIN item independently.
    channel_subscribers: dict[DataType, list[asyncio.Queue]] = {dt: [] for dt in DataType}

    def make_subscriber(data_types: list[DataType]) -> dict[DataType, asyncio.Queue]:
        """Create one private queue per DataType for a subscriber, and register it."""
        queues: dict[DataType, asyncio.Queue] = {}
        for dt in data_types:
            q: asyncio.Queue = asyncio.Queue()
            channel_subscribers[dt].append(q)
            queues[dt] = q
        return queues

    async def publish(item: dict) -> None:
        """Publish item to all subscribers of its _type channel.
        Items already published (same type+value) are silently dropped
        to prevent recursive loops (e.g. dnsx emitting domains that re-trigger dnsx).
        """
        item_type_str = item.get("_type")
        if not item_type_str:
            return
        try:
            dt = DataType(item_type_str)
        except ValueError:
            return

        # Fast in-memory dedup (within this scan)
        pv = _primary_value(item)
        pub_key = f"{item_type_str}:{pv}"
        if pub_key in global_published:
            return
        global_published.add(pub_key)

        for q in channel_subscribers[dt]:
            await q.put(item)

    # Seed DOMAIN channel AFTER subscribers are registered (done below)
    # We'll push the seed domain after creating feeder tasks.

    # Per-tool completion events (set when the tool's feeder/non-streaming task finishes)
    completion_events: dict[str, asyncio.Event] = {n: asyncio.Event() for n in tool_names}

    # Accumulated context: tool_name -> list[dict]  (read-only reference for run_batch)
    context_lock = asyncio.Lock()
    context: dict[str, list[dict[str, Any]]] = {n: [] for n in tool_names}

    # Per-tool dedup of processed input items (prevents recursive loops)
    processed_inputs: dict[str, set[str]] = {n: set() for n in tool_names}

    # Global dedup of ALL published items — prevents cross-tool recursive loops
    # e.g. dnsx emits domain → dnsx picks it up again
    global_published: set[str] = set()

    # Per-tool invocation counter + hard limit
    invocation_counters: dict[str, int] = {n: 0 for n in tool_names}
    MAX_INVOCATIONS_PER_TOOL = 20  # hard cap to prevent runaway recursion

    # Track all invocation tasks for proper cleanup
    all_invocation_tasks: list[asyncio.Task] = []

    # ── Invocation runner ───────────────────────────────────────────────────

    async def run_invocation(
        tool_name: str,
        inv_id: str,
        items: list[dict[str, Any]],
    ) -> None:
        """Run one batch invocation of a streaming tool."""
        tool = REGISTRY[tool_name]

        # Describe the batch for the WS event
        input_descs = []
        for it in items[:10]:  # cap at 10 for WS payload size
            for field in ("domain", "ip", "url", "host", "value"):
                if it.get(field):
                    input_descs.append(str(it[field]))
                    break

        run_id = await db.create_tool_run(scan_id, tool_name, invocation_id=inv_id, inputs=input_descs)
        await db.update_tool_run(run_id, status="running")
        await manager.broadcast(scan_id, {
            "event": "tool_started",
            "tool": tool_name,
            "invocation_id": inv_id,
            "category": tool.category.value,
            "input_count": len(items),
            "inputs": input_descs,
        })

        start = time.monotonic()
        collected: list[dict[str, Any]] = []

        async def on_result(item: dict[str, Any]) -> None:
            # Determine _type: trust item's own _type if present, else use first output_type
            if "_type" not in item and tool.output_types:
                item["_type"] = tool.output_types[0].value

            # Dedup check (global per-tool)
            pv = _primary_value(item)
            async with context_lock:
                already = pv in processed_inputs[tool_name]
            if already:
                return
            async with context_lock:
                processed_inputs[tool_name].add(pv)
                context[tool_name].append(item)

            # Mission known check
            is_known = pv in mission_known
            item["_known"] = is_known
            if not is_known and mission_id:
                mission_known.add(pv)

            collected.append(item)

            # Publish to all subscribers of this item's type
            await publish(item)

            # Persist with explicit value column
            dt_value = item.get("_type", "")
            await db.insert_result(
                scan_id, tool_name, item,
                ai_filtered=False,
                mission_id=mission_id,
                data_type=dt_value,
                value=pv,
            )

            await manager.broadcast(scan_id, {
                "event": "tool_result",
                "tool": tool_name,
                "invocation_id": inv_id,
                "data": item,
            })

        async with context_lock:
            ctx_snapshot = {k: list(v) if isinstance(v, list) else v for k, v in context.items()}

        try:
            result = await tool.run_batch(target, items, ctx_snapshot, on_result=on_result)
        except Exception as exc:
            logger.exception(
                "[scan:%s] Tool %s invocation %s raised unexpected exception",
                scan_id, tool_name, inv_id,
            )
            await db.update_tool_run(run_id, status="failed", error=str(exc))
            await manager.broadcast(scan_id, {
                "event": "error",
                "tool": tool_name,
                "invocation_id": inv_id,
                "message": str(exc),
            })
            return

        if result.error:
            await db.update_tool_run(
                run_id, status="failed", error=result.error,
                duration_s=result.duration_s,
            )
            await manager.broadcast(scan_id, {
                "event": "error",
                "tool": tool_name,
                "invocation_id": inv_id,
                "message": result.error,
            })
            return

        duration = time.monotonic() - start
        await db.update_tool_run(
            run_id,
            status="completed",
            total=len(collected),
            duration_s=duration,
        )
        await manager.broadcast(scan_id, {
            "event": "tool_completed",
            "tool": tool_name,
            "invocation_id": inv_id,
            "total": len(collected),
            "duration_s": round(duration, 2),
        })

    # ── Feeder task for streaming tools ─────────────────────────────────────

    # Batch tools that produce DOMAIN — streaming DOMAIN consumers must wait for them
    domain_producers = [
        n for n in tool_names
        if REGISTRY.get(n)
        and not REGISTRY[n].stream_inputs
        and DataType.DOMAIN in REGISTRY[n].output_types
    ]

    async def feed_tool(tool_name: str, private_queues: dict[DataType, asyncio.Queue]) -> None:
        """
        Watch input channels for a streaming tool.
        Collect items in time-windowed batches and spawn invocations.
        Uses private per-subscriber queues so multiple tools consuming the same
        DataType each get their own copy of every item.
        """
        tool = REGISTRY[tool_name]
        inv_counter = 0

        # For DOMAIN-consuming streamers: also wait for batch domain producers
        extra_wait = domain_producers if DataType.DOMAIN in tool.input_types else None

        def upstreams_done() -> bool:
            return _all_upstreams_done(tool_name, dag, completion_events, extra_wait)

        while True:
            batch = await _collect_batch(
                private_queues, tool.input_types, BATCH_WINDOW_S, BATCH_MAX_SIZE,
                upstreams_done_fn=upstreams_done,
            )

            if not batch:
                # No items arrived in this window
                if upstreams_done():
                    break
                # Upstreams still running; loop again
                continue

            # Dedup batch
            new_items: list[dict] = []
            for item in batch:
                key = _input_key(item)
                if key in processed_inputs[tool_name]:
                    continue

                # Mission-level DB dedup: check if this tool already processed this input
                if mission_id:
                    item_type = item.get("_type", "")
                    item_val = _primary_value(item)
                    already = await db.has_processed_input(mission_id, tool_name, item_type, item_val)
                    if already:
                        processed_inputs[tool_name].add(key)  # also cache locally
                        continue
                    await db.mark_processed_input(mission_id, tool_name, item_type, item_val, scan_id)

                processed_inputs[tool_name].add(key)
                new_items.append(item)

            if new_items:
                if inv_counter >= MAX_INVOCATIONS_PER_TOOL:
                    logger.warning("[scan:%s] %s hit max invocations (%d), dropping %d items",
                                   scan_id, tool_name, MAX_INVOCATIONS_PER_TOOL, len(new_items))
                else:
                    inv_counter += 1
                    inv_id = f"{tool_name}#{inv_counter}"
                    task = asyncio.create_task(
                        run_invocation(tool_name, inv_id, new_items)
                    )
                    all_invocation_tasks.append(task)

        # After all upstreams done, drain any remaining items from private queues
        # (items that arrived during the last window and weren't collected)
        remaining: list[dict] = []
        for dt in tool.input_types:
            q = private_queues.get(dt)
            if q is None:
                continue
            while True:
                try:
                    remaining.append(q.get_nowait())
                except asyncio.QueueEmpty:
                    break

        if remaining:
            new_items = []
            for item in remaining:
                key = _input_key(item)
                if key in processed_inputs[tool_name]:
                    continue

                # Mission-level DB dedup during drain
                if mission_id:
                    item_type = item.get("_type", "")
                    item_val = _primary_value(item)
                    already = await db.has_processed_input(mission_id, tool_name, item_type, item_val)
                    if already:
                        processed_inputs[tool_name].add(key)
                        continue
                    await db.mark_processed_input(mission_id, tool_name, item_type, item_val, scan_id)

                processed_inputs[tool_name].add(key)
                new_items.append(item)
            if new_items:
                if inv_counter >= MAX_INVOCATIONS_PER_TOOL:
                    logger.warning("[scan:%s] %s hit max invocations at drain, dropping %d items",
                                   scan_id, tool_name, len(new_items))
                else:
                    inv_counter += 1
                    inv_id = f"{tool_name}#{inv_counter}"
                    task = asyncio.create_task(
                        run_invocation(tool_name, inv_id, new_items)
                    )
                    all_invocation_tasks.append(task)
                    await task  # wait for this last batch before signalling done

        completion_events[tool_name].set()

    # ── Lambda invocation strategy helper ───────────────────────────────────

    async def _lambda_invoke_stratified(
        tool_name: str,
        ctx: dict[str, Any],
        on_result_cb,
    ) -> "ToolResult":
        """
        Invoke a Lambda tool according to its lambda_strategy, or via
        generate_invocations() if the tool defines it.

        Strategies:
          - generate_invocations() : tool yields one payload per Lambda call (custom sharding)
          - "single"   : one call with full context (default)
          - "batch"    : split context items of input_types[0] into chunks
          - "per_item" : one Lambda call per item of input_types[0]
        Returns a merged ToolResult.
        """
        import lambda_executor as le
        from tools.base import ToolResult

        tool = REGISTRY[tool_name]

        # ── Custom generator strategy ─────────────────────────────────────────
        # If the tool defines generate_invocations(), use it to produce payloads.
        # Pre-compute inputs once here so tools don't need to call iter_inputs() themselves.
        tool_inputs = tool.iter_inputs(ctx)
        gen = tool.generate_invocations(target, tool_inputs, ctx)
        # Check if it actually yields anything (is a real generator)
        try:
            first_payload = await gen.__anext__()
        except StopAsyncIteration:
            # Generator is empty — fall through to standard strategy
            first_payload = None
        except AttributeError:
            # generate_invocations returned None (default) — not a generator
            first_payload = None

        if first_payload is not None:
            all_items: list[dict[str, Any]] = []
            total_duration = 0.0
            errors: list[str] = []

            # Pre-warm: ensure Lambda is deployed/checked ONCE before streaming
            mode = await le.get_mode()
            if mode == "remote":
                import lambda_deploy as _ld
                ok, msg = await _ld.ensure_deployed()
                if not ok:
                    return ToolResult(
                        tool=tool_name, items=[],
                        error=f"Lambda not available: {msg}",
                        duration_s=0.0, raw_stdout="", raw_stderr=msg,
                    )

            try:
                from pipeline_config import LAMBDA_MAX_CONCURRENCY as _concurrency
            except ImportError:
                _concurrency = 10
            sem = asyncio.Semaphore(_concurrency)

            t_gather_start = time.monotonic()
            invocation_idx = 0
            pending_tasks: list[asyncio.Task] = []

            async def _invoke_with_payload(idx: int, payload: dict) -> None:
                nonlocal total_duration
                async with sem:
                    t0 = time.monotonic()
                    payload_ctx = {**ctx, "_invocation_payload": payload}
                    lres = await le.invoke_tool(tool_name, target, payload_ctx)
                    elapsed = time.monotonic() - t0
                    logger.info(
                        "[scan:%s] Tool %s — invocation %d done in %.1fs (error=%s)",
                        scan_id, tool_name, idx + 1, elapsed, lres.get("error"),
                    )
                    if lres.get("error"):
                        errors.append(f"invocation {idx}: {lres['error']}")
                    for item in lres.get("items", []):
                        await on_result_cb(item)
                        all_items.append(item)
                    total_duration += lres.get("duration_s", 0.0)

            # Stream: submit Lambda tasks as soon as each payload is yielded
            # First payload already consumed — submit it immediately
            task = asyncio.create_task(_invoke_with_payload(invocation_idx, first_payload))
            pending_tasks.append(task)
            invocation_idx += 1

            async for payload in gen:
                task = asyncio.create_task(_invoke_with_payload(invocation_idx, payload))
                pending_tasks.append(task)
                invocation_idx += 1

            logger.info(
                "[scan:%s] Tool %s — streaming generate_invocations: %d tasks submitted, concurrency=%d",
                scan_id, tool_name, len(pending_tasks), _concurrency,
            )

            # Wait for all submitted tasks to complete
            await asyncio.gather(*pending_tasks)
            logger.info(
                "[scan:%s] Tool %s — all invocations complete in %.1fs wall-clock",
                scan_id, tool_name, time.monotonic() - t_gather_start,
            )

            return ToolResult(
                tool=tool_name,
                items=all_items,
                error="; ".join(errors) if errors else None,
                duration_s=total_duration,
                raw_stdout="",
                raw_stderr="",
            )

        # ── Standard strategies ───────────────────────────────────────────────
        strategy = tool.lambda_strategy
        # Derive input type key from the tool's first declared input type.
        # No need for a separate lambda_input_type attribute — it's always input_types[0].
        input_type_key = tool.input_types[0].value if tool.input_types else "domain"
        batch_size = tool.lambda_batch_size

        if strategy == "single":
            lres = await le.invoke_tool(tool_name, target, ctx)
            for item in lres.get("items", []):
                await on_result_cb(item)
            return ToolResult(
                tool=tool_name,
                items=lres.get("items", []),
                error=lres.get("error"),
                duration_s=lres.get("duration_s", 0.0),
                raw_stdout=lres.get("raw_stdout", ""),
                raw_stderr=lres.get("raw_stderr", ""),
            )

        # Collect all items of the right type from context
        all_inputs: list[dict[str, Any]] = []
        for src_items in ctx.values():
            if not isinstance(src_items, list):
                continue
            for it in src_items:
                if not isinstance(it, dict):
                    continue
                if it.get("_type") == input_type_key or it.get("_type") == f"dns_{input_type_key.upper()}":
                    all_inputs.append(it)
        # De-duplicate by value
        seen: set[str] = set()
        unique_inputs: list[dict[str, Any]] = []
        for it in all_inputs:
            v = it.get("value") or it.get(input_type_key) or it.get("host") or ""
            if v and v not in seen:
                seen.add(v)
                unique_inputs.append(it)

        if not unique_inputs:
            # Fallback to single call
            lres = await le.invoke_tool(tool_name, target, ctx)
            for item in lres.get("items", []):
                await on_result_cb(item)
            return ToolResult(
                tool=tool_name, items=lres.get("items", []),
                error=lres.get("error"), duration_s=lres.get("duration_s", 0.0),
                raw_stdout=lres.get("raw_stdout", ""), raw_stderr=lres.get("raw_stderr", ""),
            )

        if strategy == "per_item":
            chunks = [[it] for it in unique_inputs]
        else:  # "batch"
            chunks = [unique_inputs[i:i+batch_size] for i in range(0, len(unique_inputs), batch_size)]

        all_items: list[dict[str, Any]] = []
        total_duration = 0.0
        errors: list[str] = []

        logger.info("[scan:%s] Tool %s → Lambda strategy=%s inputs=%d chunks=%d",
                    scan_id, tool_name, strategy, len(unique_inputs), len(chunks))

        for i, chunk in enumerate(chunks):
            # Check stop flag between chunks
            if scan_id in _stop_requested:
                logger.info("[scan:%s] Tool %s — stop requested, halting at chunk %d/%d",
                            scan_id, tool_name, i, len(chunks))
                break

            # Minimal context: only the chunk items + base target.
            # Do NOT include the full context (e.g. 4766 alterx domains) —
            # that would bloat the Lambda payload and defeat the purpose of batching.
            chunk_ctx: dict[str, Any] = {
                "_input": ctx.get("_input", []),
                f"_chunk_{input_type_key}": chunk,
            }

            lres = await le.invoke_tool(tool_name, target, chunk_ctx)
            if lres.get("error"):
                errors.append(f"chunk {i}: {lres['error']}")
            for item in lres.get("items", []):
                await on_result_cb(item)
                all_items.append(item)
            total_duration += lres.get("duration_s", 0.0)

        return ToolResult(
            tool=tool_name,
            items=all_items,
            error="; ".join(errors) if errors else None,
            duration_s=total_duration,
            raw_stdout="",
            raw_stderr="",
        )

    # ── Non-streaming tool task ──────────────────────────────────────────────

    async def run_tool_task_batch(tool_name: str) -> None:
        """
        For tools with stream_inputs=False:
        - If input_types is empty OR tool only consumes base domain: run immediately on target
        - Otherwise: wait for all upstream streaming tools to complete, then run once
        """
        tool = REGISTRY.get(tool_name)
        if tool is None:
            await manager.broadcast(scan_id, {
                "event": "error",
                "tool": tool_name,
                "message": f"Tool '{tool_name}' not found in registry",
            })
            completion_events[tool_name].set()
            return

        # No waiting needed — phases handle ordering.
        # All tools in this phase start simultaneously; previous phases already completed.

        # Collect inputs from context for display
        input_items = []
        async with context_lock:
            for tool_items in context.values():
                if not isinstance(tool_items, list):
                    continue  # skip non-list context entries (_tool_options etc.)
                for item in tool_items:
                    if not isinstance(item, dict):
                        continue
                    if any(dt.value == item.get("_type") for dt in tool.input_types):
                        val = _primary_value(item)
                        if val and val not in input_items:
                            input_items.append(val)
        # Store preview + total count — full list would bloat the DB for large inputs
        input_preview = input_items[:20]
        run_id = await db.create_tool_run(scan_id, tool_name, inputs=input_preview,
                                          input_count=len(input_items))
        await db.update_tool_run(run_id, status="running")
        await manager.broadcast(scan_id, {
            "event": "tool_started",
            "tool": tool_name,
            "category": tool.category.value,
            "input_count": len(input_items),
            "inputs": input_preview,
        })

        start = time.monotonic()
        collected: list[dict[str, Any]] = []
        # In-memory dedup for this tool run: (data_type, value) → already emitted
        _emitted: set[tuple[str, str]] = set()

        async def on_result(item: dict[str, Any]) -> None:
            if "_type" not in item and tool.output_types:
                item["_type"] = tool.output_types[0].value
            # Drop NXDOMAIN records — no actionable data
            if item.get("_type") == "dns_NX":
                return

            pv = _primary_value(item)

            # Dedup within this tool run — prevents broadcasting the same result
            # multiple times when a domain appears in more than one batch chunk
            dedup_key = (item.get("_type", ""), pv or "")
            if dedup_key in _emitted:
                return
            _emitted.add(dedup_key)

            is_known = pv in mission_known
            item["_known"] = is_known
            if not is_known and mission_id:
                mission_known.add(pv)

            collected.append(item)
            async with context_lock:
                context[tool_name].append(item)

            # Publish to all subscribers of this item's type
            await publish(item)

            dt_value = item.get("_type", "")
            # Items with _display=False are internal (DAG only) — skip DB + UI
            if item.get("_display", True):
                await db.insert_result(
                    scan_id, tool_name, item,
                    ai_filtered=False,
                    mission_id=mission_id,
                    data_type=dt_value,
                    value=pv,
                )
                await manager.broadcast(scan_id, {
                    "event": "tool_result",
                    "tool": tool_name,
                    "data": item,
                })

        async with context_lock:
            ctx_snapshot = {k: list(v) if isinstance(v, list) else v for k, v in context.items()}

        # Filter context: skip items already processed by this tool in this mission.
        # Exception: mission seed inputs (_source == "mission") are always kept —
        # they represent the core targets and should always be processed.
        if mission_id and tool.input_types:
            for key in list(ctx_snapshot.keys()):
                if not isinstance(ctx_snapshot[key], list):
                    continue
                filtered = []
                for item in ctx_snapshot[key]:
                    if not isinstance(item, dict):
                        filtered.append(item)
                        continue
                    # Always keep mission seed inputs
                    if item.get("_source") == "mission":
                        filtered.append(item)
                        continue
                    pv = _primary_value(item)
                    dt = item.get("_type", "")
                    already = await db.has_processed_input(mission_id, tool_name, dt, pv)
                    if not already:
                        filtered.append(item)
                        await db.mark_processed_input(mission_id, tool_name, dt, pv, scan_id)
                ctx_snapshot[key] = filtered

        try:
            import lambda_executor
            lambda_enabled = await lambda_executor.is_enabled()
            use_lambda = tool.supports_lambda and lambda_enabled
            logger.info("[scan:%s] Tool %s — use_lambda=%s", scan_id, tool_name, use_lambda)
            if use_lambda:
                logger.info("[scan:%s] Tool %s → Lambda", scan_id, tool_name)
                result = await _lambda_invoke_stratified(tool_name, ctx_snapshot, on_result)
            else:
                result = await tool.run(target, ctx_snapshot, on_result=on_result)
        except Exception as exc:
            logger.exception("[scan:%s] Tool %s raised unexpected exception", scan_id, tool_name)
            await db.update_tool_run(run_id, status="failed", error=str(exc))
            await manager.broadcast(scan_id, {
                "event": "error",
                "tool": tool_name,
                "message": str(exc),
            })
            completion_events[tool_name].set()
            return

        if result.error:
            await db.update_tool_run(
                run_id, status="failed", error=result.error, duration_s=result.duration_s,
                raw_stdout=result.raw_stdout or "", raw_stderr=result.raw_stderr or "",
            )
            await manager.broadcast(scan_id, {
                "event": "error",
                "tool": tool_name,
                "message": result.error,
            })
            completion_events[tool_name].set()
            return

        await db.update_tool_run(
            run_id,
            status="completed",
            total=len(collected),
            duration_s=result.duration_s,
            raw_stdout=result.raw_stdout or "",
            raw_stderr=result.raw_stderr or "",
        )
        await manager.broadcast(scan_id, {
            "event": "tool_completed",
            "tool": tool_name,
            "total": len(collected),
            "duration_s": round(result.duration_s, 2),
        })

        # AI filtering
        if tool.requires_ai_filter and collected:
            await manager.broadcast(scan_id, {"event": "ai_filter_started", "tool": tool_name})
            try:
                prompt = tool.ai_filter_prompt(collected)
                filter_result = await run_ai_filter(tool_name, collected, prompt)
                db_results = await db.get_results(scan_id, tool=tool_name)
                filtered_db_ids = [
                    db_results[i]["id"]
                    for i in filter_result.filtered
                    if i < len(db_results)
                ]
                if filtered_db_ids:
                    await db.mark_results_filtered(scan_id, tool_name, filtered_db_ids)
                await manager.broadcast(scan_id, {
                    "event": "ai_filter_completed",
                    "tool": tool_name,
                    "kept": filter_result.kept_count,
                    "filtered": filter_result.filtered_count,
                    "reason": filter_result.reason,
                })
            except Exception as exc:
                logger.warning("[scan:%s] AI filter failed for %s: %s", scan_id, tool_name, exc)
                await manager.broadcast(scan_id, {
                    "event": "error",
                    "tool": tool_name,
                    "message": f"AI filter error (results kept): {exc}",
                })

        completion_events[tool_name].set()

    # ── Batch tool from channel ─────────────────────────────────────────────

    async def run_tool_task_from_channel(
        tool_name: str,
        private_queues: dict[DataType, asyncio.Queue],
    ) -> None:
        """
        For batch tools (stream_inputs=False) that have input_types:
        Wait for all items from their input channels (until all upstream streamers done),
        collect them, then call tool.run() once with the target + context.
        The tool receives the target domain directly — channels just signal readiness.
        """
        tool = REGISTRY.get(tool_name)
        if not tool:
            completion_events[tool_name].set()
            return

        # Wait until all upstream streaming tools that produce our input types are done
        upstream_streamers = [
            dep for dep in dag.get(tool_name, [])
            if dep in completion_events and REGISTRY.get(dep) and REGISTRY[dep].stream_inputs
        ]
        for dep in upstream_streamers:
            await completion_events[dep].wait()

        # Now run the tool once with the full accumulated context
        run_id = await db.create_tool_run(scan_id, tool_name)
        await db.update_tool_run(run_id, status="running")
        await manager.broadcast(scan_id, {
            "event": "tool_started",
            "tool": tool_name,
            "category": tool.category.value,
        })

        start = time.monotonic()
        collected: list[dict[str, Any]] = []

        async def on_result(item: dict[str, Any]) -> None:
            if "_type" not in item and tool.output_types:
                item["_type"] = tool.output_types[0].value
            # Drop NXDOMAIN records — no actionable data
            if item.get("_type") == "dns_NX":
                return
            pv = _primary_value(item)
            is_known = pv in mission_known
            item["_known"] = is_known
            if not is_known and mission_id:
                mission_known.add(pv)
            collected.append(item)
            async with context_lock:
                context[tool_name].append(item)
            await publish(item)
            dt_value = item.get("_type", "")
            await db.insert_result(
                scan_id, tool_name, item,
                ai_filtered=False,
                mission_id=mission_id,
                data_type=dt_value,
                value=pv,
            )
            await manager.broadcast(scan_id, {
                "event": "tool_result",
                "tool": tool_name,
                "data": item,
            })

        async with context_lock:
            ctx_snapshot = {k: list(v) if isinstance(v, list) else v for k, v in context.items()}

        try:
            # Use Lambda executor if enabled and tool supports it
            import lambda_executor
            lambda_enabled = await lambda_executor.is_enabled()
            use_lambda = tool.supports_lambda and lambda_enabled
            logger.info("[scan:%s] Tool %s — supports_lambda=%s enabled=%s → use_lambda=%s",
                        scan_id, tool_name, tool.supports_lambda, lambda_enabled, use_lambda)
            if use_lambda:
                logger.info("[scan:%s] Tool %s → Lambda", scan_id, tool_name)
                lresult = await lambda_executor.invoke_tool(tool_name, target, ctx_snapshot)
                # Feed items through on_result to populate context + DB
                for item in lresult.get("items", []):
                    await on_result(item)
                from tools.base import ToolResult
                result = ToolResult(
                    tool=tool_name,
                    items=lresult.get("items", []),
                    error=lresult.get("error"),
                    duration_s=lresult.get("duration_s", 0.0),
                    raw_stdout=lresult.get("raw_stdout", ""),
                    raw_stderr=lresult.get("raw_stderr", ""),
                )
            else:
                result = await tool.run(target, ctx_snapshot, on_result=on_result)
        except Exception as exc:
            logger.exception("[scan:%s] Tool %s raised unexpected exception", scan_id, tool_name)
            await db.update_tool_run(run_id, status="failed", error=str(exc))
            await manager.broadcast(scan_id, {"event": "error", "tool": tool_name, "message": str(exc)})
            completion_events[tool_name].set()
            return

        if result.error and not collected:
            await db.update_tool_run(run_id, status="failed", error=result.error,
                                     duration_s=result.duration_s,
                                     raw_stdout=result.raw_stdout or "",
                                     raw_stderr=result.raw_stderr or "")
            await manager.broadcast(scan_id, {"event": "error", "tool": tool_name,
                                               "message": result.error})
        else:
            status = "completed_with_errors" if result.error else "completed"
            await db.update_tool_run(run_id, status=status, total=len(collected),
                                     duration_s=result.duration_s,
                                     raw_stdout=result.raw_stdout or "",
                                     raw_stderr=result.raw_stderr or "",
                                     error=result.error or None)
            await manager.broadcast(scan_id, {
                "event": "tool_completed", "tool": tool_name,
                "total": len(collected), "duration_s": round(result.duration_s, 2),
                "partial_errors": result.error or None,
            })
            if tool.requires_ai_filter and collected:
                await _run_ai_filter_for_tool(scan_id, tool_name, tool, collected)

        completion_events[tool_name].set()
        pass  # first_result_events removed

    # ── Dependency-based execution ───────────────────────────────────────────
    # Phase-based pipeline:
    # Group tools by phase, then execute each phase fully before starting the next.
    # Within a phase, all tools run concurrently.
    # Each tool reads from the shared context — it sees all results from previous phases.

    # Load all past mission results (excluding FP) into context knowledge
    if mission_id:
        knowledge = await db.get_mission_knowledge(mission_id, exclude_false_positives=True)
        for entry in knowledge:
            tool_name_k = entry.get("tool", "_prior")
            context.setdefault(tool_name_k, []).append(entry.get("data", {}))

    # Inject all mission inputs as _input seeds
    if mission_id:
        mission_inputs_list = await db.get_mission_inputs(mission_id)
        context["_input"] = [
            {
                "_type": inp["type"],
                "value": inp["value"],
                inp["type"]: inp["value"],
                "_source": "mission",
            }
            for inp in mission_inputs_list
        ]
    else:
        # Fallback: build _input from target/input_type (legacy support)
        item: dict[str, Any] = {"_type": input_type, "value": target, "_source": "user"}
        if input_type == "domain":
            item["domain"] = target
        elif input_type == "ip":
            item["ip"] = target
        elif input_type == "url":
            item["url"] = target
        context["_input"] = [item]

    # Inject tool options so each tool can read its own options via:
    #   context.get("_tool_options", {}).get("my_option", "default")
    context["_tool_options"] = tool_options

    # If resuming, pre-load results from the previous scan into context.
    # This gives tools access to data already collected (e.g. alterx results for dnsx).
    if resumed_from:
        prior_results = await db.get_results(resumed_from)
        for row in prior_results:
            tool_name_prior = row.get("tool", "_prior")
            context.setdefault(tool_name_prior, []).append(row["data"])
        logger.info("[scan:%s] Resumed from %s — loaded %d prior results into context",
                    scan_id, resumed_from, len(prior_results))
        await manager.broadcast(scan_id, {
            "event": "scan_resumed",
            "scan_id": scan_id,
            "resumed_from": resumed_from,
            "prior_results": len(prior_results),
        })

    # Group selected tools by phase
    by_phase: dict[int, list[str]] = {}
    for tname in tool_names:
        tool = REGISTRY.get(tname)
        ph = getattr(tool, 'phase', 0) if tool else 0
        by_phase.setdefault(ph, []).append(tname)

    # Execute phases in order — check stop flag between phases
    stopped = False
    for ph in sorted(by_phase.keys()):
        # Check stop flag before starting each phase
        if scan_id in _stop_requested:
            _stop_requested.discard(scan_id)
            stopped = True
            logger.info("[scan:%s] Stop requested — halting before phase %d", scan_id, ph)
            break

        phase_tools = by_phase[ph]
        tasks = [
            asyncio.create_task(run_tool_task_batch(tname))
            for tname in phase_tools
            if tname in REGISTRY
        ]
        # Mark missing tools as done
        for tname in phase_tools:
            if tname not in REGISTRY:
                completion_events[tname].set()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    if stopped:
        await db.update_scan_status(scan_id, "stopped")
        await manager.broadcast(scan_id, {"event": "scan_stopped", "scan_id": scan_id})
    else:
        _stop_requested.discard(scan_id)
        await db.update_scan_status(scan_id, "completed")
        await manager.broadcast(scan_id, {"event": "scan_completed", "scan_id": scan_id})
