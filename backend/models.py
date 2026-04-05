"""Pydantic models for requests, responses, and internal data structures."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


class ToolStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"


# ── Request / Response bodies ──────────────────────────────────────────────────

class MissionCreate(BaseModel):
    name: str
    description: str = ""
    scope: str = ""
    inputs: list[dict] = []  # [{type: "domain", value: "example.com"}]
    targets: list[str] = []  # legacy — kept for backward compat


class MissionResponse(BaseModel):
    id: str
    name: str
    description: str
    targets: list[str]
    created_at: datetime

    class Config:
        from_attributes = True


class ScanCreate(BaseModel):
    mission_id: str = Field(..., description="Mission this scan belongs to (required)")
    tools: Optional[list[str]] = Field(
        default=None,
        description="Specific tools to run (overrides categories). If None and categories is also None, run all tools.",
    )
    categories: Optional[list[str]] = Field(
        default=None,
        description="Run all tools belonging to these categories. Ignored if tools is set.",
    )
    tool_options: Optional[dict] = Field(
        default=None,
        description='Per-tool options: {"dns_bruteforce": {"profile": "full"}}',
    )


class ToolResultItem(BaseModel):
    id: int
    scan_id: str
    tool: str
    data: dict[str, Any]
    ai_filtered: bool
    created_at: datetime

    class Config:
        from_attributes = True


class ToolRunSummary(BaseModel):
    tool: str
    status: ToolStatus
    total_results: int
    duration_s: Optional[float]
    error: Optional[str]


class ScanResponse(BaseModel):
    id: str
    target: str
    tools: list[str]
    status: ScanStatus
    created_at: datetime
    updated_at: datetime
    tool_runs: list[ToolRunSummary] = []

    class Config:
        from_attributes = True


class ScanListItem(BaseModel):
    id: str
    target: str
    status: ScanStatus
    created_at: datetime
    tools: list[str]

    class Config:
        from_attributes = True


# ── WebSocket event models ─────────────────────────────────────────────────────

class WsEvent(BaseModel):
    event: str
    model_config = {"extra": "allow"}


class ScanStartedEvent(WsEvent):
    event: str = "scan_started"
    scan_id: str
    target: str
    tools: list[str]


class ToolStartedEvent(WsEvent):
    event: str = "tool_started"
    tool: str


class ToolResultEvent(WsEvent):
    event: str = "tool_result"
    tool: str
    data: dict[str, Any]


class ToolCompletedEvent(WsEvent):
    event: str = "tool_completed"
    tool: str
    total: int
    duration_s: float


class AiFilterStartedEvent(WsEvent):
    event: str = "ai_filter_started"
    tool: str


class AiFilterCompletedEvent(WsEvent):
    event: str = "ai_filter_completed"
    tool: str
    kept: int
    filtered: int


class ScanCompletedEvent(WsEvent):
    event: str = "scan_completed"
    scan_id: str


class ErrorEvent(WsEvent):
    event: str = "error"
    tool: str
    message: str
