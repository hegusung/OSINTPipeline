"""WebSocket connection manager — fan-out broadcast to all listeners on a scan."""

from __future__ import annotations

import asyncio
import json
import logging
from collections import defaultdict
from typing import Any

from fastapi import WebSocket

logger = logging.getLogger(__name__)


class ConnectionManager:
    """Manages WebSocket connections keyed by scan_id."""

    def __init__(self) -> None:
        self._connections: dict[str, list[WebSocket]] = defaultdict(list)

    async def connect(self, scan_id: str, websocket: WebSocket) -> None:
        await websocket.accept()
        self._connections[scan_id].append(websocket)
        logger.debug("[ws] Client connected to scan %s", scan_id)

    def disconnect(self, scan_id: str, websocket: WebSocket) -> None:
        connections = self._connections.get(scan_id, [])
        if websocket in connections:
            connections.remove(websocket)
        if not connections:
            self._connections.pop(scan_id, None)
        logger.debug("[ws] Client disconnected from scan %s", scan_id)

    async def broadcast(self, scan_id: str, event: dict[str, Any]) -> None:
        """Send *event* to all WebSocket clients subscribed to *scan_id*."""
        payload = json.dumps(event)
        dead: list[WebSocket] = []
        for ws in list(self._connections.get(scan_id, [])):
            try:
                await ws.send_text(payload)
            except Exception:  # noqa: BLE001
                dead.append(ws)
        for ws in dead:
            self.disconnect(scan_id, ws)


# Singleton used by the whole app
manager = ConnectionManager()
