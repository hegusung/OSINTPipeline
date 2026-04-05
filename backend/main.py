"""Application entry point — FastAPI app with static frontend serving."""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import AsyncGenerator

import uvicorn
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

import database as db
from api.routes import router
from config import API_HOST, API_PORT, FRONTEND_DIR

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator[None, None]:
    logger.info("Initialising database…")
    await db.init_db()

    # Mark any scans/tool_runs left in 'running' state as interrupted.
    # These are orphans from a previous process crash or container restart.
    import aiosqlite
    from config import DB_PATH
    async with aiosqlite.connect(DB_PATH) as conn:
        await conn.execute(
            "UPDATE scans SET status='interrupted' WHERE status='running'"
        )
        await conn.execute(
            "UPDATE tool_runs SET status='interrupted' WHERE status='running'"
        )
        await conn.commit()
    logger.info("Database ready — orphaned running scans marked as interrupted.")

    yield
    logger.info("Shutting down.")


app = FastAPI(
    title="OSINT Pipeline",
    description="Modular OSINT scanning pipeline with live WebSocket streaming",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# API routes
app.include_router(router)

# Serve frontend as static files
if FRONTEND_DIR.exists():
    app.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")
    logger.info("Serving frontend from %s", FRONTEND_DIR)
else:
    logger.warning("Frontend directory not found: %s", FRONTEND_DIR)


if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host=API_HOST,
        port=API_PORT,
        reload=False,
        log_level="info",
    )
