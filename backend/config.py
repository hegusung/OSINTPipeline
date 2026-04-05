"""Central configuration — all settings from environment variables, no hardcoded paths."""

import os
from pathlib import Path

# ── Paths ──────────────────────────────────────────────────────────────────────
BASE_DIR: Path = Path(__file__).parent
FRONTEND_DIR: Path = BASE_DIR.parent / "frontend"
DATA_DIR: Path = Path(os.getenv("DATA_DIR", "/tmp/osint-pipeline"))
DATABASE_URL: str = os.getenv("DATABASE_URL", f"sqlite+aiosqlite:///{DATA_DIR}/osint.db")
DB_PATH: Path = Path(os.getenv("DB_PATH", str(DATA_DIR / "osint.db")))

# ── AI ─────────────────────────────────────────────────────────────────────────
AI_MODEL: str = os.getenv("AI_MODEL", "ollama/qwen2.5-7b-instruct")
AI_BASE_URL: str = os.getenv("AI_BASE_URL", "http://localhost:11434/v1")
AI_API_KEY: str = os.getenv("AI_API_KEY", "ollama")
AI_TIMEOUT: int = int(os.getenv("AI_TIMEOUT", "120"))

# ── Tool binaries ──────────────────────────────────────────────────────────────
SUBFINDER_BIN: str = os.getenv("SUBFINDER_BIN", "subfinder")
HTTPX_BIN: str = os.getenv("HTTPX_BIN", "pd-httpx")
NUCLEI_BIN: str = os.getenv("NUCLEI_BIN", "nuclei")

# ── External API Keys ──────────────────────────────────────────────────────────
SHODAN_API_KEY: str = os.getenv("SHODAN_API_KEY", "")
SERPAPI_KEY: str = os.getenv("SERPAPI_KEY", "")
HUNTER_API_KEY: str = os.getenv("HUNTER_API_KEY", "")
GITHUB_TOKEN: str = os.getenv("GITHUB_TOKEN", "")

# ── API ────────────────────────────────────────────────────────────────────────
API_HOST: str = os.getenv("API_HOST", "0.0.0.0")
API_PORT: int = int(os.getenv("API_PORT", "8000"))

# ── DAG engine batch settings ──────────────────────────────────────────────────
BATCH_WINDOW_S: float = float(os.getenv("BATCH_WINDOW_S", "10.0"))
BATCH_MAX_SIZE: int = int(os.getenv("BATCH_MAX_SIZE", "50"))
