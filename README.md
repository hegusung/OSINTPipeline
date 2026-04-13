# OSINT Pipeline

A modular, phase-based OSINT scanning pipeline with live WebSocket streaming, mission-based knowledge accumulation, parallel Lambda dispatch, and a dark terminal-aesthetic frontend.

Tools run remotely on **AWS Lambda** (remote mode), a local **Lambda RIE container** (local mode), or directly in-process (disabled mode). Results stream to the UI in real time.

---

## Table of Contents

- [Features](#features)
- [Quick Start](#quick-start)
- [Architecture](#architecture)
- [Mission System](#mission-system)
- [Configuration](#configuration)
- [Execution Modes](#execution-modes)
- [Lambda Parallel Dispatch](#lambda-parallel-dispatch)
- [Pipeline Phases](#pipeline-phases)
- [Adding a New Tool](#adding-a-new-tool)
- [Adding a New Data Type](#adding-a-new-data-type)
- [Adding a New Tool Category](#adding-a-new-tool-category)
- [Tool Configuration Reference](#tool-configuration-reference)
- [API Reference](#api-reference)
- [Frontend Customisation](#frontend-customisation)
- [Roadmap](#roadmap)
- [Legal Notice](#legal-notice)

---

## Features

- **Mission-first workflow** — every scan belongs to a mission; tools see all prior results from the mission as context
- **Phase-based pipeline** — tools run in ordered phases; each phase waits for the previous to complete
- **Auto-discovery** — drop a file in `backend/tools/` and it appears in the UI automatically
- **Live streaming** — results appear as each tool produces them, via WebSocket
- **Parallel Lambda dispatch** — tools split their work across multiple simultaneous Lambda invocations via `generate_invocations()`
- **Mission knowledge graph mindset** — every new scan reuses prior mission findings as context, while clearly marking already-known vs newly-discovered results
- **Per-tool runtime options** — tools can expose scan-time options (profiles, limits, modes); selected values are persisted with the scan and displayed in the detailed scan view
- **False positive tagging** — mark results as FP from the Dashboard; FP items are excluded from tool context in future scans
- **Stop & Resume** — stop a running scan mid-pipeline and resume it later, preserving all prior results
- **AI false-positive filtering** — configurable LLM filter per tool (Ollama / OpenAI / Anthropic)
- **Live logs & detailed scan view** — DAG, per-tool status, invocation logs, lazy-loaded results, and resumable scan states (`running`, `stopped`, `interrupted`, `failed`, `completed`)
- **Dark terminal UI** — vanilla JS, no framework

---

## Quick Start

### Prerequisites

- Docker + Docker Compose

### Run locally (no AWS required)

```bash
cd osint-pipeline

# Build and start the pipeline server
docker compose up --build -d

# Build and start the local Lambda RIE container
docker compose --profile local-lambda up osint-lambda --build -d
```

Open http://localhost:8080, go to **Settings → Execution Mode → Local**, then create a Mission and start a scan.

### Run with AWS Lambda (remote mode)

```bash
docker compose up --build -d
```

Go to **Settings**, fill in your AWS credentials, set mode to **Remote**, then click **Force rebuild & deploy** to push the Lambda image to ECR.

---

## Architecture

```
osint-pipeline/
├── backend/
│   ├── main.py                  # FastAPI app entry point
│   ├── pipeline_config.py       # ← Human-editable: phases, data types, Lambda config
│   ├── database.py              # Async SQLite (WAL mode, aiosqlite)
│   ├── models.py                # Pydantic request/response models
│   ├── lambda_executor.py       # Lambda invocation (remote/local/disabled)
│   ├── lambda_handler.py        # Lambda entry point
│   ├── lambda_deploy.py         # Auto-deploy Lambda image to ECR
│   ├── api/
│   │   ├── routes.py            # REST endpoints + scan engine
│   │   └── ws.py                # WebSocket connection manager
│   └── tools/
│       ├── base.py              # BaseTool ABC + DataType + ToolCategory
│       ├── _TEMPLATE.py         # ← Template for new tools
│       └── *.py                 # Tool implementations
├── frontend/
│   ├── index.html
│   ├── app.js
│   └── style.css
├── Dockerfile                   # Main pipeline server
├── Dockerfile.lambda            # Lambda / RIE image
└── docker-compose.yml
```

---

## Mission System

Missions are the primary entity. All scans belong to a mission.

### Mission → Scan flow

1. Create a mission with a name, description, and one or more **inputs** (seeds: domains, IPs, URLs…)
2. Launch scans from within the mission — no need to re-specify a target
3. Each scan loads the full mission knowledge (all prior scan results, excluding false positives) into its tool context
4. New findings are added to mission knowledge automatically

### Cross-scan context

When a scan starts, the pipeline pre-populates the context with:
- All mission inputs as `_input` seeds
- All results from prior scans in this mission (excluding FP-tagged items)

This means tools in scan #2 automatically see domains discovered by scan #1 — no manual data passing needed.

### False positives

In the **Dashboard** tab of a mission, every result has a 🚫 button. Clicking it marks the item as a false positive:
- It is excluded from context in future scans
- It appears grayed out with a **FP** badge in the Dashboard
- Click ↩ to un-mark it

False positives are mission-scoped (not per-tool).

### Mission tabs

| Tab | Purpose |
|-----|---------|
| **Scans** | List of all runs in this mission. Click to view a scan in detail. |
| **Dashboard** | All results aggregated across scans, with FP tagging. |
| **Knowledge** | Same data, FP excluded — what the next scan will see as context. |

Both Dashboard and Knowledge show **seed inputs** (marked with a `seed` badge) at the top of each data type group.

### Detailed scan view

Clicking a scan opens the execution view with:
- a **DAG panel** showing the tools involved in the scan
- a **per-tool results block** with live status and lazy-loaded result tables
- **invocation blocks** for tools dispatched in parallel
- **selected tool options** rendered directly on the corresponding tool block (for example a chosen bruteforce or nmap profile)
- clear handling of **running / stopped / interrupted / failed / completed** states

---

## Configuration

### `backend/pipeline_config.py`

The single file to edit for pipeline behaviour. No code changes elsewhere needed.

```python
# Lambda execution mode default (overridden by Settings UI)
LAMBDA_MODE = "remote"   # "remote" | "local" | "disabled"

# Max simultaneous Lambda invocations across all tools
# Too high → AWS throttles (Read timeout). Recommended: 10–30.
LAMBDA_MAX_CONCURRENCY: int = 10

# Thread pool size for boto3 (must be >= LAMBDA_MAX_CONCURRENCY)
LAMBDA_BOTO3_THREADS: int = 64

# Results per page in lazy-load UI
RESULTS_PAGE_SIZE = 200

# Pipeline phases, data types, tool categories, scan input types
# — all editable here, no code changes elsewhere
PHASES = { ... }
DATA_TYPES = { ... }
TOOL_CATEGORIES = { ... }
SCAN_INPUT_TYPES = { ... }
```

After editing: `docker compose restart`.

---

## Execution Modes

| Mode       | Where tools run        | Setup required                                          |
|------------|------------------------|---------------------------------------------------------|
| `remote`   | AWS Lambda             | AWS credentials + ECR repo + Lambda function            |
| `local`    | Lambda RIE container   | `docker compose --profile local-lambda up osint-lambda --build` |
| `disabled` | Main process (in-proc) | Nothing — for dev/debug only                            |

Change in **Settings → ⚡ Execution Mode**.

---

## Lambda Parallel Dispatch

Tools control their own Lambda sharding via `generate_invocations()`. The runner calls this async generator and fires Lambda calls in parallel, bounded by `LAMBDA_MAX_CONCURRENCY`.

### Patterns

**Pattern A — batch (split inputs into chunks):**
```python
async def generate_invocations(self, target, inputs, context):
    if not inputs:
        return
    for chunk in self._chunk(inputs, self.lambda_batch_size):
        yield {"items": chunk}

# In run():
payload = context.get("_invocation_payload")
items_to_process = payload["items"] if payload and "items" in payload else self.iter_inputs(context)
```

**Pattern B — per-item (one Lambda per input):**
```python
async def generate_invocations(self, target, inputs, context):
    for item in inputs:
        yield {"item": item}

# In run():
payload = context.get("_invocation_payload")
item = payload["item"] if payload and "item" in payload else inputs[0]
```

**Pattern C — custom sharding (e.g. wordlist chunks per domain):**
```python
async def generate_invocations(self, target, inputs, context):
    words = self._load_wordlist()
    domains = [i.get("domain") or i.get("value") for i in inputs] or [target]
    for domain in domains:
        for chunk in self._chunk(words, CHUNK_SIZE):
            yield {"domain": domain, "words": chunk}
```

The `inputs` argument is pre-computed by the runner via `self.iter_inputs(context)` — deduplicated items matching `self.input_types`. No need to call `iter_inputs` yourself inside `generate_invocations`.

If `generate_invocations` is not defined (or yields nothing), the tool falls back to `lambda_strategy = "single"`.

### Concurrency tuning

```python
# pipeline_config.py
LAMBDA_MAX_CONCURRENCY = 10   # safe default — raise to 20-30 if account limits allow
LAMBDA_BOTO3_THREADS   = 64   # must be >= LAMBDA_MAX_CONCURRENCY
```

With a 9M-word wordlist at `CHUNK_SIZE=2000` → ~4500 chunks × 15s / 10 concurrent ≈ 1h45 total.

---

## Pipeline Phases

| Phase | Default tools |
|-------|---------------|
| 0 | Discovery: subfinder, crtsh, amass, shodan, whois, wayback, theHarvester, dns_bruteforce, … |
| 1 | Permutation: alterx |
| 2 | DNS resolution: dnsx |
| 3 | Probing: httpx, nmap |
| 4 | Vulnerability scan: nuclei |

All tools in a phase run in parallel. Phase N+1 starts only after all tools in phase N finish.

Add or rename phases in `pipeline_config.py → PHASES`.

---

## Adding a New Tool

### 1. Create the tool file

Copy `backend/tools/_TEMPLATE.py` to `backend/tools/mytool.py`:

```python
class MyTool(BaseTool):
    name:        str = "my_tool"
    description: str = "What it does."
    category:    ToolCategory = ToolCategory.PASSIVE_RECON
    phase:       int = 0

    input_types:  list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.DOMAIN]
    display_columns: list[str]   = ["host", "source"]

    lambda_strategy:  str = "single"
    lambda_batch_size: int = 100

    async def run(self, target, context, on_result=None) -> ToolResult:
        # Read payload if dispatched via generate_invocations
        payload = context.get("_invocation_payload")
        inputs = payload["items"] if payload and "items" in payload else self.iter_inputs(context)

        items = []
        for item in inputs:
            domain = item.get("domain") or item.get("value") or target
            result = {"_type": "domain", "value": domain, "host": domain, "source": self.name}
            items.append(result)
            if on_result:
                await on_result(result)
        return ToolResult(tool=self.name, items=items)
```

The tool is **auto-discovered** at startup — no `__init__.py` edit needed.

### 2. Install the binary (if needed)

Add to `Dockerfile.lambda` in the **CUSTOM TOOLS** section:

```dockerfile
RUN wget -qO /usr/local/bin/mytool "https://..." && chmod +x /usr/local/bin/mytool
```

Rebuild: `docker compose --profile local-lambda up osint-lambda --build`

### 3. Place configuration files

Static files (wordlists, resolvers, etc.) go in `backend/config/` — auto-included in the Lambda image.

```python
from pathlib import Path
CONFIG_DIR = Path(__file__).parent.parent / "config"
MY_FILE = CONFIG_DIR / "resolvers.txt"
```

---

## Adding a New Data Type

Edit `backend/pipeline_config.py`:

```python
DATA_TYPES = {
    # ... existing ...
    "certificate": "TLS/SSL certificate",
}
```

Restart. The new type is usable as `_type` in results and in `input_types`/`output_types`.

---

## Adding a New Tool Category

Edit `backend/pipeline_config.py`:

```python
TOOL_CATEGORIES = {
    # ... existing ...
    "cloud": {"label": "☁️ Cloud", "description": "S3, GCS, Azure…"},
}
```

Use in a tool: `category: ToolCategory = ToolCategory.CLOUD`

---

## Tool Configuration Reference

| Attribute            | Type             | Default    | Description                                            |
|----------------------|------------------|------------|--------------------------------------------------------|
| `name`               | `str`            | required   | Unique ID used in API and UI                           |
| `description`        | `str`            | required   | One-liner shown in tool picker                         |
| `category`           | `ToolCategory`   | required   | Category for grouping                                  |
| `phase`              | `int`            | `0`        | Execution phase                                        |
| `input_types`        | `list[DataType]` | `[]`       | Types consumed from context                            |
| `output_types`       | `list[DataType]` | `[]`       | Types emitted                                          |
| `display_columns`    | `list[str]`      | `[]`       | Columns in result table                                |
| `severity_column`    | `str`            | `""`       | Column coloured as severity                            |
| `requires_ai_filter` | `bool`           | `False`    | Run results through LLM filter                         |
| `supports_lambda`    | `bool`           | `True`     | Can run on Lambda                                      |
| `lambda_strategy`    | `str`            | `"single"` | Fallback if `generate_invocations` not defined         |
| `lambda_batch_size`  | `int`            | `100`      | Chunk size used in `generate_invocations`              |
| `options`            | `list[dict]`     | `[]`       | Per-scan tool options exposed in the UI                |

### Per-tool options

Tools can expose scan-time options directly in the **New Scan** modal.

Example:

```python
options = [
    {
        "key": "profile",
        "label": "Profile",
        "type": "select",
        "default": "standard",
        "choices": [
            {"value": "quick", "label": "Quick"},
            {"value": "standard", "label": "Standard"},
            {"value": "full", "label": "Full"},
        ],
    }
]
```

Selected values are sent in `tool_options`, stored with the scan, injected into the tool context as `context["_tool_options"]`, and shown back in the detailed scan view.

---

## API Reference

### Missions

| Method | Endpoint                                  | Description                               |
|--------|-------------------------------------------|-------------------------------------------|
| GET    | `/missions`                               | List all missions (includes input count)  |
| POST   | `/missions`                               | Create mission `{name, description, inputs}` |
| GET    | `/missions/{id}`                          | Mission details + inputs                  |
| DELETE | `/missions/{id}`                          | Delete mission and all its scans          |
| POST   | `/missions/{id}/inputs`                   | Add an input `{type, value}`              |
| DELETE | `/missions/{id}/inputs/{input_id}`        | Remove an input                           |
| GET    | `/missions/{id}/knowledge`                | All results (`?exclude_fp=true` to filter FP) |
| GET    | `/missions/{id}/dashboard`                | Aggregated stats                          |

### Scans

| Method | Endpoint                    | Description                                        |
|--------|-----------------------------|----------------------------------------------------|
| POST   | `/scans`                    | Start scan `{mission_id, tools?, tool_options?}`   |
| GET    | `/scans`                    | List all scans                                     |
| GET    | `/scans/{id}`               | Scan details + tool run summaries + persisted `tool_options` |
| GET    | `/scans/{id}/results`       | Results (`?tool=dnsx&limit=200&offset=0`)          |
| GET    | `/scans/{id}/log`           | Invocation log                                     |
| POST   | `/scans/{id}/stop`          | Request stop                                       |
| POST   | `/scans/{id}/resume`        | Resume stopped/interrupted/failed scan             |
| WS     | `/ws/{scan_id}`             | Live events stream                                 |

### Results

| Method | Endpoint                            | Description               |
|--------|-------------------------------------|---------------------------|
| PATCH  | `/results/{id}/false-positive`      | `{value: bool}` → tag FP  |

### WebSocket events

```
scan_started        scan begins
scan_dag            DAG graph nodes
tool_started        tool began
tool_result         one result item
tool_completed      tool finished  { total, duration_s }
scan_stopping       stop requested
scan_stopped        scan halted
scan_resumed        resumed from prior results
scan_completed      all phases done
error               tool / scan level error event
```

---

## Frontend Customisation

The UI reads all configuration dynamically from `GET /tools`. No JS edits needed for:
- App name, phase labels, categories, display columns, input types
- tool registry cards
- per-tool scan options declared in backend tool definitions

The main frontend surfaces are:
- **Missions** — mission CRUD, inputs, scan launch
- **Detailed Scan View** — DAG, per-tool result panels, invocation panels, stop/resume
- **Logs** — chronological invocation explorer with inputs/outputs and timings
- **Settings** — API keys, execution mode, Lambda deployment
- **Tools** — registry / documentation view generated from backend metadata

To change colours: edit `frontend/style.css`. CSS variables are at the top:

```css
:root {
  --bg:      #0d1117;
  --accent:  #00ff88;
  --danger:  #ff3c5c;
  --mono:    'JetBrains Mono', monospace;
}
```

---

## Roadmap

### Near term
- add a lightweight **scan summary header** (duration, tools run, results count, options used)
- expose **tool option chips** in the mission scan list, not only in the detailed scan view
- make **resume behaviour** more explicit in the UI (what will rerun vs what is already complete)
- add **empty-state guidance** when a tool returns no results
- improve **cache busting / release polish** for frontend assets after deploys

### Mid term
- add **export** capabilities (CSV / JSON / report bundles) at scan and mission level
- support **saved scan presets** (selected tools + options)
- add **advanced filtering** in Dashboard / Knowledge / Logs
- improve **error surfaces** with actionable remediation hints (missing API key, Lambda timeout, tool binary missing)
- expose **per-tool timing and invocation counts** in the mission scan list

### Longer term
- introduce a clearer **knowledge graph / entity pivot** workflow across domains, IPs, emails, people, ports, vulns
- add **diff between scans** to highlight what changed since the previous run
- support **multi-target / batched missions** with clearer scope visualisation
- add **report generation** suitable for client delivery
- add **auth / multi-user hardening** if the project graduates beyond personal use

## Legal Notice

This tool is intended for **authorised security testing only**.

Always obtain explicit written permission before scanning any target you do not own. Unauthorised scanning may be illegal in your jurisdiction. The authors accept no liability for misuse.
