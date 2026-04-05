"""
pipeline_config.py — Human-editable configuration for the OSINT pipeline.

# ── Quick reference ───────────────────────────────────────────────────────────
# APP_NAME         : displayed in the browser tab and page header
# SCAN_INPUT_TYPES : types available in the "target type" dropdown when starting a scan

Edit this file to:
  - Add new data types (no code change needed elsewhere)
  - Add new tool categories
  - Rename phase labels
  - Adjust pipeline behaviour

After editing, restart the container (docker compose restart).
"""

from __future__ import annotations

# ── Lambda execution mode ─────────────────────────────────────────────────────
# "remote" : invoke AWS Lambda via boto3 (requires AWS credentials in settings)
# "local"  : invoke the Lambda container running locally via RIE on port 9000
#            Start it with: docker compose --profile local-lambda up osint-lambda
# "disabled" : run all tools directly in the main process (no Lambda at all)
LAMBDA_MODE: str = "remote"

# URL of the local Lambda RIE container (used when LAMBDA_MODE=local)
LAMBDA_LOCAL_URL: str = "http://osint-lambda:8080/2015-03-31/functions/function/invocations"

# Maximum number of Lambda functions running simultaneously.
# Too high → AWS throttles (TooManyRequests / Read timeout).
# Too low  → slow scans (especially for large wordlists with many chunks).
# AWS default account concurrency limit: 1000. Stay well below to leave room
# for other functions and avoid burst throttling.
# Default: 10 (safe for most accounts; raise to 20-30 if your limits allow)
LAMBDA_MAX_CONCURRENCY: int = 10

# Number of threads dedicated to boto3 Lambda invocations (remote mode only).
# Must be >= LAMBDA_MAX_CONCURRENCY to avoid thread starvation.
# No reason to change this unless LAMBDA_MAX_CONCURRENCY is very high.
LAMBDA_BOTO3_THREADS: int = 64


# ── App identity ─────────────────────────────────────────────────────────────

APP_NAME: str = "OSINT Pipeline"
"""Displayed in the browser tab and page header."""


# ── Scan input types ──────────────────────────────────────────────────────────
# Types the user can select as the starting point of a scan.
# Each entry: "type_id": {"label": "...", "placeholder": "..."}
# type_id must match a key in DATA_TYPES below.

SCAN_INPUT_TYPES: dict[str, dict[str, str]] = {
    "domain": {
        "label":       "Domain",
        "placeholder": "example.com",
    },
    "ip": {
        "label":       "IP",
        "placeholder": "192.168.1.1",
    },
    "url": {
        "label":       "URL",
        "placeholder": "https://example.com/path",
    },
    # Add your own below ↓
    # "email": {
    #     "label":       "Email",
    #     "placeholder": "user@example.com",
    # },
}


# ── Data Types ────────────────────────────────────────────────────────────────
# Each entry: "type_id": "Human-readable description"
# type_id is the string stored in results (_type field) and used in input_types/output_types.
# Add your own freely — no Enum to update.

DATA_TYPES: dict[str, str] = {
    # Network
    "domain":      "Domain / subdomain (pre-resolution)",
    "ip":          "IPv4 or IPv6 address",
    "url":         "Full HTTP/S URL",
    "port":        "Open port + service (linked to an IP)",
    # DNS records
    "dns_A":       "A record — domain → IPv4",
    "dns_AAAA":    "AAAA record — domain → IPv6",
    "dns_CNAME":   "CNAME record — alias",
    "dns_MX":      "MX record — mail exchanger",
    "dns_NS":      "NS record — nameserver",
    "dns_TXT":     "TXT record",
    # People / identity
    "email":       "Email address",
    "person":      "Person name + metadata",
    "credential":  "Generated or leaked credential",
    # Findings
    "secret":      "Exposed API key / token / secret",
    "vuln":        "Vulnerability finding",
    "leak":        "Data leak / exposed service",
    # Enrichment
    "http_data":   "HTTP probe result (httpx)",
    "whois":       "WHOIS registration data",
    # Add your own below ↓
    # "asn":       "Autonomous System Number",
    # "certificate": "TLS/SSL certificate",
    # "bucket":    "Cloud storage bucket",
}


# ── Tool Categories ───────────────────────────────────────────────────────────
# Each entry: "category_id": {"label": "...", "description": "..."}
# category_id is the string used in each tool's `category` field.

TOOL_CATEGORIES: dict[str, dict[str, str]] = {
    "passive_recon": {
        "label":       "🔍 Passive Recon",
        "description": "No direct contact with the target (crt.sh, Shodan, WHOIS, Wayback…)",
    },
    "active_recon": {
        "label":       "⚡ Active Recon",
        "description": "Direct contact with the target (subfinder, dnsx, httpx, nmap…)",
    },
    "social": {
        "label":       "👤 Social / People",
        "description": "OSINT on individuals and organisations (theHarvester, LinkedIn, GitHub…)",
    },
    "vulnerability": {
        "label":       "🔴 Vulnerability",
        "description": "Active vulnerability scanning (nuclei…)",
    },
    # Add your own below ↓
    # "cloud": {
    #     "label":       "☁️ Cloud",
    #     "description": "Cloud asset discovery (S3, GCS, Azure blobs…)",
    # },
}


# ── Pipeline Phases ───────────────────────────────────────────────────────────
# Each tool declares `phase: int = N`.
# The runner executes phases in ascending order, running all tools in a phase in parallel.
# Edit labels and descriptions freely — they appear in the UI sidebar and Tools page.

PHASES: dict[int, dict[str, str]] = {
    0: {
        "label":       "🔍 Phase 0 — Discovery",
        "description": "Passive + active discovery: subdomains, certificates, WHOIS, OSINT APIs",
    },
    1: {
        "label":       "🔀 Phase 1 — Permutation",
        "description": "Subdomain permutation and mutation (alterx)",
    },
    2: {
        "label":       "🌐 Phase 2 — DNS Resolution",
        "description": "Resolve all discovered domains to IPs and DNS records (dnsx)",
    },
    3: {
        "label":       "📡 Phase 3 — Probing",
        "description": "HTTP probing and port scanning (httpx, nmap)",
    },
    4: {
        "label":       "🔴 Phase 4 — Vulnerability Scan",
        "description": "Vulnerability detection on live services (nuclei)",
    },
    # Add phases as needed ↓
    # 5: {
    #     "label":       "💥 Phase 5 — Exploitation",
    #     "description": "…",
    # },
}

# Default label for phases not listed above
PHASE_LABEL_DEFAULT = "Phase {n}"


# ── Pipeline Behaviour ────────────────────────────────────────────────────────

# Lazy loading: results per page when expanding a tool section in the UI.
# Per-tool batch sizes (e.g. dnsx lambda_batch_size) are set in each tool file.
RESULTS_PAGE_SIZE: int = 200
