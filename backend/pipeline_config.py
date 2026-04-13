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
    "company": {
        "label":       "Company",
        "placeholder": "Acme Corp",
    },
    "ip": {
        "label":       "IP",
        "placeholder": "192.168.1.1",
    },
    "person": {
        "label":       "Person",
        "placeholder": "John Doe",
    },
    "email": {
        "label":       "Email",
        "placeholder": "user@example.com",
    },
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
    "company":     "Company or organisation name",
    "credential":  "Generated or leaked credential",
    # Findings
    "secret":      "Exposed API key / token / secret",
    "vuln":        "Vulnerability finding",
    "leak":        "Data leak / exposed service",
    "exposure":    "Publicly exposed asset or information (Google dorks, public buckets, etc.)",
    # Enrichment
    "http_data":   "HTTP probe result (httpx)",
    "whois":       "WHOIS registration data",
    # Add your own below ↓
    "asn":       "Autonomous System Number",
    "artifact":  "Downloadable generated file",
    # "certificate": "TLS/SSL certificate",
    # "bucket":    "Cloud storage bucket",
}


# ── Tool Categories ───────────────────────────────────────────────────────────
# Each entry: "category_id": {"label": "...", "description": "..."}
# category_id is the string used in each tool's `category` field.

TOOL_CATEGORIES: dict[str, dict[str, str]] = {
    "passive_recon": {
        "label":       "🛰️ External Surface Discovery",
        "description": "Passive infrastructure discovery and asset enrichment (crt.sh, Shodan, WHOIS, Umbrella…)",
    },
    "active_recon": {
        "label":       "🌐 External Infrastructure Recon",
        "description": "Active enumeration and validation of the external attack surface (subfinder, dnsx, httpx, nmap…)",
    },
    "social": {
        "label":       "🕵️ Exposure / Public Intel",
        "description": "Leaks, public exposures, people, GitHub, search engine traces and archived content.",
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
        "label":       "🕵️ Phase 0 — Exposure / Public Intel",
        "description": "Leaks, public traces, archived content, people, emails, GitHub and search engine intelligence.",
    },
    1: {
        "label":       "🛰️ Phase 1 — Surface Discovery",
        "description": "Base surface discovery: passive DNS, certificates, seed subdomains and archived URLs.",
    },
    2: {
        "label":       "🔀 Phase 2 — DNS Permutation",
        "description": "Generate candidate subdomains from known discoveries (alterx, gotator, regulator).",
    },
    3: {
        "label":       "🌐 Phase 3 — DNS Validation",
        "description": "Resolve and validate discovered domains against DNS (dnsx).",
    },
    4: {
        "label":       "📚 Phase 4 — Infra Enrichment",
        "description": "WHOIS and port/service groundwork after DNS validation (whois, nmap).",
    },
    5: {
        "label":       "📡 Phase 5 — Service Probing",
        "description": "Probe live HTTP/S services and enrich the web surface (httpx).",
    },
    6: {
        "label":       "🔴 Phase 6 — Vulnerability Scan",
        "description": "Run vulnerability detection on live web services (nuclei).",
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


# ── Dashboard / Knowledge column config ──────────────────────────────────────
# For each data type, define which fields to display as extra columns in the
# Dashboard and Knowledge views, alongside the primary "value" column.
#
# Each entry: "type_id": [{"label": "Column header", "field": "key in item.data"}]
# "field" supports dot-notation for nested keys: "a.0" would access data["a"][0]
# For list fields, all values are joined with ", "
#
# To add a column: add an entry here and restart the container.
# Types not listed here show only the primary value column.

DATA_TYPE_COLUMNS: dict[str, list[dict]] = {
    "dns_A":    [{"label": "IPv4",   "field": "ip"}],
    "dns_AAAA": [{"label": "IPv6",   "field": "ip"}],
    "dns_CNAME":[{"label": "Target", "field": "cname"}],
    "dns_MX":   [{"label": "MX",     "field": "mx"}],
    "dns_NS":   [{"label": "NS",     "field": "ns"}],
    "dns_TXT":  [{"label": "TXT",    "field": "txt"}],
    "http_data":[
        {"label": "Status", "field": "status_code"},
        {"label": "Title",  "field": "title"},
        {"label": "Tech",   "field": "tech"},
    ],
    "port":     [
        {"label": "Port",    "field": "port"},
        {"label": "Service", "field": "service"},
    ],
    "vuln":     [
        {"label": "Severity",    "field": "severity"},
        {"label": "Template",    "field": "template_id"},
    ],
    "exposure": [
        {"label": "URL",     "field": "url"},
        {"label": "Dork",    "field": "dork"},
        {"label": "Snippet", "field": "snippet"},
    ],
    "leak":     [
        {"label": "Host",      "field": "host"},
        {"label": "IP",        "field": "ip"},
        {"label": "Port",      "field": "port"},
        {"label": "Service",   "field": "service"},
        {"label": "Source",    "field": "event_source"},
        {"label": "Type",      "field": "leak_type"},
        {"label": "Severity",  "field": "severity"},
        {"label": "ASN",       "field": "asn"},
        {"label": "Network",   "field": "network"},
        {"label": "Summary",   "field": "summary"},
    ],
    "whois":    [
        {"label": "Org",        "field": "org"},
        {"label": "ASN",        "field": "asn"},
        {"label": "ASN Name",   "field": "asn_name"},
        {"label": "NetName",    "field": "netname"},
        {"label": "Prefixes",   "field": "prefixes"},
        {"label": "Created",    "field": "creation_date"},
        {"label": "Emails",     "field": "emails"},
    ],
    "person":   [
        {"label": "Nom",        "field": "last_name"},
        {"label": "Prénom",     "field": "first_name"},
        {"label": "Rôle",       "field": "role"},
        {"label": "Email",      "field": "email"},
        {"label": "Source",     "field": "source"},
        {"label": "Confiance",  "field": "confidence"},
        {"label": "Nom complet", "field": "name"},
        {"label": "LinkedIn",   "field": "linkedin_url"},
    ],
    "domain":   [
        {"label": "Validated For", "field": "validated_for"},
        {"label": "Record Sources", "field": "record_sources"},
        {"label": "Points", "field": "points"},
    ],
    "artifact": [
        {"label": "Filename", "field": "filename"},
        {"label": "Kind", "field": "report_kind"},
        {"label": "Format", "field": "mime_type"},
        {"label": "Download", "field": "download_url"},
    ],
    # Add your own below ↓
}
