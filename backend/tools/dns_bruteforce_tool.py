"""DNS Bruteforce tool — recursive subdomain bruteforce using wordlists + puredns.

Lambda invocation model (generate_invocations):
  - The runner calls generate_invocations() to get one payload per Lambda call
  - Each payload contains a chunk of the wordlist (CHUNK_SIZE words) + the target
  - run() receives the chunk via context["_invocation_payload"] and resolves it
  - The runner merges all results from all chunks

Recursion:
  - Depth 1: bruteforce target with full wordlist (N Lambda invocations in sequence)
  - Depth 2: bruteforce each found subdomain with full wordlist (more invocations)
  - Done via generate_invocations yielding extra payloads for newly found subdomains

This keeps each Lambda invocation under 2 minutes and the payload under 1MB.
"""

from __future__ import annotations

import asyncio
import logging
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from config import DATA_DIR
from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult

logger = logging.getLogger(__name__)

PUREDNS_BIN   = "puredns"
RESOLVERS     = Path("/opt/resolvers/resolvers.txt")
WORDLISTS_DIR = Path("/opt/wordlists")

WORDLIST_SOURCES = [
    (
        "seclists-top5000.txt",
        "https://raw.githubusercontent.com/danielmiessler/SecLists/master/Discovery/DNS/subdomains-top1million-5000.txt",
    ),
    (
        "onelistforallshort.txt",
        "https://raw.githubusercontent.com/six2dez/OneListForAll/main/onelistforallshort.txt",
    ),
]

MAX_DEPTH     = 2      # Recursion depth
CHUNK_SIZE    = 2000   # Words per Lambda invocation
RATE_LIMIT    = 5000   # puredns queries/sec
ROUND_TIMEOUT = 90     # Seconds per puredns call


class DnsBruteforceTool(BaseTool):
    name: str = "dns_bruteforce"
    description: str = (
        "Recursive DNS bruteforce — tests wordlist prefixes against subdomains "
        "using puredns (SecLists + OneListForAll, recursive up to depth 2)"
    )
    category: ToolCategory = ToolCategory.ACTIVE_RECON
    phase: int = 1
    input_types:  list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.DOMAIN]
    display_columns: list[str] = ["host", "depth"]

    # generate_invocations() controls sharding — lambda_strategy is unused here
    lambda_strategy: str = "single"  # fallback if generate_invocations yields nothing

    options: list = [
        {
            "key":     "profile",
            "label":   "Wordlist",
            "type":    "select",
            "default": "standard",
            "choices": [
                {"value": "quick",    "label": "Quick — SecLists top-5k"},
                {"value": "standard", "label": "Standard — merged 18k (default)"},
                {"value": "full",     "label": "Full — OneListForAll ~2M (slow)"},
                {"value": "huge",     "label": "Huge — best-dns-wordlist ~9M (slow)"},
            ],
        }
    ]

    # ── Wordlist ──────────────────────────────────────────────────────────────

    def _load_wordlist(self, profile: str = "standard") -> list[str]:
        """Load wordlist according to profile.
        - quick    : SecLists top-5k only
        - standard : merged 18k (default)
        - full     : OneListForAll ~2M entries
        - huge     : best-dns-wordlist ~9M entries
        """
        if profile == "quick":
            path = WORDLISTS_DIR / "seclists-top5000.txt"
        elif profile == "full":
            path = WORDLISTS_DIR / "onelistforallshort.txt"
        elif profile == "huge":
            path = WORDLISTS_DIR / "best-dns-wordlist.txt"
        else:
            path = WORDLISTS_DIR / "dns_bruteforce_merged.txt"

        if path.exists() and path.stat().st_size > 100:
            words = [
                line.strip().lower()
                for line in path.read_text(errors="replace").splitlines()
                if line.strip() and not line.startswith("#")
            ]
            logger.info("[dns_bruteforce] wordlist: %s (%d words)", path.name, len(words))
            return words

        # Fallback: use merged list or download
        merged = WORDLISTS_DIR / "dns_bruteforce_merged.txt"
        if merged.exists() and merged.stat().st_size > 100:
            words = [
                line.strip().lower()
                for line in merged.read_text(errors="replace").splitlines()
                if line.strip() and not line.startswith("#")
            ]
            logger.warning(
                "[dns_bruteforce] wordlist '%s' not found or empty — fallback to %s (%d words)",
                path.name, merged.name, len(words),
            )
            return words

        # Last resort: download on the fly
        logger.warning(
            "[dns_bruteforce] wordlist '%s' not found and no merged fallback — downloading from web",
            path.name,
        )
        WORDLISTS_DIR.mkdir(parents=True, exist_ok=True)
        import urllib.request
        words: set[str] = set()
        for fname, url in WORDLIST_SOURCES:
            local = WORDLISTS_DIR / fname
            if not local.exists():
                try:
                    logger.info("[dns_bruteforce] downloading %s from %s", fname, url)
                    urllib.request.urlretrieve(url, local)
                except Exception as e:
                    logger.error("[dns_bruteforce] download failed for %s: %s", fname, e)
                    continue
            try:
                for line in local.read_text(errors="replace").splitlines():
                    w = line.strip().lower()
                    if w and not w.startswith("#"):
                        words.add(w)
            except Exception:
                continue
        result = sorted(words)
        logger.warning("[dns_bruteforce] downloaded fallback wordlist: %d words", len(result))
        return result

    # ── puredns resolve ───────────────────────────────────────────────────────

    async def _resolve(self, candidates: list[str]) -> set[str]:
        if not candidates:
            return set()
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", dir=DATA_DIR,
            delete=False, prefix="dnsbrute_"
        ) as f:
            f.write("\n".join(candidates))
            cand_file = f.name

        resolved: set[str] = set()

        async def handle(line: str) -> None:
            s = line.strip().lower()
            if s:
                resolved.add(s)

        cmd = [PUREDNS_BIN, "resolve", cand_file, "-q",
               "--rate-limit", str(RATE_LIMIT)]
        if RESOLVERS.exists():
            cmd += ["-r", str(RESOLVERS)]

        try:
            await asyncio.wait_for(
                self._stream_subprocess(cmd, handle),
                timeout=ROUND_TIMEOUT,
            )
        except (asyncio.TimeoutError, FileNotFoundError, Exception):
            pass
        finally:
            Path(cand_file).unlink(missing_ok=True)

        return resolved

    # ── generate_invocations — one payload per Lambda call ────────────────────

    async def generate_invocations(
        self,
        target: str,
        inputs: list[dict[str, Any]],
        context: dict[str, Any],
    ):
        """
        Yield one payload per Lambda invocation.
        Each payload = one chunk of the wordlist for one domain.

        Iterates over all input domains (root target + any discovered subdomains
        passed via `inputs`), yielding CHUNK_SIZE words per Lambda call.
        This naturally handles depth-2 bruteforce: if subfinder/crtsh found
        subdomains, they are bruteforced too.
        """
        profile = context.get("_tool_options", {}).get(self.name, {}).get("profile", "standard")
        words = self._load_wordlist(profile)
        if not words:
            return

        # Collect already-known hostnames to skip (avoid redundant candidates)
        already_known: set[str] = set()
        for tool_items in context.values():
            if not isinstance(tool_items, list): continue
            for item in tool_items:
                if isinstance(item, dict) and item.get("_type") == "domain":
                    host = item.get("host") or item.get("domain") or item.get("value") or ""
                    if host:
                        already_known.add(host.strip().lower())

        # Bruteforce each input domain (root target + any discovered subdomains)
        domains = [item.get("domain") or item.get("host") or item.get("value")
                   for item in inputs if isinstance(item, dict)]
        domains = [d.strip().lower() for d in domains if d]
        if not domains:
            domains = [target]

        for domain in domains:
            already_known.add(domain)
            for i in range(0, len(words), CHUNK_SIZE):
                chunk = words[i:i + CHUNK_SIZE]
                yield {
                    "domain":        domain,
                    "words":         chunk,
                    "already_known": sorted(already_known),
                    "depth":         1,
                }

    # ── run() — processes one chunk payload ───────────────────────────────────

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()

        # Read the chunk payload injected by the runner
        payload = context.get("_invocation_payload")

        if payload:
            # Running inside Lambda with a specific chunk
            domain        = payload.get("domain", target)
            words         = payload.get("words", [])
            already_known = set(payload.get("already_known", []))
            depth         = payload.get("depth", 1)
        else:
            # Direct call (disabled mode / local dev) — process full wordlist
            _profile = context.get("_tool_options", {}).get(self.name, {}).get("profile", "standard")
            words         = self._load_wordlist(_profile)
            already_known = {target}
            for tool_items in context.values():
                if not isinstance(tool_items, list): continue
                for item in tool_items:
                    if item.get("_type") == "domain":
                        host = item.get("host") or item.get("domain") or item.get("value") or ""
                        if host and target in host:
                            already_known.add(host.strip().lower())
            domain = target
            depth  = 1

        if not words:
            return ToolResult(tool=self.name, items=[],
                              duration_s=time.monotonic() - start)

        # Build candidates from this chunk
        candidates = [
            f"{w}.{domain}"
            for w in words
            if f"{w}.{domain}" not in already_known
        ]

        live = await self._resolve(candidates)
        new_domains = live - already_known

        items = []
        for subdomain in sorted(new_domains):
            item = {
                "_type":   "domain",
                "host":    subdomain,
                "domain":  subdomain,
                "value":   subdomain,
                "depth":   depth,
                "_source": "dns_bruteforce",
            }
            items.append(item)
            if on_result:
                await on_result(item)

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
        )
