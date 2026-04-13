"""Cisco Umbrella Investigate v2 tool — passive subdomain discovery via DNS history.

Architecture:
  - generate_invocations() runs LOCALLY: fetches all subdomains from Umbrella API
    (paginating until empty page), then yields chunks for Lambda puredns validation
  - run() receives a chunk via _invocation_payload and resolves it with puredns on Lambda

API: https://api.umbrella.com/investigate/v2/
Auth: OAuth2 client_credentials (API key = "client_id:client_secret")
Endpoint: GET /domains/subdomains/{domain}?page=1&limit=100
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
import tempfile
import urllib.request
import urllib.parse
import urllib.error
from pathlib import Path
from typing import Any, Optional

import settings_cache
from config import DATA_DIR
from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult

logger = logging.getLogger(__name__)

UMBRELLA_TOKEN_URL  = "https://api.umbrella.com/auth/v2/token"
UMBRELLA_API_BASE   = "https://api.umbrella.com/investigate/v2"
PAGE_SIZE           = 100
CHUNK_SIZE          = 2000   # candidates per Lambda puredns invocation
PUREDNS_BIN         = "puredns"
RESOLVERS           = Path("/opt/resolvers/resolvers.txt")
PUREDNS_TIMEOUT_S   = 120
RETRY_DELAYS        = [5, 15, 30, 60]   # progressif — Umbrella est strict
PAGE_DELAY_S        = 0.5               # délai minimal entre chaque page


class UmbrellaTool(BaseTool):
    name: str = "umbrella"
    description: str = "Cisco Umbrella Investigate v2 — passive subdomain discovery via DNS history"
    category: ToolCategory = ToolCategory.PASSIVE_RECON
    phase: int = 1
    input_types:  list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.DOMAIN]
    display_columns: list[str] = ["host"]
    supports_lambda: bool = True  # generate_invocations runs locally; run() (puredns) on Lambda

    api_keys: list = [
        {
            "key":      "UMBRELLA_API_KEY",
            "label":    "Umbrella Investigate API Key (format: client_id:client_secret)",
            "hint_url": "https://developer.cisco.com/docs/cloud-security/getting-started/#api-keys",
        }
    ]

    # ── OAuth2 token ──────────────────────────────────────────────────────────

    def _get_token(self, client_id: str, client_secret: str) -> str:
        import base64
        data = urllib.parse.urlencode({"grant_type": "client_credentials"}).encode()
        credentials = base64.b64encode(f"{client_id}:{client_secret}".encode()).decode()
        req = urllib.request.Request(
            UMBRELLA_TOKEN_URL,
            data=data,
            headers={
                "Authorization": f"Basic {credentials}",
                "Content-Type":  "application/x-www-form-urlencoded",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read())
        token = body.get("access_token")
        if not token:
            raise ValueError(f"No access_token in response: {body}")
        return token

    # ── Paginated fetch ───────────────────────────────────────────────────────

    def _fetch_page(self, token: str, domain: str, offset_name: Optional[str] = None) -> tuple:
        """Fetch one page using offsetName cursor.
        Returns (subdomains: list[str], next_offset_name: str|None).
        next_offset_name is None when there are no more pages.
        """
        params: dict = {"limit": PAGE_SIZE}
        if offset_name:
            params["offsetName"] = offset_name

        url = (f"{UMBRELLA_API_BASE}/subdomains/{urllib.parse.quote(domain)}"
               f"?{urllib.parse.urlencode(params)}")
        req = urllib.request.Request(
            url,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            data = json.loads(resp.read())

        # API may return a list directly or {"subdomains": [...]}
        if isinstance(data, list):
            subdomains = data
        else:
            subdomains = data.get("subdomains", [])

        result = []
        for entry in subdomains:
            name = (entry.get("name") or entry.get("subdomain") or "") if isinstance(entry, dict) else str(entry)
            name = name.strip().lower()
            if name:
                result.append(name)

        # Cursor for next page = last subdomain name returned (raw, not FQDN)
        next_offset = result[-1] if result else None

        return result, next_offset

    def _fetch_page_with_retry(self, token: str, domain: str, offset_name: Optional[str] = None) -> tuple:
        last_exc = None
        delays = [0] + RETRY_DELAYS
        for attempt, delay in enumerate(delays):
            if delay:
                import time as t; t.sleep(delay)
            try:
                return self._fetch_page(token, domain, offset_name)
            except urllib.error.HTTPError as e:
                if e.code == 429:
                    retry_after = e.headers.get("Retry-After")
                    wait = int(retry_after) if retry_after and retry_after.isdigit() \
                           else RETRY_DELAYS[min(attempt, len(RETRY_DELAYS) - 1)]
                    logger.warning("[umbrella] rate-limited — retrying in %ds (attempt %d/%d)",
                                   wait, attempt + 1, len(RETRY_DELAYS) + 1)
                    import time as t; t.sleep(wait)
                    last_exc = e
                    continue
                raise
            except Exception as exc:
                last_exc = exc
                logger.warning("[umbrella] fetch attempt %d failed: %s", attempt + 1, exc)
        raise last_exc

    def _fetch_all(self, token: str, domain: str) -> list[str]:
        """Paginate using offsetName cursor until empty page or no next cursor."""
        all_subs: list[str] = []
        offset_name: Optional[str] = None
        page = 1
        while True:
            time.sleep(0.5)
            subs, next_offset = self._fetch_page_with_retry(token, domain, offset_name)
            logger.info("[umbrella] page %d (offsetName=%s) → %d subdomains",
                        page, repr(offset_name), len(subs))
            if not subs:
                break
            all_subs.extend(subs)
            if not next_offset:
                break
            offset_name = next_offset
            page += 1
        return all_subs

    # ── generate_invocations: stream pages → Lambda puredns as they arrive ────

    async def generate_invocations(
        self,
        target: str,
        inputs: list[dict[str, Any]],
        context: dict[str, Any],
    ):
        api_key = await settings_cache.get("UMBRELLA_API_KEY")
        if not api_key or ":" not in api_key:
            logger.error("[umbrella] UMBRELLA_API_KEY not configured or invalid format")
            return

        client_id, client_secret = api_key.split(":", 1)

        loop = asyncio.get_running_loop()
        try:
            token = await loop.run_in_executor(None, self._get_token, client_id, client_secret)
        except Exception as exc:
            logger.error("[umbrella] OAuth2 token failed: %s", exc)
            return

        logger.info("[umbrella] authenticated — streaming subdomains for %s", target)

        seen: set[str] = set()
        buffer: list[str] = []
        offset_name: Optional[str] = None
        page = 1

        while True:
            try:
                raw_subs, next_offset = await loop.run_in_executor(
                    None, self._fetch_page_with_retry, token, target, offset_name
                )
            except Exception as exc:
                logger.error("[umbrella] fetch failed on page %d: %s", page, exc)
                break

            logger.info("[umbrella] page %d → %d subdomains", page, len(raw_subs))

            # Scope-filter and dedup
            for name in raw_subs:
                fqdn = name if name.endswith(f".{target}") else f"{name}.{target}"
                if fqdn not in seen and fqdn.endswith(f".{target}"):
                    seen.add(fqdn)
                    buffer.append(fqdn)

            # Yield a Lambda payload when buffer reaches CHUNK_SIZE
            while len(buffer) >= CHUNK_SIZE:
                chunk, buffer = buffer[:CHUNK_SIZE], buffer[CHUNK_SIZE:]
                yield {"candidates": chunk}

            if not raw_subs or not next_offset:
                break
            offset_name = next_offset
            page += 1
            # Small delay between pages to avoid rate-limiting
            await asyncio.sleep(PAGE_DELAY_S)

        # Yield remaining candidates
        if buffer:
            logger.info("[umbrella] yielding final chunk of %d candidates", len(buffer))
            yield {"candidates": buffer}

    # ── run: Lambda puredns resolution ────────────────────────────────────────

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()
        items: list[dict[str, Any]] = []

        payload = context.get("_invocation_payload")
        if payload and "candidates" in payload:
            candidates = payload["candidates"]
        else:
            # Local/disabled mode — run full flow in one shot (no puredns validation)
            logger.warning("[umbrella] running without Lambda — no puredns validation")
            api_key = await settings_cache.get("UMBRELLA_API_KEY")
            if not api_key or ":" not in api_key:
                return ToolResult(tool=self.name,
                                  error="UMBRELLA_API_KEY not configured",
                                  duration_s=time.monotonic() - start)
            client_id, client_secret = api_key.split(":", 1)
            loop = asyncio.get_running_loop()
            token = await loop.run_in_executor(None, self._get_token, client_id, client_secret)
            raw_subs = await loop.run_in_executor(None, self._fetch_all, token, target)
            candidates = [
                n if n.endswith(f".{target}") else f"{n}.{target}"
                for n in raw_subs
                if n
            ]

        if not candidates:
            return ToolResult(tool=self.name, items=[], duration_s=time.monotonic() - start)

        live_domains = await self._resolve_puredns(candidates)
        logger.info("[umbrella] puredns resolved %d/%d candidates", len(live_domains), len(candidates))

        for subdomain in sorted(live_domains):
            item = {
                "_type":   "domain",
                "host":    subdomain,
                "domain":  subdomain,
                "value":   subdomain,
                "_source": "umbrella",
            }
            items.append(item)
            if on_result:
                await on_result(item)

        return ToolResult(tool=self.name, items=items, duration_s=time.monotonic() - start)

    async def _resolve_puredns(self, domains: list[str]) -> set[str]:
        if not domains:
            return set()

        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".txt", dir=DATA_DIR, delete=False, prefix="umbrella_puredns_"
        ) as f:
            f.write("\n".join(domains))
            candidates_file = f.name

        resolved: set[str] = set()

        async def handle_resolved(line: str) -> None:
            s = line.strip().lower()
            if s:
                resolved.add(s)

        cmd = [PUREDNS_BIN, "resolve", candidates_file, "-q"]
        if RESOLVERS.exists():
            cmd += ["-r", str(RESOLVERS)]

        try:
            await asyncio.wait_for(
                self._stream_subprocess(cmd, handle_resolved),
                timeout=PUREDNS_TIMEOUT_S,
            )
        except asyncio.TimeoutError:
            logger.warning("[umbrella] puredns timed out")
        except FileNotFoundError:
            return set(domains)
        except Exception as e:
            logger.warning("[umbrella] puredns error: %s", e)
            return set(domains)
        finally:
            Path(candidates_file).unlink(missing_ok=True)

        return resolved
