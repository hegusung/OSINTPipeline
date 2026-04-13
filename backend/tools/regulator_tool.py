"""regulator tool — ML-based regex learning for DNS permutation + Lambda puredns filtering.

Architecture:
  - generate_invocations() runs regulator LOCALLY (Pi) to generate candidates
    then yields chunks of candidates as Lambda payloads
  - run() receives a chunk via _invocation_payload and resolves it with puredns on Lambda
  - This keeps the ML-heavy regulator on the Pi (8GB RAM) and
    parallelises the DNS resolution across Lambda invocations
"""

from __future__ import annotations

import asyncio
import logging
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from config import DATA_DIR
from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult

logger = logging.getLogger(__name__)

REGULATOR_DIR     = Path("/opt/regulator")
PUREDNS_BIN       = "puredns"
RESOLVERS         = Path("/opt/resolvers/resolvers.txt")
CHUNK_SIZE        = 2000   # candidates per Lambda invocation

REGULATOR_TIMEOUT_S = 300
PUREDNS_TIMEOUT_S   = 120
REGULATOR_MAX_INPUTS = 500  # limit inputs to avoid combinatorial explosion


class RegulatorTool(BaseTool):
    name: str = "regulator"
    description: str = (
        "ML-based subdomain permutation via regulator — learns patterns from known "
        "subdomains and generates new candidates, then resolves them with puredns on Lambda"
    )
    category: ToolCategory = ToolCategory.ACTIVE_RECON
    phase: int = 2
    input_types:  list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.DOMAIN]
    display_columns: list[str] = ["host"]

    lambda_strategy: str = "single"  # fallback if generate_invocations yields nothing

    # ── Local: run regulator to produce candidates ────────────────────────────

    async def _run_regulator(self, target: str, hosts_file: str, output_file: str) -> bool:
        """Run regulator locally to generate permutation candidates."""
        main_py = REGULATOR_DIR / "main.py"
        if not main_py.exists():
            logger.error("[regulator] main.py not found at %s", main_py)
            return False

        # regulator logs to logs/regulator.log relative to cwd — use /tmp
        run_dir = Path("/tmp/regulator_run")
        run_dir.mkdir(exist_ok=True)
        (run_dir / "logs").mkdir(exist_ok=True)

        cmd = [sys.executable, str(main_py), "-t", target, "-f", hosts_file, "-o", output_file]
        logger.info("[regulator] generating candidates for: %s", target)

        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=str(run_dir),
        )
        try:
            _, stderr = await asyncio.wait_for(proc.communicate(), timeout=REGULATOR_TIMEOUT_S)
            stderr_str = stderr.decode(errors='replace')
            if proc.returncode != 0:
                logger.error("[regulator] exited with code %d:\n%s",
                             proc.returncode, stderr_str[:1000])
                return False
            if stderr_str.strip():
                logger.debug("[regulator] stderr: %s", stderr_str[:300])
            return True
        except asyncio.TimeoutError:
            proc.kill()
            logger.warning("[regulator] timed out after %ds", REGULATOR_TIMEOUT_S)
            return False
        except FileNotFoundError:
            logger.error("[regulator] python not found")
            return False

    # ── generate_invocations: local regulator → Lambda puredns chunks ─────────

    async def generate_invocations(
        self,
        target: str,
        inputs: list[dict[str, Any]],
        context: dict[str, Any],
    ):
        """
        Run regulator LOCALLY to produce candidates, then yield one chunk per Lambda call.
        Lambda runs puredns on each chunk to filter live domains.
        """
        known: set[str] = set()
        for item in inputs:
            if isinstance(item, dict):
                host = item.get("host") or item.get("domain") or item.get("value")
                if host:
                    known.add(host.strip().lower())
        known.add(target)

        if len(known) < 2:
            logger.warning("[regulator] not enough inputs (%d) — skipping", len(known))
            return

        # Split large input sets into blocks — regulator runs once per block
        # Shuffle before splitting so each block is representative (not alphabetically biased)
        import random
        known_list = sorted(known)
        random.shuffle(known_list)
        blocks = list(self._chunk(known_list, REGULATOR_MAX_INPUTS))
        logger.info("[regulator] %d inputs → %d block(s) of max %d",
                    len(known_list), len(blocks), REGULATOR_MAX_INPUTS)

        DATA_DIR.mkdir(parents=True, exist_ok=True)
        all_candidates: set[str] = set()

        for block_idx, block in enumerate(blocks):
            hosts_file  = str(DATA_DIR / f"regulator_hosts_{target.replace('.','_')}_{block_idx}.txt")
            output_file = str(DATA_DIR / f"regulator_out_{target.replace('.','_')}_{block_idx}.txt")

            Path(hosts_file).write_text("\n".join(block))
            success = await self._run_regulator(target, hosts_file, output_file)
            Path(hosts_file).unlink(missing_ok=True)

            if not success or not Path(output_file).exists():
                continue

            block_candidates = [
                line.strip().lower()
                for line in Path(output_file).read_text().splitlines()
                if line.strip() and line.strip() not in known
            ]
            Path(output_file).unlink(missing_ok=True)
            all_candidates.update(block_candidates)
            logger.info("[regulator] block %d/%d → %d candidates",
                        block_idx + 1, len(blocks), len(block_candidates))

        logger.info("[regulator] total %d unique new candidates → splitting into Lambda chunks of %d",
                    len(all_candidates), CHUNK_SIZE)

        if not all_candidates:
            return

        for chunk in self._chunk(sorted(all_candidates), CHUNK_SIZE):
            yield {
                "candidates": chunk,
                "already_known": sorted(known),
            }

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
            # Called from Lambda — resolve a chunk of candidates
            candidates    = payload["candidates"]
            already_known = set(payload.get("already_known", []))
        else:
            # Local/disabled mode — run regulator + puredns in one shot
            input_items = self.iter_inputs(context)
            known: set[str] = {target}
            for item in input_items:
                if isinstance(item, dict):
                    host = item.get("host") or item.get("domain") or item.get("value")
                    if host:
                        known.add(host.strip().lower())

            if len(known) < 2:
                return ToolResult(
                    tool=self.name, items=[],
                    error="Not enough subdomains to learn patterns",
                    duration_s=time.monotonic() - start,
                )

            DATA_DIR.mkdir(parents=True, exist_ok=True)
            hosts_file  = str(DATA_DIR / f"regulator_hosts_{target.replace('.','_')}.txt")
            output_file = str(DATA_DIR / f"regulator_out_{target.replace('.','_')}.txt")
            Path(hosts_file).write_text("\n".join(sorted(known)))

            success = await self._run_regulator(target, hosts_file, output_file)
            Path(hosts_file).unlink(missing_ok=True)

            if not success or not Path(output_file).exists():
                return ToolResult(tool=self.name, items=[], duration_s=time.monotonic() - start)

            candidates = [
                line.strip().lower()
                for line in Path(output_file).read_text().splitlines()
                if line.strip() and line.strip() not in known
            ]
            Path(output_file).unlink(missing_ok=True)
            already_known = known

        if not candidates:
            return ToolResult(tool=self.name, items=[], duration_s=time.monotonic() - start)

        live_domains = await self._resolve_puredns(candidates)
        new_domains  = live_domains - already_known

        logger.info("[regulator] puredns resolved %d/%d candidates", len(new_domains), len(candidates))

        for subdomain in sorted(new_domains):
            item = {
                "_type":   "domain",
                "host":    subdomain,
                "domain":  subdomain,
                "value":   subdomain,
                "_source": "regulator",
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
            mode="w", suffix=".txt", dir=DATA_DIR, delete=False, prefix="regulator_puredns_"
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
            logger.warning("[regulator] puredns timed out")
        except FileNotFoundError:
            return set(domains)
        except Exception as e:
            logger.warning("[regulator] puredns error: %s", e)
            return set(domains)
        finally:
            Path(candidates_file).unlink(missing_ok=True)

        return resolved
