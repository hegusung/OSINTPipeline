"""ReconRoyale reporting tool — validate DNS-backed subdomains for ReconRoyale eligibility."""

from __future__ import annotations

import aiohttp
import asyncio
import json
import os
import random
import re
import string
import time
from typing import Any, Optional

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult, make_result

RECORD_TYPE_CODES = {
    "A": 1,
    "AAAA": 28,
    "TXT": 16,
    "NS": 2,
    "CNAME": 5,
    "MX": 15,
}

RECORD_LABELS = {
    "dns_A": "A",
    "dns_AAAA": "AAAA",
    "dns_CNAME": "CNAME",
    "dns_MX": "MX",
    "dns_NS": "NS",
    "dns_TXT": "TXT",
}

DOMAIN_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}\.?$", re.IGNORECASE)


def _clean_candidate(value: str) -> str:
    cleaned = re.sub(r'^[a-zA-Z]+://', '', value or '')
    cleaned = re.sub(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])', '', cleaned)
    cleaned = re.sub(r'[^a-zA-Z0-9._-]', '', cleaned)
    cleaned = cleaned.strip().lower().lstrip('.')
    return cleaned.rstrip('.')


class ReportTool(BaseTool):
    supports_lambda: bool = False
    name: str = "reconroyale"
    description: str = "ReconRoyale reporting and candidate validation"
    category: ToolCategory = ToolCategory.PASSIVE_RECON
    requires_ai_filter: bool = False
    input_types: list[DataType] = [
        DataType.DNS_A,
        DataType.DNS_AAAA,
        DataType.DNS_CNAME,
        DataType.DNS_MX,
        DataType.DNS_NS,
        DataType.DNS_TXT,
    ]
    output_types: list[DataType] = [DataType.ARTIFACT]
    phase: int = 7
    display_columns: list[str] = ["validated_for", "record_sources", "points", "source"]

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()
        items: list[dict[str, Any]] = []
        warnings: list[str] = []
        candidates: dict[str, set[str]] = {}

        # Collect domain candidates from DNS outputs
        for item in self.iter_inputs(context):
            item_type = item.get("_type", "")
            record_label = RECORD_LABELS.get(item_type, item_type)
            raw_candidates = [
                item.get("domain", ""),
                item.get("host", ""),
                item.get("value", ""),
            ]
            for raw in raw_candidates:
                candidate = _clean_candidate(raw)
                if not candidate:
                    continue
                if candidate == target.lower():
                    continue
                if not candidate.endswith("." + target.lower()):
                    continue
                if not DOMAIN_RE.fullmatch(candidate):
                    continue
                candidates.setdefault(candidate, set()).add(record_label)

        if not candidates:
            return ToolResult(
                tool=self.name,
                items=[],
                error="ReconRoyale found no eligible DNS-backed subdomain candidates in mission context",
                duration_s=time.monotonic() - start,
                raw_stdout="candidates=0 valid_domains=0",
            )

        semaphore = asyncio.Semaphore(20)

        async with aiohttp.ClientSession(headers={"Accept": "application/dns-json"}) as session:
            async def query_dns_records(subdomain: str, record_type: str):
                try:
                    async with semaphore:
                        async with session.get(
                            "https://cloudflare-dns.com/dns-query",
                            params={"name": subdomain, "type": record_type},
                            timeout=aiohttp.ClientTimeout(total=20),
                        ) as response:
                            if response.status != 200:
                                return False, [], None
                            raw_response = await response.text()
                            result = json.loads(raw_response)
                            answers = result.get("Answer", []) if "Answer" in result else []
                            if answers:
                                first_answer_type = answers[0].get("type")
                                first_record_type = next(
                                    (rtype for rtype, code in RECORD_TYPE_CODES.items() if code == first_answer_type),
                                    None,
                                )
                                return bool(answers), answers, first_record_type
                            return False, [], None
                except Exception:
                    return False, [], None

            async def wildcard_check(subdomain: str, record_type: str):
                valid_base, base_answers, base_actual_type = await query_dns_records(subdomain, record_type)
                if not valid_base or not base_answers:
                    return False, None
                parts = subdomain.split('.')
                pattern_tests: list[str] = []
                for i in range(len(parts) - 1):
                    test_parts = parts.copy()
                    test_parts[i] = ''.join(random.choices(string.ascii_lowercase, k=10))
                    pattern_tests.append('.'.join(test_parts))
                    test_parts[i] = ''.join(random.choices(string.ascii_lowercase, k=8))
                    pattern_tests.append('.'.join(test_parts))
                for test_subdomain in pattern_tests:
                    valid_garbage, _, garbage_actual_type = await query_dns_records(test_subdomain, record_type)
                    if valid_garbage and base_actual_type == garbage_actual_type:
                        return True, base_actual_type
                return False, None

            async def process_subdomain(subdomain: str):
                for record_type in ["A", "AAAA", "NS", "CNAME", "TXT", "MX"]:
                    has_records, _, actual_type = await query_dns_records(subdomain, record_type)
                    if has_records:
                        is_wildcard, wildcard_type = await wildcard_check(subdomain, record_type)
                        if is_wildcard:
                            return (subdomain, False, f"wildcard_{wildcard_type}")
                        return (subdomain, True, actual_type or record_type)
                return (subdomain, False, "no_records")

            tasks = [process_subdomain(sub) for sub in sorted(candidates.keys())]
            results = await asyncio.gather(*tasks, return_exceptions=True)

        valid_domains: list[str] = []
        valid_records: list[dict[str, str]] = []
        for result in results:
            if isinstance(result, Exception):
                warnings.append(str(result))
                continue
            subdomain, is_valid, reason = result
            if not is_valid:
                continue
            valid_domains.append(subdomain)
            valid_records.append({
                "domain": subdomain,
                "record_sources": ", ".join(sorted(candidates.get(subdomain, set()))),
            })

        if valid_domains:
            os.makedirs('/data/reports', exist_ok=True)
            safe_target = re.sub(r'[^a-zA-Z0-9._-]', '_', target)
            filename = f"reconroyale-{safe_target}-{int(time.time())}.txt"
            filepath = os.path.join('/data/reports', filename)
            with open(filepath, 'w', encoding='utf-8') as f:
                for row in sorted(valid_records, key=lambda x: x['domain']):
                    f.write(f"{row['domain']}\n")
            artifact = make_result(
                "artifact",
                filename,
                source="ReconRoyale",
                filename=filename,
                path=filepath,
                mime_type="text/plain",
                report_kind="ReconRoyale",
                download_url=f"/artifacts/{filename}",
                validated_for="ReconRoyale",
                record_sources=f"{len(valid_domains)} validated domains",
                points=len(valid_domains),
            )
            items.append(artifact)
            if on_result:
                await on_result(artifact)

        return ToolResult(
            tool=self.name,
            items=items,
            error='; '.join(warnings) if warnings else None,
            duration_s=time.monotonic() - start,
            raw_stdout=f"candidates={len(candidates)} valid_domains={len(valid_domains)}",
        )

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        return []

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ''
