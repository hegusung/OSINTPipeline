"""RocketReach tool — people and professional emails via RocketReach API."""

from __future__ import annotations

import asyncio
import re
import settings_cache
import time
from typing import Any, Optional

import aiohttp

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult, make_result


def _company_name(target: str) -> str:
    parts = target.lower().split('.')
    return parts[0] if parts else target


def _split_person_name(full_name: str) -> tuple[str, str, str]:
    cleaned = (full_name or '').strip()
    if not cleaned:
        return '', '', ''
    parts = [p for p in cleaned.split() if p]
    if len(parts) == 1:
        return parts[0], '', cleaned
    first = parts[0]
    last = ' '.join(parts[1:])
    return first, last, cleaned


def _valid_email(value: str) -> str:
    candidate = (value or '').strip().lower()
    if re.fullmatch(r"[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}", candidate, re.IGNORECASE):
        return candidate
    return ''


class RocketReachTool(BaseTool):
    supports_lambda: bool = False
    name: str = "rocketreach"
    description: str = "Professional people and emails via RocketReach API"
    category: ToolCategory = ToolCategory.SOCIAL
    requires_ai_filter: bool = False
    input_types: list[DataType] = [DataType.DOMAIN, DataType.COMPANY]
    output_types: list[DataType] = [DataType.PERSON, DataType.EMAIL]
    phase: int = 0
    api_keys: list = [{
        'key': 'ROCKETREACH_API_KEY',
        'label': 'RocketReach API Key',
        'hint_url': 'https://rocketreach.co/api'
    }]
    display_columns: list[str] = ['last_name', 'first_name', 'role', 'email', 'source', 'confidence', 'name', 'linkedin_url']

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()
        items: list[dict[str, Any]] = []
        seen_values: set[str] = set()

        async def emit(item: dict[str, Any]) -> None:
            value = item.get('value', '')
            if value and value in seen_values:
                return
            if value:
                seen_values.add(value)
            items.append(item)
            if on_result:
                await on_result(item)

        def split_name(first: str, last: str, fallback_full: str = '') -> tuple[str, str, str]:
            first = (first or '').strip()
            last = (last or '').strip()
            full = ' '.join(x for x in [first, last] if x).strip() or fallback_full.strip()
            return first, last, full

        api_key = await settings_cache.get('ROCKETREACH_API_KEY')
        if not api_key:
            return ToolResult(
                tool=self.name,
                error='ROCKETREACH_API_KEY not configured',
                duration_s=time.monotonic() - start,
            )

        company_candidates = {target, _company_name(target)}
        for item in self.iter_inputs(context):
            if item.get('_type') == 'company':
                val = (item.get('value') or '').strip()
                if val:
                    company_candidates.add(val)

        headers = {
            'X-Api-Key': api_key,
            'Content-Type': 'application/json',
            'Accept': 'application/json',
        }

        warnings: list[str] = []
        tried_queries: list[str] = []

        try:
            async with aiohttp.ClientSession(headers=headers) as session:
                for idx, query in enumerate(list(company_candidates)[:3]):
                    if idx > 0:
                        # Conservative pacing to stay under RocketReach Essentials limits
                        # (15/minute => ~1 request every 4s). We use 5s for margin.
                        await asyncio.sleep(5)
                    tried_queries.append(query)
                    payload = {
                        'start': 1,
                        'page_size': 10,
                        'query': {
                            'current_employer': [query],
                        },
                    }
                    try:
                        async with session.post(
                            'https://api.rocketreach.co/v2/api/search',
                            json=payload,
                            timeout=aiohttp.ClientTimeout(total=30),
                        ) as resp:
                            if resp.status not in (200, 201):
                                text = await resp.text()
                                if resp.status == 401:
                                    return ToolResult(tool=self.name, error='RocketReach authentication failed (invalid API key)', duration_s=time.monotonic() - start)
                                if resp.status == 403:
                                    return ToolResult(tool=self.name, error='RocketReach access denied', duration_s=time.monotonic() - start)
                                if resp.status == 429:
                                    return ToolResult(tool=self.name, error='RocketReach rate limit or quota exceeded', duration_s=time.monotonic() - start)
                                warnings.append(f'RocketReach search HTTP {resp.status} for query {query}: {text[:200]}')
                                continue
                            data = await resp.json()
                    except aiohttp.ClientError as exc:
                        warnings.append(f'RocketReach request failed for query {query}: {exc}')
                        continue

                    profiles = data.get('profiles') or data.get('results') or data.get('people') or []
                    for profile in profiles:
                        full_name = profile.get('name', '') or profile.get('full_name', '') or ''
                        first, last, full_name = _split_person_name(full_name)
                        teaser = profile.get('teaser') or {}
                        professional_emails = teaser.get('professional_emails') or []
                        teaser_emails = teaser.get('emails') or []
                        personal_emails = teaser.get('personal_emails') or []
                        raw_email = (
                            profile.get('email', '')
                            or profile.get('professional_email', '')
                            or (professional_emails[0] if professional_emails else '')
                            or (teaser_emails[0] if teaser_emails else '')
                            or (personal_emails[0] if personal_emails else '')
                        )
                        email = _valid_email(raw_email)
                        role = profile.get('current_title', '') or profile.get('title', '') or profile.get('job_title', '') or profile.get('position', '') or ''
                        linkedin_url = profile.get('linkedin_url', '') or profile.get('linkedin', '') or ''
                        company = profile.get('current_employer', '') or profile.get('company', '') or query
                        company_domain = profile.get('current_employer_domain', '') or profile.get('current_employer_website', '') or ''
                        confidence = 'medium' if email else 'low'

                        if email:
                            email_item = make_result(
                                'email',
                                email,
                                source=self.name,
                                email=email,
                                first_name=first,
                                last_name=last,
                                name=full_name,
                                role=role,
                                confidence=confidence,
                                linkedin_url=linkedin_url,
                                company=company,
                                company_domain=company_domain,
                            )
                            await emit(email_item)

                        if full_name:
                            person_item = make_result(
                                'person',
                                f'{full_name.lower()}|{email.lower()}|{company.lower()}',
                                source=self.name,
                                name=full_name,
                                first_name=first,
                                last_name=last,
                                role=role,
                                email=email,
                                confidence=confidence,
                                linkedin_url=linkedin_url,
                                company=company,
                                company_domain=company_domain,
                            )
                            await emit(person_item)

        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=f'rocketreach unexpected error: {exc}',
                duration_s=time.monotonic() - start,
            )

        return ToolResult(
            tool=self.name,
            items=items,
            error='; '.join(warnings) if warnings else None,
            duration_s=time.monotonic() - start,
            raw_stdout='queries=' + ', '.join(tried_queries),
        )

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        return []

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ''
        return ''
