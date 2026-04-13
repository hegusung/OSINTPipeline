"""Apollo.io tool — people and professional emails via Apollo API."""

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


class ApolloTool(BaseTool):
    supports_lambda: bool = False
    name: str = "apollo"
    description: str = "Professional people and emails via Apollo.io API"
    category: ToolCategory = ToolCategory.SOCIAL
    requires_ai_filter: bool = False
    input_types: list[DataType] = [DataType.DOMAIN, DataType.COMPANY]
    output_types: list[DataType] = [DataType.PERSON, DataType.EMAIL]
    phase: int = 0
    api_keys: list = [{
        'key': 'APOLLO_API_KEY',
        'label': 'Apollo API Key',
        'hint_url': 'https://apolloio.github.io/apollo-api-docs/'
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

        api_key = await settings_cache.get('APOLLO_API_KEY')
        if not api_key:
            return ToolResult(
                tool=self.name,
                error='APOLLO_API_KEY not configured',
                duration_s=time.monotonic() - start,
            )

        company_candidates = {target, _company_name(target)}
        for item in self.iter_inputs(context):
            if item.get('_type') == 'company':
                val = (item.get('value') or '').strip()
                if val:
                    company_candidates.add(val)

        headers = {
            'Content-Type': 'application/json',
            'Cache-Control': 'no-cache',
            'X-Api-Key': api_key,
        }

        warnings: list[str] = []
        tried_queries: list[str] = []

        try:
            async with aiohttp.ClientSession(headers=headers) as session:
                for idx, query in enumerate(list(company_candidates)[:3]):
                    if idx > 0:
                        await asyncio.sleep(2)
                    tried_queries.append(query)
                    payload = {
                        'q_organization_domains': [target.lower()],
                        'page': 1,
                        'per_page': 100,
                    }
                    try:
                        async with session.post(
                            'https://api.apollo.io/api/v1/mixed_people/api_search',
                            json=payload,
                            timeout=aiohttp.ClientTimeout(total=30),
                        ) as resp:
                            if resp.status not in (200, 201):
                                text = await resp.text()
                                if resp.status == 401:
                                    return ToolResult(tool=self.name, error='Apollo authentication failed (invalid API key)', duration_s=time.monotonic() - start)
                                if resp.status == 403:
                                    return ToolResult(tool=self.name, error='Apollo access denied', duration_s=time.monotonic() - start)
                                if resp.status == 429:
                                    return ToolResult(tool=self.name, error='Apollo rate limit or quota exceeded', duration_s=time.monotonic() - start)
                                warnings.append(f'Apollo search HTTP {resp.status} for query {query}: {text[:200]}')
                                continue
                            data = await resp.json()
                    except aiohttp.ClientError as exc:
                        warnings.append(f'Apollo request failed for query {query}: {exc}')
                        continue

                    profiles = data.get('people') or data.get('contacts') or data.get('results') or []
                    for profile in profiles:
                        full_name = profile.get('name', '') or ' '.join(x for x in [profile.get('first_name', ''), profile.get('last_name', '')] if x)
                        first, last, full_name = _split_person_name(full_name)
                        email = _valid_email(
                            profile.get('email', '')
                            or profile.get('email_address', '')
                            or profile.get('personal_email', '')
                        )
                        role = profile.get('title', '') or profile.get('headline', '') or ''
                        linkedin_url = profile.get('linkedin_url', '') or profile.get('linkedin_profile_url', '') or ''
                        company = (
                            profile.get('organization', {}).get('name', '') if isinstance(profile.get('organization'), dict) else ''
                        ) or profile.get('organization_name', '') or query
                        company_domain = (
                            profile.get('organization', {}).get('website_url', '') if isinstance(profile.get('organization'), dict) else ''
                        ) or profile.get('organization_website_url', '') or target.lower()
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
                error=f'apollo unexpected error: {exc}',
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
