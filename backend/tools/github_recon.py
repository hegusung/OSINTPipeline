"""GitHub recon tool — org members, repos, and potential exposed secrets."""

from __future__ import annotations

import settings_cache
import time
from typing import Any, Optional

import aiohttp

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult, make_result

_GITHUB_API = "https://api.github.com"


def _org_name(target: str) -> str:
    """Extract org name from domain (e.g. 'example' from 'example.com')."""
    parts = target.lower().split(".")
    return parts[0] if parts else target


class GithubReconTool(BaseTool):
    name: str = "github_recon"
    description: str = "GitHub organization members, repos, and exposed secrets"
    category: ToolCategory = ToolCategory.SOCIAL
    requires_ai_filter: bool = True
    input_types: list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.EXPOSURE, DataType.SECRET]
    phase: int = 0
    api_keys: list = [{'key': 'GITHUB_TOKEN', 'label': 'GitHub Token', 'hint_url': 'https://github.com/settings/tokens'}]
    display_columns: list[str] = ['login', 'repo', 'description', 'url', 'language', 'stars']

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()
        items: list[dict[str, Any]] = []
        warnings: list[str] = []
        seen_values: set[str] = set()

        async def emit(item: dict[str, Any]) -> None:
            value = item.get("value", "")
            if value and value in seen_values:
                return
            if value:
                seen_values.add(value)
            items.append(item)
            if on_result:
                await on_result(item)

        token = await settings_cache.get("GITHUB_TOKEN")
        headers: dict[str, str] = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if token:
            headers["Authorization"] = f"token {token}"

        org = _org_name(target)

        try:
            async with aiohttp.ClientSession(headers=headers) as session:
                # 1. Try org members
                is_org = True
                async with session.get(
                    f"{_GITHUB_API}/orgs/{org}/members?per_page=100",
                    timeout=aiohttp.ClientTimeout(total=20),
                ) as resp:
                    if resp.status == 404:
                        is_org = False
                    elif resp.status == 200:
                        members_data = await resp.json()
                        for member in members_data or []:
                            # Fetch full user profile for name/email
                            login = member.get("login", "")
                            name, email = await self._get_user_info(session, login)
                            item = make_result(
                                "exposure",
                                member.get("html_url", "") or login,
                                source=self.name,
                                kind="github_member",
                                login=login,
                                name=name,
                                email=email,
                                url=member.get("html_url", ""),
                            )
                            await emit(item)
                    else:
                        text = await resp.text()
                        warnings.append(f"GitHub members endpoint returned {resp.status}: {text[:200]}")

                # 2. If not an org, try as user
                if not is_org:
                    async with session.get(
                        f"{_GITHUB_API}/users/{org}",
                        timeout=aiohttp.ClientTimeout(total=20),
                    ) as resp:
                        if resp.status == 200:
                            user_data = await resp.json()
                            item = make_result(
                                "exposure",
                                user_data.get("html_url", "") or user_data.get("login", ""),
                                source=self.name,
                                kind="github_profile",
                                login=user_data.get("login", ""),
                                name=user_data.get("name", ""),
                                email=user_data.get("email", "") or "",
                                url=user_data.get("html_url", ""),
                            )
                            await emit(item)

                # 3. Get public repos
                repos_endpoint = (
                    f"{_GITHUB_API}/orgs/{org}/repos?per_page=100&sort=updated"
                    if is_org
                    else f"{_GITHUB_API}/users/{org}/repos?per_page=100&sort=updated"
                )
                repos: list[dict[str, Any]] = []
                async with session.get(
                    repos_endpoint, timeout=aiohttp.ClientTimeout(total=20)
                ) as resp:
                    if resp.status == 200:
                        repos_data = await resp.json()
                        for repo in repos_data or []:
                            repo_item = make_result(
                                "exposure",
                                repo.get("html_url", "") or f"{org}/{repo.get('name', '')}",
                                source=self.name,
                                kind="github_repo",
                                repo=repo.get("name", ""),
                                description=repo.get("description", "") or "",
                                stars=repo.get("stargazers_count", 0),
                                language=repo.get("language", "") or "",
                                updated_at=repo.get("updated_at", ""),
                                url=repo.get("html_url", ""),
                            )
                            repos.append(repo_item)
                            await emit(repo_item)

                # 4. Check for secrets in top 10 repos
                for repo_item in repos[:10]:
                    repo_name = repo_item["repo"]
                    query = f"password OR secret OR api_key repo:{org}/{repo_name}"
                    async with session.get(
                        f"{_GITHUB_API}/search/code",
                        params={"q": query},
                        timeout=aiohttp.ClientTimeout(total=20),
                    ) as resp:
                        if resp.status == 200:
                            search_data = await resp.json()
                            for code_item in search_data.get("items", []) or []:
                                secret_item = make_result(
                                    "secret",
                                    code_item.get("html_url", "") or f"{repo_name}:{code_item.get('path', '')}",
                                    source=self.name,
                                    kind="potential_secret",
                                    repo=repo_name,
                                    file=code_item.get("path", ""),
                                    url=code_item.get("html_url", ""),
                                )
                                await emit(secret_item)
                        elif resp.status == 403:
                            warnings.append(f"GitHub code search rate-limited or unavailable for repo {repo_name}")
                            break

        except aiohttp.ClientError as exc:
            return ToolResult(
                tool=self.name,
                error=f"GitHub request failed: {exc}",
                duration_s=time.monotonic() - start,
            )
        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=f"github_recon unexpected error: {exc}",
                duration_s=time.monotonic() - start,
            )

        return ToolResult(
            tool=self.name,
            items=items,
            error='; '.join(warnings) if warnings else None,
            duration_s=time.monotonic() - start,
        )

    async def _get_user_info(
        self, session: aiohttp.ClientSession, login: str
    ) -> tuple[str, str]:
        """Fetch name and email for a GitHub user."""
        try:
            async with session.get(
                f"{_GITHUB_API}/users/{login}",
                timeout=aiohttp.ClientTimeout(total=10),
            ) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    return (
                        data.get("name", "") or "",
                        data.get("email", "") or "",
                    )
        except Exception:
            pass
        return "", ""

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        """Not used — results parsed directly from API JSON."""
        return []

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        secrets = [r for r in results if r.get("_type") == "secret" or r.get("kind") == "potential_secret"]
        if not secrets:
            return ""
        items_text = "\n".join(
            f"- repo: {s['repo']}, file: {s['file']}, url: {s['url']}"
            for s in secrets
        )
        return (
            "You are a security analyst reviewing GitHub code search results for credential exposure.\n"
            "Below are files flagged because they contain 'password', 'secret', or 'api_key'.\n"
            "Identify which results likely contain REAL credential exposure (hardcoded secrets, tokens, "
            "passwords in config files) vs. false positives (documentation, example code, test fixtures, "
            "variable names without values, comments).\n\n"
            "For each entry, respond with: REAL or FALSE_POSITIVE and a brief reason.\n\n"
            f"Flagged files:\n{items_text}"
        )
