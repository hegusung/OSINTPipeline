"""Subfinder tool — passive subdomain enumeration."""

from __future__ import annotations

import asyncio
import json
import time
import tempfile
from pathlib import Path
from typing import Any, Optional

import settings_cache
from config import SUBFINDER_BIN
from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult

import logging
logger = logging.getLogger(__name__)

# Subfinder provider keys — key name → subfinder provider name
# Full list: https://github.com/projectdiscovery/subfinder#post-installation-instructions
SUBFINDER_PROVIDERS = {
    "SUBFINDER_CENSYS_KEY":        "censys",
    "SUBFINDER_CERTSPOTTER_KEY":        "certspotter",
    "SUBFINDER_GITHUB_KEY":        "github",
    "SUBFINDER_SECURITYTRAILS_KEY":"securitytrails",
    "SUBFINDER_VIRUSTOTAL_KEY":    "virustotal",
    "SUBFINDER_URLSCAN_KEY":    "urlscan",
    "SUBFINDER_NETLAS_KEY":    "netlas",

    "SUBFINDER_SHODAN_KEY":        "shodan",
    "SUBFINDER_PASSIVETOTAL_KEY":  "passivetotal",
    "SUBFINDER_BINARYEDGE_KEY":    "binaryedge",
    "SUBFINDER_BEVIGIL_KEY":       "bevigil",
    "SUBFINDER_FULLHUNT_KEY":      "fullhunt",
    "SUBFINDER_CHAOS_KEY":         "chaos",
}


class SubfinderTool(BaseTool):
    name: str = "subfinder"
    description: str = "Passive subdomain enumeration via subfinder"
    category: ToolCategory = ToolCategory.ACTIVE_RECON
    requires_ai_filter: bool = False
    dependencies: list[str] = []
    input_types: list[DataType] = [DataType.DOMAIN]
    output_types: list[DataType] = [DataType.DOMAIN]
    phase: int = 1
    display_columns: list[str] = ['host', 'source']
    supports_lambda: bool = True

    api_keys: list = [
        {"key": "SUBFINDER_CENSYS_KEY",          "label": "Censys API Key (Freemium)",           "hint_url": "https://search.censys.io/account/api"},
        {"key": "SUBFINDER_CERTSPOTTER_KEY",          "label": "CertSpotter API Key (Freemium)",           "hint_url": "https://sslmate.com/signup?for=certspotter_api"},
        {"key": "SUBFINDER_GITHUB_KEY",          "label": "Github API Key (Free)",           "hint_url": "https://sslmate.com/signup?for=certspotter_api"},
        {"key": "SUBFINDER_SECURITYTRAILS_KEY",  "label": "SecurityTrails API Key (Paid)",   "hint_url": "https://securitytrails.com/app/account/credentials"},
        {"key": "SUBFINDER_VIRUSTOTAL_KEY",      "label": "VirusTotal API Key (Freemium)",       "hint_url": "https://www.virustotal.com/gui/my-apikey"},
        {"key": "SUBFINDER_URLSCAN_KEY",      "label": "URLScan API Key (Freemium)",       "hint_url": "https://urlscan.io/user/login"},
        {"key": "SUBFINDER_NETLAS_KEY",      "label": "Netlas API Key (Freemium)",       "hint_url": "https://app.netlas.io"},


        {"key": "SUBFINDER_SHODAN_KEY",         "label": "Shodan API Key",           "hint_url": "https://account.shodan.io/"},
        {"key": "SUBFINDER_PASSIVETOTAL_KEY",    "label": "PassiveTotal API Key",     "hint_url": "https://community.riskiq.com/settings"},
        {"key": "SUBFINDER_BINARYEDGE_KEY",      "label": "BinaryEdge API Key",       "hint_url": "https://app.binaryedge.io/account/api"},
        {"key": "SUBFINDER_BEVIGIL_KEY",         "label": "BeVigil API Key",          "hint_url": "https://bevigil.com/osint-api"},
        {"key": "SUBFINDER_FULLHUNT_KEY",        "label": "FullHunt API Key",         "hint_url": "https://fullhunt.io/user/api"},
        {"key": "SUBFINDER_CHAOS_KEY",           "label": "Chaos (ProjectDiscovery)", "hint_url": "https://chaos.projectdiscovery.io/"},
    ]

    async def _write_provider_config(self) -> Optional[str]:
        """Build a subfinder provider-config.yaml from settings and write to /tmp.
        Returns the path to the config file, or None if no keys are configured."""
        providers: dict[str, list[str]] = {}
        for setting_key, provider_name in SUBFINDER_PROVIDERS.items():
            value = await settings_cache.get(setting_key)
            if value:
                providers.setdefault(provider_name, []).append(value)

        logger.info("[subfinder] provider keys found: %s", list(providers.keys()) if providers else "none")
        if not providers:
            logger.warning("[subfinder] no API keys configured — running without provider config")
            return None

        # Build YAML manually (no pyyaml dependency needed)
        lines = []
        for provider, keys in providers.items():
            lines.append(f"{provider}:")
            for k in keys:
                lines.append(f"  - {k}")
        yaml_content = "\n".join(lines) + "\n"

        config_path = "/tmp/subfinder-provider-config.yaml"
        Path(config_path).write_text(yaml_content)
        # Log provider names only (not key values for security)
        logger.info("[subfinder] provider config written: %s", list(providers.keys()))
        return config_path

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        items: list[dict[str, Any]] = []
        start = time.monotonic()

        async def handle_line(line: str) -> None:
            parsed = await self._parse_line(line)
            if parsed:
                items.append(parsed)
                if on_result:
                    await on_result(parsed)

        cmd = [SUBFINDER_BIN, "-d", target, "-silent", "-json",
               "-timeout", "300",  # 5 min per source (subfinder runs sources in parallel)
               "-all",             # use all sources including less common ones
               ]

        # Inject provider config if any API keys are configured
        provider_config = await self._write_provider_config()
        if provider_config:
            cmd += ["-provider-config", provider_config]
            logger.info("[subfinder] using provider config: %s", provider_config)
        else:
            logger.info("[subfinder] no provider config (no API keys set)")
        _raw_stdout = ''
        _raw_stderr = ''
        try:
            _raw_stdout, returncode, _raw_stderr = await self._stream_subprocess(cmd, handle_line)
        except FileNotFoundError:
            return ToolResult(
                tool=self.name,
                error=f"Binary not found: {SUBFINDER_BIN}",
                duration_s=time.monotonic() - start,
            )
        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=str(exc),
                duration_s=time.monotonic() - start,
            )

        logger.info("[subfinder] found %d subdomains", len(items))
        if _raw_stderr:
            logger.warning("[subfinder] stderr: %s", _raw_stderr[:500])

        return ToolResult(
            tool=self.name,
            items=items,
            duration_s=time.monotonic() - start,
            raw_stdout=_raw_stdout,
            raw_stderr=_raw_stderr,
        )

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        results: list[dict[str, Any]] = []
        for line in raw.splitlines():
            parsed = await self._parse_line(line)
            if parsed:
                results.append(parsed)
        return results

    async def _parse_line(self, line: str) -> Optional[dict[str, Any]]:
        line = line.strip()
        if not line:
            return None
        try:
            obj = json.loads(line)
            # subfinder -json outputs: {"host": "sub.example.com", "input": "example.com", "source": [...]}
            return {
                "host": obj.get("host", obj.get("subdomain", "")),
                "input": obj.get("input", ""),
                "source": obj.get("source", []),
            }
        except json.JSONDecodeError:
            # Fallback: plain text line (subfinder sometimes outputs bare hostnames)
            if line and "." in line:
                return {"host": line, "input": "", "source": []}
        return None

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ""  # subfinder results don't need AI filtering
