"""WHOIS tool — domain registration lookup (passive)."""

from __future__ import annotations

import asyncio
import re
import time
from typing import Any, Optional

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult


class WhoisTool(BaseTool):
    supports_lambda: bool = False
    name: str = "whois"
    description: str = "WHOIS domain registration lookup"
    category: ToolCategory = ToolCategory.PASSIVE_RECON
    requires_ai_filter: bool = False
    input_types: list[DataType] = [DataType.DOMAIN, DataType.IP, DataType.ASN]
    output_types: list[DataType] = [DataType.WHOIS]
    phase: int = 4
    display_columns: list[str] = ['registrar', 'org', 'creation_date', 'expiration_date', 'name_servers', 'emails']

    async def _whois_lookup(self, query: str) -> tuple[str | None, str | None]:
        """Run whois on a single target with retry/backoff.

        Returns (raw_output, error_code) where error_code is one of:
        - None
        - "binary_not_found"
        - "timeout"
        - "lookup_failed"
        """
        attempts = 3
        delays = [2, 5]

        for attempt in range(attempts):
            try:
                proc = await asyncio.create_subprocess_exec(
                    "whois", query,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
                stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=30)
                if (proc.returncode or 0) != 0 and not stdout:
                    if attempt < attempts - 1:
                        await asyncio.sleep(delays[min(attempt, len(delays) - 1)])
                        continue
                    return None, "lookup_failed"
                return stdout.decode("utf-8", errors="replace"), None
            except FileNotFoundError:
                return None, "binary_not_found"
            except asyncio.TimeoutError:
                if attempt < attempts - 1:
                    await asyncio.sleep(delays[min(attempt, len(delays) - 1)])
                    continue
                return None, "timeout"
            except Exception:
                if attempt < attempts - 1:
                    await asyncio.sleep(delays[min(attempt, len(delays) - 1)])
                    continue
                return None, "lookup_failed"

        return None, "lookup_failed"

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()
        items: list[dict[str, Any]] = []

        # Collect unique targets: base target + IPs and domains from context
        targets: list[str] = [target]
        seen: set[str] = {target}

        for tool_items in context.values():
            if not isinstance(tool_items, list): continue
            for item in tool_items:
                t = item.get("_type", "")
                if t == "ip":
                    val = item.get("ip") or item.get("value") or ""
                elif t == "domain":
                    val = item.get("domain") or item.get("host") or item.get("value") or ""
                elif t == "asn":
                    val = item.get("asn") or item.get("value") or ""
                else:
                    continue
                val = val.strip()
                if val and val not in seen:
                    seen.add(val)
                    targets.append(val)

        # Deduplicate IPs by /24 subnet to avoid flooding WHOIS servers
        # (e.g. 4 IPs in the same /24 → only query once)
        import ipaddress
        seen_subnets: set[str] = set()
        deduped: list[str] = []
        for t in targets:
            try:
                ip = ipaddress.ip_address(t)
                if isinstance(ip, ipaddress.IPv4Address):
                    subnet = str(ipaddress.ip_network(f"{t}/24", strict=False))
                    if subnet in seen_subnets:
                        continue
                    seen_subnets.add(subnet)
            except ValueError:
                pass  # not an IP — always include
            deduped.append(t)

        errors: list[str] = []
        binary_missing = False
        for q in deduped:
            raw, err = await self._whois_lookup(q)
            if err == "binary_not_found":
                binary_missing = True
                break
            if err == "timeout":
                errors.append(f"whois timeout for {q}")
                continue
            if err == "lookup_failed":
                errors.append(f"whois lookup failed for {q}")
                continue
            if raw is None:
                continue
            parsed = self._parse_whois(raw, q)
            # Only emit if we got meaningful data
            if (
                parsed.get("org")
                or parsed.get("registrar")
                or parsed.get("creation_date")
                or parsed.get("asn_name")
                or parsed.get("netname")
            ):
                items.append(parsed)
                if on_result:
                    await on_result(parsed)

        if binary_missing:
            return ToolResult(
                tool=self.name,
                error="whois binary not found",
                duration_s=time.monotonic() - start,
            )

        return ToolResult(
            tool=self.name,
            items=items,
            error='; '.join(errors) if errors else None,
            duration_s=time.monotonic() - start,
        )

    def _parse_whois(self, raw: str, domain: str = "") -> dict[str, Any]:
        """Extract key fields from whois output using regex.

        `domain` may actually be a domain, IP, or ASN query string.
        """

        def _find(patterns: list[str]) -> str:
            for pat in patterns:
                m = re.search(pat, raw, re.IGNORECASE | re.MULTILINE)
                if m:
                    return m.group(1).strip()
            return ""

        def _find_all(patterns: list[str]) -> list[str]:
            results: list[str] = []
            for pat in patterns:
                for m in re.finditer(pat, raw, re.IGNORECASE | re.MULTILINE):
                    val = m.group(1).strip()
                    if val and val not in results:
                        results.append(val)
            return results

        registrar = _find([
            r"Registrar:\s*(.+)",
            r"registrar:\s*(.+)",
            r"Registrar Name:\s*(.+)",
        ])
        creation_date = _find([
            r"Creation Date:\s*(.+)",
            r"created:\s*(.+)",
            r"Registered on:\s*(.+)",
            r"Domain Registration Date:\s*(.+)",
            r"RegDate:\s*(.+)",
        ])
        expiration_date = _find([
            r"Registry Expiry Date:\s*(.+)",
            r"Expiration Date:\s*(.+)",
            r"expires:\s*(.+)",
            r"Registrar Registration Expiration Date:\s*(.+)",
        ])
        name_servers = _find_all([
            r"Name Server:\s*(.+)",
            r"nserver:\s*(.+)",
            r"Nameservers:\s*(.+)",
        ])
        emails = _find_all([
            r"([a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,})",
        ])
        org = _find([
            r"Registrant Organization:\s*(.+)",
            r"OrgName:\s*(.+)",
            r"org-name:\s*(.+)",
            r"org:\s*(.+)",
            r"Organisation:\s*(.+)",
            r"Registrant:\s*(.+)",
            r"descr:\s*(.+)",
        ])
        asn_name = _find([
            r"ASName:\s*(.+)",
            r"as-name:\s*(.+)",
        ])
        netname = _find([
            r"NetName:\s*(.+)",
            r"netname:\s*(.+)",
        ])
        prefixes = _find_all([
            r"Route:\s*(.+)",
            r"route6:\s*(.+)",
            r"CIDR:\s*(.+)",
            r"inetnum:\s*(.+)",
            r"inet6num:\s*(.+)",
        ])

        # Tag original query kind for downstream use
        import re as _re
        is_asn = bool(_re.match(r'^AS\d+$', domain.strip(), _re.IGNORECASE))
        is_ip = bool(_re.match(r'^\d{1,3}(\.\d{1,3}){3}$|^[0-9a-fA-F:]+:[0-9a-fA-F:]+$', domain))
        item: dict[str, Any] = {
            "_type": "whois",
            "value": domain,
            "registrar": registrar,
            "org": org,
            "asn_name": asn_name,
            "netname": netname,
            "prefixes": ", ".join(prefixes[:12]),
            "creation_date": creation_date[:10] if creation_date else "",
            "expiration_date": expiration_date[:10] if expiration_date else "",
            "name_servers": ", ".join(name_servers[:4]),
            "emails": ", ".join(emails[:3]),
        }
        if is_asn:
            item["asn"] = domain.upper()
        elif is_ip:
            item["ip"] = domain
        else:
            item["domain"] = domain
        return item

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        return [self._parse_whois(raw)]  # domain unknown in this context
