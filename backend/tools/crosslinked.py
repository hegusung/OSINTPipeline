"""CrossLinked tool — LinkedIn name scraping + dominant email pattern detection."""

from __future__ import annotations

import asyncio
import csv
import io
import re
import time
from collections import Counter
from pathlib import Path
from typing import Any, Optional

from tools.base import BaseTool, DataType, StreamCallback, ToolCategory, ToolResult, make_result

# All candidate formats with their template keys
EMAIL_FORMATS: list[tuple[str, str]] = [
    ("{first}.{last}@{domain}",   "first.last"),
    ("{first}{last}@{domain}",    "firstlast"),
    ("{first0}{last}@{domain}",   "flast"),
    ("{first}@{domain}",          "first"),
    ("{last}.{first}@{domain}",   "last.first"),
    ("{last}{first0}@{domain}",   "lastf"),
]


def _company_name(target: str) -> str:
    parts = target.lower().split(".")
    return parts[0].capitalize() if parts else target.capitalize()


def _apply_format(fmt: str, first: str, last: str, domain: str) -> str:
    return fmt.format(
        first=first.lower(),
        last=last.lower(),
        first0=first[0].lower() if first else "",
        domain=domain,
    )


def _detect_dominant_pattern(known_emails: list[str], domain: str) -> str | None:
    """
    Given a list of confirmed emails for a domain, detect which format
    is most commonly used and return the winning format template.
    """
    scores: Counter[str] = Counter()

    for email in known_emails:
        local = email.split("@")[0].lower()
        # Try to match each format against the local part
        # We need a name to test — use placeholder heuristics
        # Strategy: check if local matches structural hints
        if re.match(r"^[a-z]+\.[a-z]+$", local):
            scores["first.last"] += 1
        elif re.match(r"^[a-z]{1}[a-z]+$", local) and len(local) <= 6:
            scores["flast"] += 1
        elif re.match(r"^[a-z]+[a-z]+$", local) and len(local) > 6:
            scores["firstlast"] += 1
        elif re.match(r"^[a-z]+$", local) and len(local) <= 10:
            scores["first"] += 1
        elif re.match(r"^[a-z]+\.[a-z]$", local):
            scores["lastf"] += 1
        elif re.match(r"^[a-z]+[a-z]{1}$", local):
            scores["lastf"] += 1

    if not scores:
        return None

    winner = scores.most_common(1)[0][0]
    # Map back to format string
    fmt_map = {label: fmt for fmt, label in EMAIL_FORMATS}
    return fmt_map.get(winner)


def _collect_known_emails(context: dict[str, Any], domain: str) -> list[str]:
    """Collect confirmed emails from hunter_io and theharvester context."""
    emails: list[str] = []
    domain_lower = domain.lower()

    for tool_name in ("hunter_io", "theharvester"):
        tool_results = context.get(tool_name, [])
        for item in tool_results:
            email = item.get("email", item.get("value", ""))
            if email and "@" in email and domain_lower in email.lower():
                emails.append(email.lower())

    return list(set(emails))


def _generate_emails(
    first: str, last: str, domain: str, format_template: str | None
) -> list[dict[str, Any]]:
    """
    Generate email(s) for a name.
    - If format_template is set: generate only that format (dominant pattern)
    - Otherwise: generate all formats
    """
    first = first.lower().strip()
    last = last.lower().strip()
    if not first or not last:
        return []

    if not domain:
        return []

    if format_template:
        email = _apply_format(format_template, first, last, domain)
        label = next((lbl for fmt, lbl in EMAIL_FORMATS if fmt == format_template), "custom")
        return [make_result(
            "credential",
            email,
            source="crosslinked",
            name=f"{first.capitalize()} {last.capitalize()}",
            email=email,
            format=label,
            pattern_confidence="dominant",
        )]
    else:
        results = []
        for fmt, label in EMAIL_FORMATS:
            email = _apply_format(fmt, first, last, domain)
            results.append(make_result(
                "credential",
                email,
                source="crosslinked",
                name=f"{first.capitalize()} {last.capitalize()}",
                email=email,
                format=label,
                pattern_confidence="speculative",
            ))
        return results


def _parse_names_from_csv(csv_text: str) -> list[tuple[str, str]]:
    """Parse CrossLinked CSV and return list of (first, last) tuples."""
    names: list[tuple[str, str]] = []
    reader = csv.DictReader(io.StringIO(csv_text))
    for row in reader:
        name = row.get("name", row.get("Name", "")).strip()
        if not name:
            continue
        parts = name.split()
        if len(parts) >= 2:
            names.append((parts[0], parts[-1]))
    return names


class CrossLinkedTool(BaseTool):
    name: str = "crosslinked"
    description: str = (
        "LinkedIn employee name scraping with dominant email pattern detection"
    )
    category: ToolCategory = ToolCategory.SOCIAL
    requires_ai_filter: bool = False
    input_types: list[DataType] = [DataType.EMAIL, DataType.PERSON]
    output_types: list[DataType] = [DataType.CREDENTIAL]
    phase: int = 2
    display_columns: list[str] = ['name', 'email', 'format', 'pattern_confidence']

    async def run(
        self,
        target: str,
        context: dict[str, Any],
        on_result: Optional[StreamCallback] = None,
    ) -> ToolResult:
        start = time.monotonic()
        items: list[dict[str, Any]] = []

        scan_id = str(int(start * 1000))
        company = _company_name(target)
        output_path = f"/tmp/crosslinked_{scan_id}.csv"

        # --- Step 1: detect dominant email pattern from context ---
        known_emails = _collect_known_emails(context, target)
        dominant_fmt = _detect_dominant_pattern(known_emails, target)

        if dominant_fmt and len(known_emails) >= 3:
            label = next((lbl for fmt, lbl in EMAIL_FORMATS if fmt == dominant_fmt), dominant_fmt)
            meta_item = make_result(
                "exposure",
                f"crosslinked-pattern:{target}:{label}",
                source=self.name,
                display=False,
                kind="pattern_detected",
                pattern=label,
                template=dominant_fmt,
                based_on=len(known_emails),
                note=f"Dominant pattern '{label}' detected from {len(known_emails)} known email(s)",
            )
            items.append(meta_item)
            if on_result:
                await on_result(meta_item)
        else:
            dominant_fmt = None

        # --- Step 2: run crosslinked binary ---
        cmd = [
            "crosslinked",
            "-f", f"{{first}}.{{last}}@{target}",  # crosslinked format (overridden later)
            company,
            "--output", output_path,
        ]

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except FileNotFoundError:
            return ToolResult(
                tool=self.name,
                error="crosslinked binary not found",
                items=items,
                duration_s=time.monotonic() - start,
            )
        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=f"crosslinked launch failed: {exc}",
                items=items,
                duration_s=time.monotonic() - start,
            )

        stderr_text = ""
        try:
            _, stderr_bytes = await proc.communicate()
            await proc.wait()
            stderr_text = stderr_bytes.decode("utf-8", errors="replace")
        except Exception as exc:
            return ToolResult(
                tool=self.name,
                error=f"crosslinked execution error: {exc}",
                items=items,
                duration_s=time.monotonic() - start,
            )

        # --- Step 3: parse names and apply dominant (or all) format(s) ---
        output_file = Path(output_path)
        if output_file.exists():
            try:
                csv_text = output_file.read_text(encoding="utf-8", errors="replace")
                names = _parse_names_from_csv(csv_text)

                seen_emails: set[str] = set()
                for first, last in names:
                    generated = _generate_emails(first, last, target, dominant_fmt)
                    for item in generated:
                        if item["email"] not in seen_emails:
                            seen_emails.add(item["email"])
                            items.append(item)
                            if on_result:
                                await on_result(item)

            except Exception as exc:
                return ToolResult(
                    tool=self.name,
                    error=f"Failed to parse crosslinked output: {exc}",
                    items=items,
                    duration_s=time.monotonic() - start,
                )

        error = None
        if (proc.returncode or 0) != 0 and not [i for i in items if i.get("_display", True)]:
            error = f"crosslinked exited with code {proc.returncode}: {stderr_text[:300]}"
        elif (proc.returncode or 0) != 0:
            error = f"crosslinked exited with code {proc.returncode} but produced partial results"

        return ToolResult(
            tool=self.name,
            items=items,
            error=error,
            duration_s=time.monotonic() - start,
            raw_stderr=stderr_text,
        )

    async def parse_output(self, raw: str) -> list[dict[str, Any]]:
        names = _parse_names_from_csv(raw)
        results = []
        for first, last in names:
            results.extend(_generate_emails(first, last, "", None))
        return results

    def ai_filter_prompt(self, results: list[dict[str, Any]]) -> str:
        return ""
