"""Shared prompt templates for AI filtering."""

from __future__ import annotations

SYSTEM_PROMPT = """You are a senior security analyst and penetration tester.
You review automated OSINT and vulnerability scan results to identify false positives.
You respond ONLY with valid JSON, never with prose or markdown.
"""

JSON_FORMAT_REMINDER = """
IMPORTANT: Respond with ONLY valid JSON. No markdown, no code blocks, no explanation outside the JSON.
Your response must start with '{' and end with '}'.
"""
