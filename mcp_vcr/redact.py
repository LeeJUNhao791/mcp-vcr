"""Secret and host-path redaction + leak detection for MCP-VCR."""

from __future__ import annotations

import re
from typing import Any

# Host absolute user paths (Windows backslash/forward-slash & POSIX /Users/, /home/)
_HOST_PATH_PATTERNS = (
    re.compile(r"[A-Za-z]:\\Users\\[^\s\"'`<>|{}\[\],;]+", re.IGNORECASE),
    re.compile(r"[A-Za-z]:/Users/[^\s\"'`<>|{}\[\],;]+", re.IGNORECASE),
    re.compile(r"/Users/[^\s\"'`<>|{}\[\],;]+"),
    re.compile(r"/home/[^\s\"'`<>|{}\[\],;]+"),
)

# Secret token prefixes
_SECRET_PATTERNS = (
    re.compile(r"\bghp_[A-Za-z0-9_]{4,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{4,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{6,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{8,}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{8,}\b"),
)

REDACTED_PATH = "<REDACTED_PATH>"
REDACTED_SECRET = "<REDACTED_SECRET>"


def redact_text(text: str) -> tuple[str, int]:
    """Redact host absolute paths and secret prefixes in a string.

    Returns (redacted_text, replacement_count).
    """
    count = 0
    result = text
    for pattern in _HOST_PATH_PATTERNS:
        result, n = pattern.subn(REDACTED_PATH, result)
        count += n
    for pattern in _SECRET_PATTERNS:
        result, n = pattern.subn(REDACTED_SECRET, result)
        count += n
    return result, count


def redact_value(value: Any) -> tuple[Any, int]:
    """Recursively redact strings inside JSON-compatible Python values."""
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, list):
        total = 0
        out = []
        for item in value:
            redacted_item, n = redact_value(item)
            out.append(redacted_item)
            total += n
        return out, total
    if isinstance(value, dict):
        total = 0
        out_dict = {}
        for k, v in value.items():
            redacted_v, n = redact_value(v)
            out_dict[k] = redacted_v
            total += n
        return out_dict, total
    return value, 0


def detect_leaks(text: str) -> list[dict[str, str]]:
    """Detect any unredacted host paths or secret prefixes in text."""
    leaks: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for pattern in _HOST_PATH_PATTERNS:
        for match in pattern.finditer(text):
            val = match.group(0)
            key = ("host_path", val)
            if key not in seen:
                seen.add(key)
                leaks.append({"kind": "host_path", "sample": val[:120]})
    for pattern in _SECRET_PATTERNS:
        for match in pattern.finditer(text):
            val = match.group(0)
            key = ("secret_prefix", val[:12] + "...")
            if key not in seen:
                seen.add(key)
                leaks.append({"kind": "secret_prefix", "sample": val[:12] + "..."})
    return leaks
