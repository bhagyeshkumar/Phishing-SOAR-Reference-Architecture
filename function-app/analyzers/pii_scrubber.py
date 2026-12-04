"""Regex-based PII scrubber executed before sending text to external LLMs."""

import re
from typing import Dict, Pattern


DEFAULT_REDACTION_PATTERNS: Dict[str, Pattern[str]] = {
    "SSN": re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
    "PAYMENT_CARD": re.compile(r"\b(?:\d[ -]*?){13,16}\b"),
    "PHONE": re.compile(r"(?<!\w)\+?\d[\d\s().-]{8,16}\d(?!\w)"),
}


def scrub_pii(text: str, placeholder_prefix: str = "REDACTED") -> str:
    """Replace common PII patterns with tagged placeholders."""
    cleaned = text or ""
    for label, pattern in DEFAULT_REDACTION_PATTERNS.items():
        cleaned = pattern.sub(f"[{placeholder_prefix}_{label}]", cleaned)
    return cleaned
