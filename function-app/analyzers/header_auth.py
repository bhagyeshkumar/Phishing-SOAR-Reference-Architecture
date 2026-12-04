"""SMTP header authentication and alignment analyzer."""

from email.utils import parseaddr
import re
from typing import Any, Dict, List, Tuple


AUTH_STATUS_PATTERN = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b",
    re.IGNORECASE,
)


def _first_header(headers: List[Tuple[str, str]], name: str) -> str:
    target = name.lower()
    for key, value in headers:
        if key.lower() == target:
            return value
    return ""


def _domain_from_header(value: str) -> str:
    _, address = parseaddr(value or "")
    return address.split("@")[-1].lower() if "@" in address else ""


def evaluate_headers(headers: List[Tuple[str, str]], sender_email: str) -> Dict[str, Any]:
    """Inspect Authentication-Results and domain alignment to produce a 0-100 risk score."""
    sender_domain = sender_email.split("@")[-1].lower() if "@" in (sender_email or "") else ""
    reply_to_domain = _domain_from_header(_first_header(headers, "reply-to"))
    return_path_domain = _domain_from_header(_first_header(headers, "return-path"))

    auth_results = {"spf": "missing", "dkim": "missing", "dmarc": "missing"}
    for key, value in headers:
        if key.lower() == "authentication-results":
            for mech, status in AUTH_STATUS_PATTERN.findall(value):
                auth_results[mech.lower()] = status.lower()

    findings: List[str] = []
    score = 0

    penalties = {
        "dmarc_fail": 30,
        "spf_fail": 20,
        "dkim_fail": 20,
        "reply_to_mismatch": 15,
        "return_path_mismatch": 10,
        "missing_received": 10,
    }

    if auth_results["dmarc"] == "fail":
        score += penalties["dmarc_fail"]
        findings.append("DMARC failed")
    if auth_results["spf"] == "fail":
        score += penalties["spf_fail"]
        findings.append("SPF failed")
    if auth_results["dkim"] == "fail":
        score += penalties["dkim_fail"]
        findings.append("DKIM failed")

    reply_to_mismatch = bool(reply_to_domain and sender_domain and reply_to_domain != sender_domain)
    if reply_to_mismatch:
        score += penalties["reply_to_mismatch"]
        findings.append("Reply-To domain differs from From domain")

    return_path_mismatch = bool(
        return_path_domain and sender_domain and return_path_domain != sender_domain
    )
    if return_path_mismatch:
        score += penalties["return_path_mismatch"]
        findings.append("Return-Path domain differs from From domain")

    received_count = sum(1 for k, _ in headers if k.lower() == "received")
    if received_count == 0:
        score += penalties["missing_received"]
        findings.append("No Received headers present")

    if all(auth_results[m] == "pass" for m in ("spf", "dkim", "dmarc")) and not reply_to_mismatch:
        score = 0
        findings = []

    normalized_score = min(score, 100)
    if normalized_score >= 70:
        verdict = "high"
    elif normalized_score >= 30:
        verdict = "medium"
    elif normalized_score > 0:
        verdict = "low"
    else:
        verdict = "clean"

    return {
        "authentication": auth_results,
        "sender_domain": sender_domain,
        "reply_to_domain": reply_to_domain,
        "return_path_domain": return_path_domain,
        "reply_to_mismatch": reply_to_mismatch,
        "return_path_mismatch": return_path_mismatch,
        "risk_score": normalized_score,
        "verdict": verdict,
        "findings": findings,
    }
