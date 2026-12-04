"""Abstract threat-intelligence provider and generic REST enrichment orchestrator."""

from abc import ABC, abstractmethod
from dataclasses import dataclass
import json
import os
from typing import Any, Dict, List
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlparse
from urllib.request import Request, urlopen

from analyzers.unicode_guard import detect_suspicious_unicode_host
from config import AppConfig


@dataclass(frozen=True)
class IntelVerdict:
    indicator: str
    indicator_type: str
    verdict: str  # "malicious" | "suspicious" | "clean" | "unknown"
    risk_score: int
    source: str
    details: str = ""


class ThreatIntelProvider(ABC):
    """Interface for vendor-agnostic IOC reputation lookups."""

    @abstractmethod
    def lookup(self, indicator: str, indicator_type: str) -> IntelVerdict:
        """Query an indicator (domain, ip, sha256, url) and return normalized reputation."""


class RestThreatIntelProvider(ThreatIntelProvider):
    """Reference HTTP adapter for any JSON-based threat-intelligence REST API."""

    def __init__(self, base_url: str, api_key: str, timeout_seconds: int = 15) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout_seconds = timeout_seconds

    def lookup(self, indicator: str, indicator_type: str) -> IntelVerdict:
        target = indicator
        if indicator_type == "domain":
            try:
                target = indicator.encode("idna").decode("ascii")
            except UnicodeError as exc:
                return IntelVerdict(indicator, indicator_type, "unknown", 0, "idna_error", str(exc))

        url = f"{self.base_url}/{quote(indicator_type)}/{quote(target, safe='')}"
        req = Request(
            url,
            headers={"Authorization": f"Bearer {self.api_key}", "Accept": "application/json"},
            method="GET",
        )
        try:
            with urlopen(req, timeout=self.timeout_seconds) as resp:
                data = json.loads(resp.read().decode("utf-8", errors="ignore") or "{}")
                score = int(data.get("risk_score", 0))
                verdict = str(data.get("verdict", "clean")).lower()
                return IntelVerdict(indicator, indicator_type, verdict, score, "rest_api")
        except (HTTPError, URLError, TimeoutError, ValueError) as exc:
            return IntelVerdict(indicator, indicator_type, "unknown", 0, "lookup_error", str(exc))


def _is_trusted_domain(host: str, config: AppConfig) -> bool:
    normalized = (host or "").strip().lower().rstrip(".")
    if not normalized:
        return False
    if any(normalized == d or normalized.endswith("." + d) for d in config.abusable_hosting_domains):
        return False
    return any(normalized == d or normalized.endswith("." + d) for d in config.trusted_domains)


def enrich_iocs(
    payload: Dict[str, List[str]],
    provider: ThreatIntelProvider,
    config: AppConfig,
) -> Dict[str, Any]:
    """Enrich domains, URLs, IPs, and hashes with local Unicode guard and trust filtering."""
    results: List[Dict[str, Any]] = []
    malicious_count = 0
    suspicious_count = 0
    max_score = 0

    for domain in payload.get("domains", []):
        if _is_trusted_domain(domain, config):
            continue
        unicode_flag = detect_suspicious_unicode_host(domain)
        intel = provider.lookup(domain, "domain")
        verdict = "malicious" if unicode_flag else intel.verdict
        score = max(intel.risk_score, 90) if unicode_flag else intel.risk_score
        source = "unicode_guard" if unicode_flag else intel.source

        if verdict == "malicious":
            malicious_count += 1
        elif verdict == "suspicious":
            suspicious_count += 1
        max_score = max(max_score, score)

        results.append(
            {
                "indicator": domain,
                "type": "domain",
                "verdict": verdict,
                "risk_score": score,
                "source": source,
                "details": unicode_flag or intel.details,
            }
        )

    for url in payload.get("urls", []):
        host = (urlparse(url).hostname or "").lower()
        if _is_trusted_domain(host, config):
            continue
        unicode_flag = detect_suspicious_unicode_host(host)
        intel = provider.lookup(url, "url")
        verdict = "malicious" if unicode_flag else intel.verdict
        score = max(intel.risk_score, 90) if unicode_flag else intel.risk_score
        source = "unicode_guard" if unicode_flag else intel.source

        if verdict == "malicious":
            malicious_count += 1
        elif verdict == "suspicious":
            suspicious_count += 1
        max_score = max(max_score, score)

        results.append(
            {
                "indicator": url,
                "type": "url",
                "verdict": verdict,
                "risk_score": score,
                "source": source,
                "details": unicode_flag or intel.details,
            }
        )

    for kind, items in (("ip", payload.get("ips", [])), ("sha256", payload.get("sha256", []))):
        for item in items:
            intel = provider.lookup(item, kind)
            if intel.verdict == "malicious":
                malicious_count += 1
            elif intel.verdict == "suspicious":
                suspicious_count += 1
            max_score = max(max_score, intel.risk_score)
            results.append(
                {
                    "indicator": item,
                    "type": kind,
                    "verdict": intel.verdict,
                    "risk_score": intel.risk_score,
                    "source": intel.source,
                    "details": intel.details,
                }
            )

    overall_verdict = (
        "malicious" if malicious_count > 0 else ("suspicious" if suspicious_count > 0 else "clean")
    )

    return {
        "overall_verdict": overall_verdict,
        "risk_score": max_score,
        "malicious_count": malicious_count,
        "suspicious_count": suspicious_count,
        "enriched_iocs": results,
    }


def build_default_provider() -> ThreatIntelProvider:
    base_url = os.getenv("THREAT_INTEL_BASE_URL", "").strip()
    api_key = os.getenv("THREAT_INTEL_API_KEY", "").strip()
    if not base_url or not api_key:
        raise ValueError("Set THREAT_INTEL_BASE_URL and THREAT_INTEL_API_KEY in app settings.")
    return RestThreatIntelProvider(base_url=base_url, api_key=api_key)
