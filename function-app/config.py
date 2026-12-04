"""Environment-driven configuration for the Phishing SOAR Reference Template."""

from dataclasses import dataclass, field
import os
from typing import Dict, Tuple


def _parse_csv_env(name: str, default: Tuple[str, ...]) -> Tuple[str, ...]:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    return tuple(item.strip().lower() for item in raw.split(",") if item.strip())


@dataclass(frozen=True)
class AppConfig:
    """Centralized, environment-configurable thresholds and signal weights."""

    trusted_domains: Tuple[str, ...] = field(
        default_factory=lambda: _parse_csv_env("TRUSTED_DOMAINS", ("example.com", "corp.example"))
    )
    # Generic cloud hosting surfaces where user-generated content can still host phishing.
    abusable_hosting_domains: Tuple[str, ...] = (
        "forms.office.com",
        "onedrive.live.com",
        "sharepoint.com",
        "blob.core.windows.net",
        "azurewebsites.net",
    )
    signal_weights: Dict[str, float] = field(
        default_factory=lambda: {
            "header": 0.15,
            "threat_intel": 0.25,
            "llm_triage": 0.25,
            "sandbox": 0.35,
        }
    )
    malicious_threshold: int = 75
    suspicious_threshold: int = 45
