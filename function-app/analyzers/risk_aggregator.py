"""Configurable multi-signal risk fusion and deterministic policy overrides."""

from typing import Any, Dict, List

from config import AppConfig


def _confidence_multiplier(confidence: float) -> float:
    if confidence >= 80:
        return 1.0
    if confidence >= 60:
        return 0.8
    if confidence >= 40:
        return 0.5
    return 0.3


def aggregate_risk(signals: Dict[str, Dict[str, Any]], config: AppConfig) -> Dict[str, Any]:
    """
    Combine normalized 0-100 component scores from headers, threat intel,
    LLM triage, and sandbox detonation using policy overrides + weighted fusion.
    """
    header = signals.get("header", {})
    intel = signals.get("threat_intel", {})
    llm = signals.get("llm_triage", {})
    sandbox = signals.get("sandbox", {})

    component_scores = {
        "header": int(round(float(header.get("risk_score", 0)))),
        "threat_intel": int(round(float(intel.get("risk_score", 0)))),
        "llm_triage": int(round(float(llm.get("risk_score", 0)))),
        "sandbox": int(round(float(sandbox.get("risk_score", 0)))),
    }

    reasons: List[str] = []

    # Policy override 1: confirmed malicious IOC from threat intel or Unicode policy.
    if intel.get("verdict") == "malicious" or int(intel.get("malicious_count", 0)) > 0:
        final_score = max(component_scores["threat_intel"], 85)
        return {
            "final_verdict": "malicious",
            "final_score": min(final_score, 100),
            "decision_source": "threat_intel_override",
            "component_scores": component_scores,
            "reasons": ["Malicious indicator confirmed by threat intelligence or Unicode guard"],
        }

    # Policy override 2: sandbox detonation and LLM triage agree on malicious intent.
    if sandbox.get("verdict") == "malicious" and llm.get("verdict") in {"malicious", "suspicious"}:
        return {
            "final_verdict": "malicious",
            "final_score": 90,
            "decision_source": "sandbox_llm_correlation",
            "component_scores": component_scores,
            "reasons": ["Sandbox detonation and LLM classification corroborate threat"],
        }

    weights = dict(config.signal_weights)
    sandbox_available = sandbox.get("verdict") != "unavailable"
    if not sandbox_available:
        # Proportionally redistribute unavailable sandbox weight across active signals.
        removed = weights.pop("sandbox", 0.0)
        active_total = sum(weights.values()) or 1.0
        weights = {k: v + removed * (v / active_total) for k, v in weights.items()}

    weighted_sum = (
        component_scores["header"] * weights.get("header", 0.0)
        + component_scores["threat_intel"] * weights.get("threat_intel", 0.0)
        + component_scores["llm_triage"]
        * weights.get("llm_triage", 0.0)
        * _confidence_multiplier(float(llm.get("confidence", 100)))
    )
    if sandbox_available:
        weighted_sum += (
            component_scores["sandbox"]
            * weights.get("sandbox", 0.0)
            * _confidence_multiplier(float(sandbox.get("confidence", 100)))
        )

    final_score = min(max(int(round(weighted_sum)), 0), 100)
    if final_score >= config.malicious_threshold:
        verdict = "malicious"
    elif final_score >= config.suspicious_threshold:
        verdict = "suspicious"
    else:
        verdict = "clean"

    for name, value in component_scores.items():
        if value >= 60:
            reasons.append(f"Elevated {name} risk score ({value})")
    if not reasons:
        reasons.append("Overall risk across evaluated signals is low")

    return {
        "final_verdict": verdict,
        "final_score": final_score,
        "decision_source": "confidence_weighted_fusion",
        "component_scores": component_scores,
        "reasons": reasons,
    }
