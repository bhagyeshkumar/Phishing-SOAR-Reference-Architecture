# Risk Scoring Model

Risk scoring in this reference architecture runs in two stages:

1. **Component Scoring:** Header forensics (`header_auth.py`) and threat-intel / Unicode enrichment (`threat_intel_base.py`, `unicode_guard.py`) produce normalized `0–100` scores alongside external LLM and sandbox signals.
2. **Risk Fusion (`risk_aggregator.py`):** Evaluates high-confidence overrides first, then falls back to confidence-weighted fusion.

---

## 1. Header Authentication Score (`analyzers/header_auth.py`)

`evaluate_headers` inspects `Authentication-Results` (`spf`, `dkim`, `dmarc`), `Reply-To`, `Return-Path`, and `Received` headers:

| Signal | Penalty |
|---|---:|
| `dmarc=fail` | +30 |
| `spf=fail` | +20 |
| `dkim=fail` | +20 |
| `Reply-To` domain differs from `From` domain | +15 |
| `Return-Path` domain differs from `From` domain | +10 |
| Missing `Received` headers | +10 |

- **All-Pass Reset:** If `spf`, `dkim`, and `dmarc` all equal `pass` and `Reply-To` aligns, the header score resets to `0` (`clean`).
- **Cap & Verdicts:** Score is capped at `100`: `>= 70` → `high`, `30–69` → `medium`, `1–29` → `low`, `0` → `clean`.

---

## 2. Threat Intelligence & Unicode Guard (`providers/threat_intel_base.py`)

For each non-trusted domain, URL, IP, and SHA-256 hash:
- If `detect_suspicious_unicode_host` triggers on a domain or URL host, the indicator verdict is forced to `malicious` with `risk_score = max(intel.risk_score, 90)` and `source = "unicode_guard"`.
- The bundle's `overall_verdict` is `malicious` if `malicious_count > 0`, `suspicious` if `suspicious_count > 0`, else `clean`, with `risk_score` equal to the highest indicator score observed.

---

## 3. Final Decision Fusion (`analyzers/risk_aggregator.py`)

### Stage A: Deterministic Policy Overrides

| Precedence | Condition | Resulting Score | Verdict | `decision_source` |
|---:|---|---:|---|---|
| 1 | `threat_intel.verdict == "malicious"` or `malicious_count > 0` | `min(max(intel_score, 85), 100)` | `malicious` | `threat_intel_override` |
| 2 | `sandbox.verdict == "malicious"` and `llm_triage.verdict` in `{"malicious", "suspicious"}` | `90` | `malicious` | `sandbox_llm_correlation` |

### Stage B: Confidence-Weighted Fusion

When no override triggers, `aggregate_risk` applies `AppConfig.signal_weights`:

| Signal | Base Weight (Sandbox Available) | Redistributed Weight (Sandbox `unavailable`) | Confidence Scaling Applied? |
|---|---:|---:|---|
| `header` | `0.15` | `0.2308` | No |
| `threat_intel` | `0.25` | `0.3846` | No |
| `llm_triage` | `0.25` | `0.3846` | Yes |
| `sandbox` | `0.35` | `0.0000` (excluded) | Yes |

Confidence multiplier for `llm_triage` and `sandbox`:

| Confidence | Multiplier |
|---|---:|
| `>= 80` | `1.0` |
| `60–79` | `0.8` |
| `40–59` | `0.5` |
| `< 40` | `0.3` |

Final verdict thresholds (`AppConfig`):
- `>= 75` → `malicious`
- `45–74` → `suspicious`
- `< 45` → `clean`

### Worked Example (Sandbox Unavailable)

Given:
- `header.risk_score = 80`
- `threat_intel`: `verdict = "clean"`, `risk_score = 10`, `malicious_count = 0`
- `llm_triage`: `verdict = "suspicious"`, `risk_score = 70`, `confidence = 85` (multiplier `1.0`)
- `sandbox`: `verdict = "unavailable"`

Active weights sum to `0.15 + 0.25 + 0.25 = 0.65`, so each active weight is scaled by `1 / 0.65`:
- `header`: `80 * (0.15 / 0.65) = 18.46`
- `threat_intel`: `10 * (0.25 / 0.65) = 3.85`
- `llm_triage`: `70 * (0.25 / 0.65) * 1.0 = 26.92`

Total = `round(18.46 + 3.85 + 26.92) = 49` → **`suspicious`** (`decision_source: "confidence_weighted_fusion"`).
