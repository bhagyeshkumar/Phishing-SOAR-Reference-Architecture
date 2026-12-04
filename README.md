# Phishing SOAR Reference Architecture

A clean-room, vendor-agnostic **Security Orchestration, Automation, and Response (SOAR)** reference implementation for automated phishing email triage, threat-intelligence enrichment, multi-signal risk scoring, and human-in-the-loop containment—built with **Azure Functions (Python)** and **declarative serverless workflow blueprints**.

> **Clean-Room Portfolio Reference:** Every analyzer, scoring formula, provider interface, workflow template, and unit test in this repository is original, vendor-agnostic reference code with zero organization-specific logic, internal domains, or hardcoded secrets.

---

## Why This Architecture?

Security Operations Centers (SOCs) handling user-reported phishing face four recurring engineering problems:

1. **LLM Data Exposure:** Raw reported emails often contain employee phone numbers, SSNs, or payment card digits that should not be sent to external LLM endpoints unredacted.
2. **Evasive Link & Domain Techniques:** Attackers wrap malicious URLs behind link-rewriters, abuse legitimate cloud-hosting domains (`forms.office.com`, `sharepoint.com`, `blob.core.windows.net`), or register IDN homograph domains that slip past basic allowlists.
3. **Single-Detector Blind Spots:** Relying on SMTP headers, threat intel, an LLM, or a sandbox alone creates false positives and brittle failures whenever an upstream sandbox is unavailable.
4. **Unsafe Automated Remediation:** Bulk campaign deletion across user mailboxes requires deterministic gating and human approval before destructive actions run.

This reference architecture solves all four with modular, testable Python microservices and clear orchestration boundaries.

---

## End-to-End Architecture

```mermaid
flowchart TD
    A["Reported Email (.eml)"] --> B["POST /api/triage<br/>Decode RFC 5322 · Unwrap Safe Links · Scrub PII · Score Headers"]

    B --> C["LLM Classification<br/>(Receives Scrubbed Body + Header Signals Only)"]
    B --> D["POST /api/enrich<br/>Unicode Homograph Guard · Trust Filter · ThreatIntelProvider"]
    B --> E["Sandbox Detonation<br/>(Attachment Metadata & Hash Analysis)"]

    C --> F["POST /api/score<br/>Deterministic Policy Overrides + Confidence-Weighted Fusion"]
    D --> F
    E --> F

    F --> G{"Final Verdict"}
    G -- "Malicious (Override or >= 75)" --> H["IOC Containment Blueprint<br/>Filter Malicious IOCs -> Push to EDR"]
    G -- "Malicious Campaign" --> I["Hunt & Approval Blueprint<br/>Query Mailbox Telemetry -> Post Analyst Approval Card"]
    I -- "Approved" --> J["Soft-Delete Matched Emails"]
    G -- "Suspicious (45-74) / Clean (< 45)" --> K["Archive Case Audit & Notify Reporter"]
```

---

## Core Components

| Layer | Path | Responsibility |
|---|---|---|
| **HTTP Controller** | [`function-app/function_app.py`](function-app/function_app.py) | Thin Azure Functions Python v2 route handlers (`/api/triage`, `/api/enrich`, `/api/score`). |
| **Configuration** | [`function-app/config.py`](function-app/config.py) | Environment-driven `AppConfig` holding trusted domains, abusable hosting surfaces, signal weights, and verdict thresholds. |
| **Email & IOC Parser** | [`function-app/analyzers/email_parser.py`](function-app/analyzers/email_parser.py) | Base64 `.eml` decoding, Safe Links unwrapping, URL/domain extraction, global IPv4 filtering, and attachment SHA-256 hashing. |
| **PII Scrubber** | [`function-app/analyzers/pii_scrubber.py`](function-app/analyzers/pii_scrubber.py) | Regex masking for SSNs, payment cards, and phone numbers prior to LLM classification. |
| **Header Forensics** | [`function-app/analyzers/header_auth.py`](function-app/analyzers/header_auth.py) | Evaluates `Authentication-Results` (`SPF`, `DKIM`, `DMARC`), `Reply-To`/`Return-Path` alignment, and `Received` chain presence (`0–100`). |
| **Unicode Homograph Guard** | [`function-app/analyzers/unicode_guard.py`](function-app/analyzers/unicode_guard.py) | Decodes Punycode (`xn--`) and detects mixed-script spoofing (`Latin` + `Cyrillic`/`Greek`), invisible/control chars, and high non-ASCII density. |
| **Threat Intel Adapter** | [`function-app/providers/threat_intel_base.py`](function-app/providers/threat_intel_base.py) | Abstract `ThreatIntelProvider` interface, generic `RestThreatIntelProvider`, and trust-list/abusable-domain gating (`enrich_iocs`). |
| **Risk Fusion Engine** | [`function-app/analyzers/risk_aggregator.py`](function-app/analyzers/risk_aggregator.py) | Policy overrides + confidence-weighted fusion with proportional weight redistribution when sandboxes are unavailable. |
| **Workflow Blueprints** | [`orchestration-templates/`](orchestration-templates/README.md) | Declarative JSON blueprints for triage fan-out, campaign hunt + human approval, and EDR IOC containment. |

---

## Scoring & Decision Model Summary

`POST /api/score` evaluates deterministic overrides before falling back to confidence-weighted fusion:

1. **Override 1 — Confirmed Threat Intel / Unicode Guard (`threat_intel_override`):** If `threat_intel.verdict == "malicious"` or `malicious_count > 0`, immediately returns `malicious` with score `max(threat_intel_score, 85)`.
2. **Override 2 — Sandbox + LLM Corroboration (`sandbox_llm_correlation`):** If `sandbox.verdict == "malicious"` and `llm_triage.verdict` is `malicious` or `suspicious`, immediately returns `malicious` with score `90`.
3. **Weighted Fusion Fallback (`confidence_weighted_fusion`):**
   - Default weights (`AppConfig.signal_weights`): `header: 0.15` · `threat_intel: 0.25` · `llm_triage: 0.25` · `sandbox: 0.35`.
   - `llm_triage` and `sandbox` weights are scaled by confidence (`>=80: 1.0`, `>=60: 0.8`, `>=40: 0.5`, `<40: 0.3`).
   - If `sandbox.verdict == "unavailable"`, its `0.35` weight is redistributed proportionally across `header`, `threat_intel`, and `llm_triage`.
   - Thresholds: `>= 75` → `malicious`, `45–74` → `suspicious`, `< 45` → `clean`.

For full mathematical breakdowns and worked numerical examples, see [`docs/RISK_SCORING_MODEL.md`](docs/RISK_SCORING_MODEL.md).

---

## Repository Structure

```text
.
├── docs/
│   ├── API_CONTRACTS.md                        # HTTP endpoint payloads, error shapes & curl examples
│   ├── ARCHITECTURE.md                         # Deep-dive design patterns, sequence flow & trade-offs
│   └── RISK_SCORING_MODEL.md                   # Component formulas, overrides & worked examples
├── function-app/
│   ├── analyzers/
│   │   ├── __init__.py
│   │   ├── email_parser.py
│   │   ├── header_auth.py
│   │   ├── pii_scrubber.py
│   │   ├── risk_aggregator.py
│   │   └── unicode_guard.py
│   ├── providers/
│   │   ├── __init__.py
│   │   └── threat_intel_base.py
│   ├── tests/
│   │   └── test_reference_pipeline.py          # Standard-library offline unit test suite
│   ├── config.py
│   ├── function_app.py
│   ├── host.json
│   ├── local.settings.json.example
│   ├── README.md
│   └── requirements.txt
├── orchestration-templates/
│   ├── hunt-approval.template.json
│   ├── ioc-containment.template.json
│   ├── triage-orchestration.template.json
│   └── README.md
├── .gitignore
└── README.md
```

---

## Quickstart

### Run Offline Unit Tests (Zero Dependencies Required)

All analyzers, provider abstractions, and risk-fusion paths are tested using Python's standard library alone:

```powershell
cd function-app
python -m unittest discover -s tests -p "test_*.py" -v
```

### Run the Azure Function App Locally

1. Copy [`function-app/local.settings.json.example`](function-app/local.settings.json.example) to `function-app/local.settings.json`.
2. Configure `THREAT_INTEL_BASE_URL`, `THREAT_INTEL_API_KEY`, and `TRUSTED_DOMAINS`.
3. Install dependencies and launch with Azure Functions Core Tools:
   ```powershell
   cd function-app
   pip install -r requirements.txt
   func start
   ```

---

## Documentation Suite

- **[Architecture & Design Patterns](docs/ARCHITECTURE.md)** — Privacy boundaries, parallel fan-out, homograph defense, and sequence diagram.
- **[API Contracts](docs/API_CONTRACTS.md)** — Request/response JSON schemas, environment variables, and sample calls.
- **[Risk Scoring Model](docs/RISK_SCORING_MODEL.md)** — Header penalties, confidence multipliers, override precedence, and worked calculations.
- **[Function App Guide](function-app/README.md)** — Module layout, extending `ThreatIntelProvider`, and test coverage.
- **[Orchestration Blueprints](orchestration-templates/README.md)** — Serverless workflow templates for triage, campaign hunting, and EDR blocking.
