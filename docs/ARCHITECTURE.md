# Reference Architecture & Design Patterns

This document explains the architectural boundaries, runtime flow, and security design patterns implemented in **Phishing SOAR Reference Architecture**.

---

## 1. Runtime Sequence Flow

```mermaid
sequenceDiagram
    participant Mailbox as Reported Mailbox
    participant Orch as Workflow Orchestrator
    participant Triage as POST /api/triage
    participant LLM as LLM Classifier
    participant Enrich as POST /api/enrich
    participant Sandbox as Sandbox Service
    participant Score as POST /api/score
    participant Analyst as SOC Analyst / EDR

    Mailbox->>Orch: New reported email (.eml)
    Orch->>Triage: Base64 .eml payload
    Triage-->>Orch: Scrubbed body, IOCs, header_analysis

    par Parallel Signal Collection
        Orch->>LLM: Subject + scrubbed body + headers
        LLM-->>Orch: llm_triage verdict, score, confidence
    and
        Orch->>Enrich: Domains, URLs, IPs, SHA-256 hashes
        Enrich-->>Orch: Unicode guard + threat-intel verdicts
    and
        Orch->>Sandbox: Attachment metadata / sample
        Sandbox-->>Orch: Detonation verdict, score, confidence
    end

    Orch->>Score: Component signals
    Score-->>Orch: Final verdict, score, decision_source, reasons
    Orch->>Analyst: Persist audit + EDR block / approval card
```

---

## 2. Core Design Patterns

### Pattern 1: Privacy Boundary Before LLM Inference
- **Implementation:** `function-app/analyzers/pii_scrubber.py` (`scrub_pii`)
- **Design Rationale:** User-reported phishing emails frequently contain legitimate sensitive data (forwarded HR threads, customer phone numbers, SSNs, or payment card numbers). Masking these patterns with deterministic placeholders (`[REDACTED_SSN]`, `[REDACTED_PAYMENT_CARD]`, `[REDACTED_PHONE]`) before calling an external or hosted LLM keeps sensitive text out of inference logs while preserving the surrounding social-engineering context needed for classification.

### Pattern 2: Deterministic Parsing & Link-Rewriter Unwrapping
- **Implementation:** `function-app/analyzers/email_parser.py` (`parse_eml_base64`, `unwrap_safelinks`)
- **Design Rationale:**
  - Secure email gateways rewrite links into wrapper URLs (such as `safelinks.protection.outlook.com/?url=...`). Checking reputation against the wrapper host yields a false "clean" result; `unwrap_safelinks` extracts and URL-decodes the true destination before domain extraction.
  - Public IP extraction checks `ipaddress.IPv4Address.is_global`, preventing RFC 1918 private addresses, loopback, link-local, or documentation IPs from polluting external threat-intel queries.

### Pattern 3: Defense-in-Depth Unicode Homograph Guard
- **Implementation:** `function-app/analyzers/unicode_guard.py` (`detect_suspicious_unicode_host`)
- **Design Rationale:** Attackers register lookalike domains using Cyrillic or Greek characters (e.g., Cyrillic `а` mixed with Latin characters) or obfuscate labels with zero-width/variation-selector codepoints. Even if an upstream threat-intel API has never seen the newly registered domain or is temporarily unreachable, `detect_suspicious_unicode_host` decodes Punycode (`xn--`) and flags mixed-script labels, invisible/control characters, or labels with `>= 3` distinct non-ASCII characters locally (`risk_score >= 90`, `source: "unicode_guard"`).

### Pattern 4: Trust-List Filtering with Abusable Cloud-Hosting Exceptions
- **Implementation:** `function-app/config.py` (`AppConfig`) and `function-app/providers/threat_intel_base.py` (`_is_trusted_domain`)
- **Design Rationale:** Naive domain allowlists create a dangerous blind spot when organizations trust `microsoft.com` or `windows.net` too broadly, or when shared hosting platforms are used for credential harvesting. `_is_trusted_domain` checks `abusable_hosting_domains` (`forms.office.com`, `onedrive.live.com`, `sharepoint.com`, `blob.core.windows.net`, `azurewebsites.net`) **before** `trusted_domains`, ensuring shared user-content surfaces are always evaluated.

### Pattern 5: Provider Abstraction (`ThreatIntelProvider`)
- **Implementation:** `function-app/providers/threat_intel_base.py`
- **Design Rationale:** `enrich_iocs` depends only on the abstract `ThreatIntelProvider` interface returning normalized `IntelVerdict` objects. Any vendor REST API (`RestThreatIntelProvider`) or offline fake provider (in unit tests) can be swapped without modifying enrichment orchestration or scoring logic.

### Pattern 6: Policy Overrides + Graceful Degradation in Risk Fusion
- **Implementation:** `function-app/analyzers/risk_aggregator.py` (`aggregate_risk`)
- **Design Rationale:** Weighted averaging alone can dilute a single confirmed malicious indicator (for example, a known-malicious SHA-256 hash paired with clean headers from a compromised sender). `aggregate_risk` evaluates high-confidence overrides first, and when falling back to weighted fusion, dynamically redistributes the `sandbox` weight proportionally if `sandbox.verdict == "unavailable"`.

### Pattern 7: Human-in-the-Loop Containment
- **Implementation:** `orchestration-templates/hunt-approval.template.json`
- **Design Rationale:** Automated IOC blocking (`ioc-containment.template.json`) can act immediately on confirmed malicious indicators, whereas multi-mailbox message deletion (`hunt-approval.template.json`) enforces an explicit analyst approval gate between discovery and remediation.
