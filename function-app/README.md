# Function App Reference Implementation

Thin **Azure Functions Python v2** service layer (`function_app.py`) delegating domain logic to modular analyzers and pluggable threat-intel providers.

## Module Breakdown

- `function_app.py`: HTTP routes (`/api/triage`, `/api/enrich`, `/api/score`) using `HttpAuthLevel.FUNCTION`.
- `config.py`: `AppConfig` dataclass for `TRUSTED_DOMAINS`, `abusable_hosting_domains`, `signal_weights`, and verdict thresholds.
- `analyzers/`:
  - `email_parser.py`: RFC 5322 `.eml` parsing, Safe Links unwrapping, URL/domain extraction, global IPv4 filtering, and attachment SHA-256 hashing.
  - `pii_scrubber.py`: Regex redaction for SSNs, payment cards, and phone numbers prior to LLM calls.
  - `header_auth.py`: `SPF`/`DKIM`/`DMARC`, `Reply-To`/`Return-Path` alignment, and `Received` chain scoring.
  - `unicode_guard.py`: Punycode decoding + mixed-script, invisible/control-char, and non-ASCII density detection.
  - `risk_aggregator.py`: Deterministic overrides + confidence-weighted fusion with sandbox-unavailable redistribution.
- `providers/`:
  - `threat_intel_base.py`: Abstract `ThreatIntelProvider` interface, `RestThreatIntelProvider`, and `enrich_iocs` orchestrator.

## Extending with a Custom Threat-Intel Vendor

Subclass `ThreatIntelProvider` in `providers/` and implement `lookup(indicator, indicator_type) -> IntelVerdict`, then wire it in `build_default_provider()` without changing any analyzer or scoring code.

## Running Tests

```powershell
python -m unittest discover -s tests -p "test_*.py" -v
```
