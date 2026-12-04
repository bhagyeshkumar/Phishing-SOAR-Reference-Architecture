# Azure Function API Contracts

All endpoints are defined in [`../function-app/function_app.py`](../function-app/function_app.py) with `HttpAuthLevel.FUNCTION` (`auth_level=func.AuthLevel.FUNCTION`), requiring a function key or platform authentication when hosted in Azure.

## Environment Configuration

| Variable | Required For | Description | Example |
|---|---|---|---|
| `THREAT_INTEL_BASE_URL` | `/api/enrich` | Base URL of JSON threat-intel REST API | `https://threat-intel.example/api/v1` |
| `THREAT_INTEL_API_KEY` | `/api/enrich` | Bearer token for `RestThreatIntelProvider` | `<YOUR_THREAT_INTEL_API_KEY>` |
| `TRUSTED_DOMAINS` | `/api/enrich` | Comma-separated org domains skipped unless abusable | `example.com,corp.example` |
| `FUNCTIONS_WORKER_RUNTIME` | Azure Functions | Python worker runtime | `python` |

---

## 1. `POST /api/triage`
Decodes a base64-encoded `.eml` email, scrubs PII, extracts URLs/domains/public IPs/attachments, and scores SMTP header authentication.

**Request**
```json
{
  "file_content": "<BASE64_ENCODED_EML>"
}
```

**Response (`200 OK`)**
```json
{
  "message_id": "msg-123@sender.example",
  "subject": "Urgent Account Notice",
  "date": "Thu, 03 Dec 2026 12:00:00 +0000",
  "sender_name": "Sender",
  "sender_email": "alert@sender.example",
  "recipients": [{"name": "User", "email": "user@corp.example"}],
  "redacted_body_text": "Please verify using [REDACTED_PHONE] at https://login.phish.example",
  "urls": ["https://login.phish.example"],
  "domains": ["login.phish.example"],
  "public_ips": ["93.184.216.34"],
  "attachments": [
    {
      "filename": "invoice.pdf",
      "content_type": "application/pdf",
      "size_bytes": 1024,
      "sha256": "0000000000000000000000000000000000000000000000000000000000000001"
    }
  ],
  "header_analysis": {
    "authentication": {"spf": "fail", "dkim": "fail", "dmarc": "fail"},
    "sender_domain": "sender.example",
    "reply_to_domain": "spoofed.example",
    "return_path_domain": "sender.example",
    "reply_to_mismatch": true,
    "return_path_mismatch": false,
    "risk_score": 85,
    "verdict": "high",
    "findings": ["DMARC failed", "SPF failed", "DKIM failed", "Reply-To domain differs from From domain"]
  }
}
```

**Error (`400 Bad Request`)**
```json
{
  "error": "<parse or JSON decoding error message>"
}
```

---

## 2. `POST /api/enrich`
Runs local Unicode homograph checks (`detect_suspicious_unicode_host`), filters configured `TRUSTED_DOMAINS` (preserving `abusable_hosting_domains`), and queries the configured `ThreatIntelProvider`.

**Request**
```json
{
  "domains": ["login.phish.example"],
  "urls": ["https://login.phish.example/auth"],
  "ips": ["93.184.216.34"],
  "sha256": []
}
```

**Response (`200 OK`)**
```json
{
  "overall_verdict": "malicious",
  "risk_score": 90,
  "malicious_count": 1,
  "suspicious_count": 0,
  "enriched_iocs": [
    {
      "indicator": "login.phish.example",
      "type": "domain",
      "verdict": "malicious",
      "risk_score": 90,
      "source": "rest_api",
      "details": ""
    }
  ]
}
```

**Error (`500 Internal Server Error`)** — e.g., missing `THREAT_INTEL_BASE_URL` or `THREAT_INTEL_API_KEY`:
```json
{
  "error": "Set THREAT_INTEL_BASE_URL and THREAT_INTEL_API_KEY in app settings."
}
```

---

## 3. `POST /api/score`
Combines component verdicts and scores using deterministic policy overrides and confidence-weighted fusion.

**Request**
```json
{
  "header": {"risk_score": 80},
  "threat_intel": {"verdict": "clean", "risk_score": 10, "malicious_count": 0},
  "llm_triage": {"verdict": "suspicious", "risk_score": 70, "confidence": 85},
  "sandbox": {"verdict": "unavailable", "risk_score": 0, "confidence": 0}
}
```

**Response (`200 OK`)**
```json
{
  "final_verdict": "suspicious",
  "final_score": 49,
  "decision_source": "confidence_weighted_fusion",
  "component_scores": {
    "header": 80,
    "threat_intel": 10,
    "llm_triage": 70,
    "sandbox": 0
  },
  "reasons": [
    "Elevated header risk score (80)",
    "Elevated llm_triage risk score (70)"
  ]
}
```
