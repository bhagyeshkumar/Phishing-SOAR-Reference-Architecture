"""Offline unit tests for the clean-room Phishing SOAR Reference Template."""

import base64
from email.message import EmailMessage
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from analyzers.email_parser import parse_eml_base64, unwrap_safelinks
from analyzers.header_auth import evaluate_headers
from analyzers.pii_scrubber import scrub_pii
from analyzers.risk_aggregator import aggregate_risk
from analyzers.unicode_guard import detect_suspicious_unicode_host
from config import AppConfig
from providers.threat_intel_base import IntelVerdict, ThreatIntelProvider, enrich_iocs


class FakeThreatIntelProvider(ThreatIntelProvider):
    def __init__(self, verdicts=None):
        self.verdicts = verdicts or {}

    def lookup(self, indicator: str, indicator_type: str) -> IntelVerdict:
        return self.verdicts.get(
            indicator,
            IntelVerdict(indicator, indicator_type, "clean", 5, "fake_provider"),
        )


class ReferencePipelineTests(unittest.TestCase):
    def setUp(self):
        self.config = AppConfig(trusted_domains=("corp.example",))

    def test_pii_scrubber_masks_sensitive_tokens(self):
        sample = "Call +1 (555) 123-4567 with SSN 123-45-6789 or card 4111-2222-3333-4444."
        scrubbed = scrub_pii(sample)
        self.assertIn("[REDACTED_SSN]", scrubbed)
        self.assertIn("[REDACTED_PAYMENT_CARD]", scrubbed)
        self.assertIn("[REDACTED_PHONE]", scrubbed)
        self.assertNotIn("123-45-6789", scrubbed)

    def test_safelinks_unwrapping(self):
        wrapped = (
            "https://eur01.safelinks.protection.outlook.com/"
            "?url=https%3A%2F%2Fphish.example%2Flogin&data=05"
        )
        self.assertEqual(unwrap_safelinks(wrapped), "https://phish.example/login")

    def test_email_parser_and_header_alignment(self):
        msg = EmailMessage()
        msg["From"] = "Alerts <alert@external-sender.example>"
        msg["To"] = "Analyst <analyst@corp.example>"
        msg["Reply-To"] = "attacker@spoofed.example"
        msg["Subject"] = "Urgent verification"
        msg["Message-ID"] = "<msg-123@external-sender.example>"
        msg["Authentication-Results"] = "mx.example; spf=fail; dkim=fail; dmarc=fail"
        msg.set_content("Visit https://phish.example/reset from 93.184.216.34 (internal 10.0.0.5)")

        encoded = base64.b64encode(msg.as_bytes()).decode("ascii")
        parsed = parse_eml_base64(encoded)
        self.assertEqual(parsed["message_id"], "msg-123@external-sender.example")
        self.assertIn("https://phish.example/reset", parsed["urls"])
        self.assertEqual(parsed["public_ips"], ["93.184.216.34"])

        header_eval = evaluate_headers(parsed["headers"], parsed["sender_email"])
        self.assertEqual(header_eval["verdict"], "high")
        self.assertTrue(header_eval["reply_to_mismatch"])

    def test_unicode_guard_catches_mixed_script_and_punycode(self):
        # Cyrillic 'а' (U+0430) mixed with Latin 'ypal'
        self.assertIsNotNone(detect_suspicious_unicode_host("\u0430ypal.example"))
        self.assertIsNone(detect_suspicious_unicode_host("login.corp.example"))

    def test_enrich_respects_trusted_domains_but_keeps_abusable_hosting(self):
        provider = FakeThreatIntelProvider(
            {"https://forms.office.com/r/fake": IntelVerdict("https://forms.office.com/r/fake", "url", "suspicious", 65, "fake")}
        )
        enriched = enrich_iocs(
            {
                "domains": ["mail.corp.example", "\u0430ypal.example"],
                "urls": ["https://forms.office.com/r/fake"],
            },
            provider,
            self.config,
        )
        indicators = [item["indicator"] for item in enriched["enriched_iocs"]]
        self.assertNotIn("mail.corp.example", indicators)
        self.assertIn("\u0430ypal.example", indicators)
        self.assertIn("https://forms.office.com/r/fake", indicators)
        self.assertEqual(enriched["overall_verdict"], "malicious")

    def test_risk_aggregator_override_and_unavailable_sandbox_redistribution(self):
        override_decision = aggregate_risk(
            {"threat_intel": {"verdict": "malicious", "risk_score": 82, "malicious_count": 1}},
            self.config,
        )
        self.assertEqual(override_decision["final_verdict"], "malicious")
        self.assertEqual(override_decision["decision_source"], "threat_intel_override")

        weighted_decision = aggregate_risk(
            {
                "header": {"risk_score": 80},
                "threat_intel": {"verdict": "clean", "risk_score": 10, "malicious_count": 0},
                "llm_triage": {"verdict": "suspicious", "risk_score": 70, "confidence": 85},
                "sandbox": {"verdict": "unavailable", "risk_score": 0, "confidence": 0},
            },
            self.config,
        )
        self.assertEqual(weighted_decision["decision_source"], "confidence_weighted_fusion")
        self.assertEqual(weighted_decision["final_verdict"], "suspicious")


if __name__ == "__main__":
    unittest.main()
