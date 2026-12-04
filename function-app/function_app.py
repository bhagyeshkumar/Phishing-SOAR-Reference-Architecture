"""Azure Functions Python v2 HTTP controller for the Phishing SOAR Reference Template."""

import json
import os
import sys

import azure.functions as func

APP_ROOT = os.path.dirname(os.path.abspath(__file__))
if APP_ROOT not in sys.path:
    sys.path.insert(0, APP_ROOT)

from analyzers.email_parser import parse_eml_base64
from analyzers.header_auth import evaluate_headers
from analyzers.pii_scrubber import scrub_pii
from analyzers.risk_aggregator import aggregate_risk
from config import AppConfig
from providers.threat_intel_base import build_default_provider, enrich_iocs


app = func.FunctionApp(http_auth_level=func.AuthLevel.FUNCTION)
CONFIG = AppConfig()


@app.route(route="triage", methods=["POST"])
def triage_email(req: func.HttpRequest) -> func.HttpResponse:
    """Parse base64 .eml content, scrub PII, extract IOCs, and score SMTP headers."""
    try:
        body = req.get_json()
        parsed = parse_eml_base64(body.get("file_content", ""))
        header_report = evaluate_headers(parsed.pop("headers"), parsed.get("sender_email", ""))
        parsed["redacted_body_text"] = scrub_pii(parsed.pop("body_text"))
        parsed["header_analysis"] = header_report
        return func.HttpResponse(json.dumps(parsed), mimetype="application/json", status_code=200)
    except Exception as exc:
        return func.HttpResponse(json.dumps({"error": str(exc)}), mimetype="application/json", status_code=400)


@app.route(route="enrich", methods=["POST"])
def enrich_indicators(req: func.HttpRequest) -> func.HttpResponse:
    """Enrich extracted IOCs via configured ThreatIntelProvider and Unicode guard."""
    try:
        body = req.get_json()
        provider = build_default_provider()
        report = enrich_iocs(body, provider, CONFIG)
        return func.HttpResponse(json.dumps(report), mimetype="application/json", status_code=200)
    except Exception as exc:
        return func.HttpResponse(json.dumps({"error": str(exc)}), mimetype="application/json", status_code=500)


@app.route(route="score", methods=["POST"])
def score_decision(req: func.HttpRequest) -> func.HttpResponse:
    """Fuse multi-signal verdicts and scores into a final triage decision."""
    try:
        body = req.get_json()
        decision = aggregate_risk(body, CONFIG)
        return func.HttpResponse(json.dumps(decision), mimetype="application/json", status_code=200)
    except Exception as exc:
        return func.HttpResponse(json.dumps({"error": str(exc)}), mimetype="application/json", status_code=400)
