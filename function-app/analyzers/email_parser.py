"""Standard RFC 5322 email parsing and artifact extraction utilities."""

import base64
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, parseaddr
import hashlib
import ipaddress
import re
from typing import Any, Dict, List, Tuple
from urllib.parse import parse_qs, unquote, urlparse


URL_PATTERN = re.compile(r"https?://[^\s\"'<>\\]+", re.IGNORECASE)
IPV4_PATTERN = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
TRAILING_PUNCTUATION = ".,;:!?)]}'\""


def unwrap_safelinks(url: str) -> str:
    """Extract the destination URL when wrapped by a link-rewriting proxy."""
    normalized = (url or "").replace("&amp;", "&").strip()
    parsed = urlparse(normalized)
    if parsed.hostname and "safelinks.protection.outlook.com" in parsed.hostname.lower():
        target = parse_qs(parsed.query).get("url", [])
        if target:
            return unquote(target[0])
    return normalized


def _collect_body_text(msg: EmailMessage) -> str:
    parts: List[str] = []
    for part in msg.walk() if msg.is_multipart() else [msg]:
        if part.get_content_type() not in {"text/plain", "text/html"}:
            continue
        payload = part.get_payload(decode=True)
        if isinstance(payload, bytes):
            parts.append(payload.decode("utf-8", errors="ignore"))
        elif payload is not None:
            parts.append(str(payload))
    return "\n".join(parts)


def _extract_public_ips(text: str) -> List[str]:
    public_ips = set()
    for candidate in IPV4_PATTERN.findall(text):
        try:
            addr = ipaddress.IPv4Address(candidate)
        except ValueError:
            continue
        if addr.is_global:
            public_ips.add(candidate)
    return sorted(public_ips)


def _extract_attachments(msg: EmailMessage) -> List[Dict[str, Any]]:
    results: List[Dict[str, Any]] = []
    for part in msg.iter_attachments():
        raw = part.get_payload(decode=True) or b""
        digest = hashlib.sha256(raw).hexdigest() if raw else ""
        results.append(
            {
                "filename": part.get_filename() or "unknown",
                "content_type": part.get_content_type(),
                "size_bytes": len(raw),
                "sha256": digest,
            }
        )
    return results


def _normalize_whitespace(text: str) -> str:
    return re.sub(r"\s+", " ", text or "").strip()


def _parse_headers(msg: EmailMessage) -> List[Tuple[str, str]]:
    return [(k.lower(), str(v)) for k, v in msg.raw_items()]


def parse_eml_base64(encoded_eml: str) -> Dict[str, Any]:
    """Decode a base64 .eml payload into structured metadata, IOCs, and headers."""
    padded = (encoded_eml or "").strip()
    padded += "=" * (-len(padded) % 4)
    msg = BytesParser(policy=policy.default).parsebytes(base64.b64decode(padded))

    sender_name, sender_email = parseaddr(msg.get("from", ""))
    recipients = [
        {"name": name.strip(), "email": addr.strip().lower()}
        for name, addr in getaddresses(msg.get_all("to", []))
        if addr
    ]

    raw_body = _collect_body_text(msg)
    urls = sorted(
        {
            unwrap_safelinks(match.rstrip(TRAILING_PUNCTUATION))
            for match in URL_PATTERN.findall(raw_body)
        }
    )
    domains = sorted(
        {
            (urlparse(u).hostname or "").lower().removeprefix("www.")
            for u in urls
            if urlparse(u).hostname
        }
    )

    return {
        "message_id": (msg.get("Message-ID") or "").strip().strip("<>"),
        "subject": msg.get("subject", ""),
        "date": msg.get("date", ""),
        "sender_name": sender_name.strip(),
        "sender_email": sender_email.strip().lower(),
        "recipients": recipients,
        "body_text": _normalize_whitespace(raw_body),
        "urls": urls,
        "domains": domains,
        "public_ips": _extract_public_ips(raw_body),
        "attachments": _extract_attachments(msg),
        "headers": _parse_headers(msg),
    }
