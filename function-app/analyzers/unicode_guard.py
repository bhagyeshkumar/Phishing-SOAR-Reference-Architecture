"""IDN homograph and obfuscated Unicode hostname detection."""

import unicodedata
from typing import Optional


def detect_suspicious_unicode_host(host: str) -> Optional[str]:
    """
    Flag host labels exhibiting mixed-script spoofing, invisible characters,
    or excessive non-ASCII codepoints (decoding Punycode labels first).
    """
    cleaned = (host or "").strip().lower().replace("\u3002", ".").replace("\uff0e", ".")
    for raw_label in cleaned.split("."):
        if not raw_label:
            continue

        label = raw_label
        if raw_label.startswith("xn--"):
            try:
                label = raw_label.encode("ascii").decode("idna")
            except UnicodeError:
                return "Invalid Punycode label"

        scripts = set()
        non_ascii_chars = set()

        for ch in label:
            cp = ord(ch)
            if unicodedata.category(ch) in {"Cc", "Cf", "Zs", "Zl", "Zp"} or 0xFE00 <= cp <= 0xFE0F:
                return "Invisible or control character in host label"

            if not ch.isascii():
                non_ascii_chars.add(ch)

            script = unicodedata.name(ch, "").split(" ", 1)[0]
            if script in {"LATIN", "CYRILLIC", "GREEK"}:
                scripts.add(script)

        if "LATIN" in scripts and scripts.intersection({"CYRILLIC", "GREEK"}):
            return "Mixed-script homograph characters in host label"

        if len(non_ascii_chars) >= 3:
            return "Excessive distinct non-ASCII characters in host label"

    return None
