"""URL extraction and suspicious-URL analysis."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlparse


# ── regex for URLs ──────────────────────────────────────────────
_URL_RE = re.compile(
    r"https?://[^\s<>\"')\]]+",
    re.IGNORECASE,
)

# Suspicious TLDs commonly seen in phishing
_SUSPICIOUS_TLDS: set[str] = {
    ".xyz", ".top", ".click", ".buzz", ".link", ".info", ".tk",
    ".ml", ".ga", ".cf", ".gq", ".pw", ".cc", ".icu", ".work",
    ".rest", ".fit", ".surf", ".cam", ".monster", ".quest",
}

# Known URL-shortener domains
_SHORTENERS: set[str] = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
}


@dataclass
class URLFinding:
    url: str
    domain: str
    suspicious_tld: bool = False
    is_shortener: bool = False
    is_ip_based: bool = False
    has_at_sign: bool = False  # http://legit@evil.com trick
    risk_points: int = 0

    def __post_init__(self) -> None:
        self.risk_points = sum([
            self.suspicious_tld * 2,
            self.is_shortener * 2,
            self.is_ip_based * 3,
            self.has_at_sign * 3,
        ])


def extract_urls(text: str) -> list[str]:
    """Return all URLs found in the email text."""
    return _URL_RE.findall(text)


def analyze_urls(urls: list[str]) -> list[URLFinding]:
    """Analyze each URL and return findings with risk points."""
    findings: list[URLFinding] = []
    for raw in urls:
        parsed = urlparse(raw)
        domain = (parsed.hostname or "").lower()
        tld = "." + domain.split(".")[-1] if "." in domain else ""

        # IP-based URL check (simple heuristic)
        ip_re = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
        is_ip = bool(ip_re.match(domain))

        findings.append(URLFinding(
            url=raw,
            domain=domain,
            suspicious_tld=tld in _SUSPICIOUS_TLDS,
            is_shortener=domain in _SHORTENERS,
            is_ip_based=is_ip,
            has_at_sign="@" in parsed.netloc,
        ))
    return findings
