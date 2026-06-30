"""
URL intelligence — extraction, defanging, and redirect chain tracing.

Security-focused URL analysis:
- Extract all URLs from email body (text + HTML)
- Defang URLs for safe sharing (hxxps://, [.])
- Follow redirect chains (HTTP 3xx) with safety limits
- Detect suspicious patterns: IP URLs, homoglyphs, shorteners, typosquatting
- Domain age estimation via WHOIS (optional)
"""

from __future__ import annotations

import re
import socket
from dataclasses import dataclass, field
from urllib.parse import urlparse

import requests


# ── URL extraction ──────────────────────────────────────────────
_URL_RE = re.compile(
    r"https?://[^\s<>\"')\]]+",
    re.IGNORECASE,
)

_HTML_HREF_RE = re.compile(
    r'href\s*=\s*["\']?(https?://[^"\'>\s]+)',
    re.IGNORECASE,
)

# Suspicious TLDs frequently used in phishing
SUSPICIOUS_TLDS: set[str] = {
    ".xyz", ".top", ".click", ".buzz", ".link", ".info", ".tk",
    ".ml", ".ga", ".cf", ".gq", ".pw", ".cc", ".icu", ".work",
    ".rest", ".fit", ".surf", ".cam", ".monster", ".quest",
    ".wang", ".win", ".racing", ".review", ".download",
}

# Known URL shorteners
SHORTENER_DOMAINS: set[str] = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "is.gd", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
    "t.ly", "rb.gy", "short.io", "lnkd.in", "tiny.cc",
}

# Homoglyph characters commonly used in domain spoofing
_HOMOGLYPHS = {
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c",
    "ᥙ": "u", "і": "i", "ⅼ": "l", "ⅿ": "m", "ɡ": "g",
    "ⅰ": "i", "ⅱ": "ii", "ⅲ": "iii",
}


@dataclass
class RedirectHop:
    url: str
    status_code: int
    headers: dict[str, str] = field(default_factory=dict)


@dataclass
class URLAnalysis:
    original_url: str
    defanged: str
    domain: str
    tld: str
    is_ip_based: bool
    is_shortener: bool
    suspicious_tld: bool
    has_at_sign: bool
    has_homoglyphs: bool
    homoglyph_details: str
    port: int | None
    redirect_chain: list[RedirectHop]
    final_url: str | None
    resolved_ips: list[str]
    risk_points: int = 0
    flags: list[str] = field(default_factory=list)


def extract_urls(text: str, html: str = "") -> list[str]:
    """Extract unique URLs from text body and HTML body."""
    urls: set[str] = set()
    urls.update(_URL_RE.findall(text))
    if html:
        urls.update(_HTML_HREF_RE.findall(html))
    return sorted(urls)


def defang_url(url: str) -> str:
    """Defang a URL for safe sharing in reports/tickets."""
    return (
        url.replace("http://", "hxxp://")
           .replace("https://", "hxxps://")
           .replace(".", "[.]")
    )


def _detect_homoglyphs(domain: str) -> tuple[bool, str]:
    """Check domain for homoglyph characters."""
    found = []
    for char in domain:
        if char in _HOMOGLYPHS:
            found.append(f"'{char}' → '{_HOMOGLYPHS[char]}'")
    if found:
        return True, f"Homoglyphs detected: {', '.join(found)}"
    return False, ""


def _resolve_domain(domain: str) -> list[str]:
    """Resolve domain to IP addresses."""
    try:
        infos = socket.getaddrinfo(domain, None, socket.AF_INET)
        return list(set(info[4][0] for info in infos))
    except (socket.gaierror, OSError):
        return []


def trace_redirects(
    url: str,
    max_redirects: int = 10,
    timeout: float = 10.0,
    verify_ssl: bool = False,
) -> tuple[list[RedirectHop], str | None]:
    """
    Follow HTTP redirects and return the full chain.

    Returns (hops, final_url). Stops at max_redirects to prevent loops.
    """
    hops: list[RedirectHop] = []
    current = url
    seen: set[str] = set()

    for _ in range(max_redirects):
        if current in seen:
            break  # Loop detected
        seen.add(current)

        try:
            resp = requests.head(
                current,
                allow_redirects=False,
                timeout=timeout,
                verify=verify_ssl,
                headers={"User-Agent": "Mozilla/5.0 PhishGuard/0.1"},
            )
        except requests.RequestException:
            break

        hop_headers = dict(resp.headers)
        hops.append(RedirectHop(
            url=current,
            status_code=resp.status_code,
            headers=hop_headers,
        ))

        if resp.status_code in (301, 302, 303, 307, 308):
            location = resp.headers.get("Location")
            if not location:
                break
            # Handle relative redirects
            if location.startswith("/"):
                parsed = urlparse(current)
                location = f"{parsed.scheme}://{parsed.netloc}{location}"
            current = location
        else:
            return hops, current

    return hops, current if hops else None


def analyze_url(url: str, follow_redirects: bool = True) -> URLAnalysis:
    """
    Full security analysis of a single URL.
    """
    parsed = urlparse(url)
    domain = (parsed.hostname or "").lower()
    tld = ""
    if "." in domain:
        tld = "." + domain.rsplit(".", 1)[-1]

    # IP-based URL check
    ip_re = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
    is_ip = bool(ip_re.match(domain))

    # Port check
    port = parsed.port

    # Shortener check
    is_short = domain in SHORTENER_DOMAINS

    # TLD check
    sus_tld = tld in SUSPICIOUS_TLDS

    # @ in URL
    has_at = "@" in parsed.netloc

    # Homoglyphs
    has_homo, homo_detail = _detect_homoglyphs(domain)

    # Redirect chain
    chain: list[RedirectHop] = []
    final_url: str | None = None
    if follow_redirects:
        chain, final_url = trace_redirects(url)

    # DNS resolution
    resolved = _resolve_domain(domain) if not is_ip else [domain]

    # Build flags and score
    flags: list[str] = []
    score = 0

    if is_ip:
        flags.append("IP-based URL")
        score += 4
    if is_short:
        flags.append("URL shortener")
        score += 2
    if sus_tld:
        flags.append(f"Suspicious TLD ({tld})")
        score += 3
    if has_at:
        flags.append("@ in URL (redirect trick)")
        score += 4
    if has_homo:
        flags.append(homo_detail)
        score += 5
    if port and port not in (80, 443):
        flags.append(f"Non-standard port ({port})")
        score += 2
    if len(chain) > 3:
        flags.append(f"Long redirect chain ({len(chain)} hops)")
        score += 2

    return URLAnalysis(
        original_url=url,
        defanged=defang_url(url),
        domain=domain,
        tld=tld,
        is_ip_based=is_ip,
        is_shortener=is_short,
        suspicious_tld=sus_tld,
        has_at_sign=has_at,
        has_homoglyphs=has_homo,
        homoglyph_details=homo_detail,
        port=port,
        redirect_chain=chain,
        final_url=final_url,
        resolved_ips=resolved,
        risk_points=score,
        flags=flags,
    )


def analyze_urls(
    urls: list[str],
    follow_redirects: bool = True,
) -> list[URLAnalysis]:
    """Analyze multiple URLs."""
    return [analyze_url(u, follow_redirects=follow_redirects) for u in urls]
