"""
IOC (Indicator of Compromise) extractor.

Extracts and deduplicates:
- IPv4 / IPv6 addresses
- Domain names
- Email addresses
- File hashes (MD5, SHA1, SHA256)
- URLs (delegated to url_intel)

Outputs structured IOC lists for enrichment and STIX export.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum


class IOCType(str, Enum):
    IPV4 = "ipv4-addr"
    IPV6 = "ipv6-addr"
    DOMAIN = "domain-name"
    EMAIL = "email-addr"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    FILENAME = "filename"


@dataclass
class IOC:
    type: IOCType
    value: str
    source: str = ""   # where in the email this was found
    context: str = ""  # surrounding text for analyst reference
    defanged: str = ""

    def __hash__(self) -> int:
        return hash((self.type, self.value.lower()))

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, IOC):
            return False
        return self.type == other.type and self.value.lower() == other.value.lower()


@dataclass
class IOCReport:
    """Collection of all extracted IOCs."""
    ipv4: list[IOC] = field(default_factory=list)
    ipv6: list[IOC] = field(default_factory=list)
    domains: list[IOC] = field(default_factory=list)
    emails: list[IOC] = field(default_factory=list)
    urls: list[IOC] = field(default_factory=list)
    hashes: list[IOC] = field(default_factory=list)
    filenames: list[IOC] = field(default_factory=list)

    @property
    def total(self) -> int:
        return sum(len(lst) for lst in [
            self.ipv4, self.ipv6, self.domains, self.emails,
            self.urls, self.hashes, self.filenames,
        ])

    def all_iocs(self) -> list[IOC]:
        return (self.ipv4 + self.ipv6 + self.domains + self.emails +
                self.urls + self.hashes + self.filenames)


# ── Regex patterns ──────────────────────────────────────────────
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b"
)

_IPV6_RE = re.compile(
    r"\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\b"
    r"|"
    r"\b(?:[0-9a-fA-F]{1,4}:){1,7}:\b"
)

_DOMAIN_RE = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+"
    r"(?:[a-zA-Z]{2,})\b"
)

_EMAIL_RE = re.compile(
    r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b"
)

_MD5_RE = re.compile(r"\b[a-fA-F0-9]{32}\b")
_SHA1_RE = re.compile(r"\b[a-fA-F0-9]{40}\b")
_SHA256_RE = re.compile(r"\b[a-fA-F0-9]{64}\b")

_URL_RE = re.compile(r"https?://[^\s<>\"')\]]+", re.IGNORECASE)

# Known safe domains to exclude (reduce noise)
_SAFE_DOMAINS: set[str] = {
    "w3.org", "schema.org", "schemas.microsoft.com",
    "www.w3.org", "xml.org", "xmlsoap.org",
}

# Private IP ranges to flag
_PRIVATE_IP_PREFIXES = ("10.", "172.16.", "172.17.", "172.18.", "172.19.",
                         "172.20.", "172.21.", "172.22.", "172.23.",
                         "172.24.", "172.25.", "172.26.", "172.27.",
                         "172.28.", "172.29.", "172.30.", "172.31.",
                         "192.168.", "127.", "0.")


def _defang_domain(domain: str) -> str:
    return domain.replace(".", "[.]")


def _defang_url(url: str) -> str:
    return (
        url.replace("http://", "hxxp://")
           .replace("https://", "hxxps://")
           .replace(".", "[.]")
    )


def _defang_ip(ip: str) -> str:
    return ip.replace(".", "[.]")


def _defang_email(addr: str) -> str:
    return addr.replace("@", "[@]").replace(".", "[.]")


def extract_iocs(
    text: str,
    source_label: str = "body",
    exclude_domains: set[str] | None = None,
) -> IOCReport:
    """
    Extract all IOCs from a text blob.

    Args:
        text: raw text to scan (email body, headers, etc.)
        source_label: label for where these IOCs came from
        exclude_domains: additional domains to skip

    Returns:
        IOCReport with deduplicated IOCs
    """
    safe = _SAFE_DOMAINS | (exclude_domains or set())
    report = IOCReport()

    seen: set[tuple[str, str]] = set()

    def _add(ioc: IOC) -> None:
        key = (ioc.type.value, ioc.value.lower())
        if key not in seen:
            seen.add(key)
            match ioc.type:
                case IOCType.IPV4:
                    report.ipv4.append(ioc)
                case IOCType.IPV6:
                    report.ipv6.append(ioc)
                case IOCType.DOMAIN:
                    report.domains.append(ioc)
                case IOCType.EMAIL:
                    report.emails.append(ioc)
                case IOCType.URL:
                    report.urls.append(ioc)
                case IOCType.MD5 | IOCType.SHA1 | IOCType.SHA256:
                    report.hashes.append(ioc)
                case IOCType.FILENAME:
                    report.filenames.append(ioc)

    # URLs first (so we can skip their domains later)
    url_domains: set[str] = set()
    for match in _URL_RE.finditer(text):
        url = match.group()
        _add(IOC(type=IOCType.URL, value=url, source=source_label, defanged=_defang_url(url)))

    # Email addresses
    for match in _EMAIL_RE.finditer(text):
        addr = match.group()
        _add(IOC(type=IOCType.EMAIL, value=addr, source=source_label, defanged=_defang_email(addr)))

    # IPv4
    for match in _IPV4_RE.finditer(text):
        ip = match.group()
        _add(IOC(type=IOCType.IPV4, value=ip, source=source_label, defanged=_defang_ip(ip)))

    # IPv6
    for match in _IPV6_RE.finditer(text):
        ip = match.group()
        _add(IOC(type=IOCType.IPV6, value=ip, source=source_label, defanged=ip))

    # Domains (filter out safe + already-seen URL domains)
    for match in _DOMAIN_RE.finditer(text):
        domain = match.group().lower()
        if domain in safe:
            continue
        _add(IOC(type=IOCType.DOMAIN, value=domain, source=source_label,
                 defanged=_defang_domain(domain)))

    # Hashes (longest first to avoid substring matches)
    for match in _SHA256_RE.finditer(text):
        _add(IOC(type=IOCType.SHA256, value=match.group().lower(), source=source_label))
    for match in _SHA1_RE.finditer(text):
        val = match.group().lower()
        if (IOCType.SHA256.value, val) not in seen:  # not substring of SHA256
            _add(IOC(type=IOCType.SHA1, value=val, source=source_label))
    for match in _MD5_RE.finditer(text):
        val = match.group().lower()
        if (IOCType.SHA1.value, val) not in seen:
            _add(IOC(type=IOCType.MD5, value=val, source=source_label))

    return report
