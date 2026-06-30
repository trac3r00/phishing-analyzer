"""
Email authentication validator — SPF, DKIM, DMARC record checks via DNS.

Performs live DNS lookups to validate:
- SPF records (TXT at sender domain)
- DMARC records (TXT at _dmarc.sender_domain)
- DKIM selector discovery (common selectors)
- Authentication-Results header parsing
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

import dns.resolver


class AuthStatus(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    SOFTFAIL = "softfail"
    NEUTRAL = "neutral"
    NONE = "none"
    TEMPERROR = "temperror"
    PERMERROR = "permerror"
    UNKNOWN = "unknown"


@dataclass
class SPFRecord:
    raw: str | None
    exists: bool
    mechanisms: list[str]
    includes: list[str]
    all_qualifier: str | None  # +all, -all, ~all, ?all


@dataclass
class DMARCRecord:
    raw: str | None
    exists: bool
    policy: str | None       # none, quarantine, reject
    subdomain_policy: str | None
    pct: int | None
    rua: list[str]           # aggregate report URIs
    ruf: list[str]           # forensic report URIs


@dataclass
class DKIMRecord:
    selector: str
    raw: str | None
    exists: bool
    key_type: str | None
    public_key_present: bool


@dataclass
class AuthValidation:
    domain: str
    spf: SPFRecord
    dmarc: DMARCRecord
    dkim_selectors: list[DKIMRecord]
    parsed_auth_results: dict[str, AuthStatus]
    anomalies: list[str]


# Common DKIM selectors to probe
_COMMON_DKIM_SELECTORS = [
    "google", "default", "selector1", "selector2",  # Microsoft
    "s1", "s2", "k1", "k2", "dkim", "mail",
    "everlytickey1", "everlytickey2",  # bulk mailers
    "cm", "mxvault", "pm",  # Postmark
]


def _dns_txt(qname: str, timeout: float = 5.0) -> list[str]:
    """Query TXT records, return list of concatenated strings."""
    try:
        answers = dns.resolver.resolve(qname, "TXT", lifetime=timeout)
        results = []
        for rdata in answers:
            txt = b"".join(rdata.strings).decode("utf-8", errors="replace")
            results.append(txt)
        return results
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN,
            dns.resolver.NoNameservers, dns.exception.Timeout):
        return []


def check_spf(domain: str) -> SPFRecord:
    """Look up and parse the SPF record for a domain."""
    txts = _dns_txt(domain)
    spf_records = [t for t in txts if t.lower().startswith("v=spf1")]
    if not spf_records:
        return SPFRecord(raw=None, exists=False, mechanisms=[], includes=[], all_qualifier=None)

    raw = spf_records[0]
    parts = raw.split()
    mechanisms = [p for p in parts if not p.startswith("v=")]
    includes = [p.split(":")[1] for p in parts if p.lower().startswith("include:")]

    all_q = None
    for p in parts:
        if p.endswith("all"):
            all_q = p
            break

    return SPFRecord(
        raw=raw, exists=True,
        mechanisms=mechanisms, includes=includes,
        all_qualifier=all_q,
    )


def check_dmarc(domain: str) -> DMARCRecord:
    """Look up and parse the DMARC record for a domain."""
    txts = _dns_txt(f"_dmarc.{domain}")
    dmarc_records = [t for t in txts if t.lower().startswith("v=dmarc1")]
    if not dmarc_records:
        return DMARCRecord(raw=None, exists=False, policy=None,
                           subdomain_policy=None, pct=None, rua=[], ruf=[])

    raw = dmarc_records[0]
    tags = {}
    for part in raw.split(";"):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            tags[k.strip().lower()] = v.strip()

    rua = [u.strip() for u in tags.get("rua", "").split(",") if u.strip()]
    ruf = [u.strip() for u in tags.get("ruf", "").split(",") if u.strip()]
    pct_str = tags.get("pct")

    return DMARCRecord(
        raw=raw, exists=True,
        policy=tags.get("p"),
        subdomain_policy=tags.get("sp"),
        pct=int(pct_str) if pct_str and pct_str.isdigit() else None,
        rua=rua, ruf=ruf,
    )


def check_dkim(domain: str, selectors: list[str] | None = None) -> list[DKIMRecord]:
    """Probe common DKIM selectors for a domain."""
    selectors = selectors or _COMMON_DKIM_SELECTORS
    results: list[DKIMRecord] = []

    for sel in selectors:
        qname = f"{sel}._domainkey.{domain}"
        txts = _dns_txt(qname, timeout=3.0)
        if txts:
            raw = txts[0]
            tags = {}
            for part in raw.split(";"):
                part = part.strip()
                if "=" in part:
                    k, v = part.split("=", 1)
                    tags[k.strip().lower()] = v.strip()

            results.append(DKIMRecord(
                selector=sel, raw=raw, exists=True,
                key_type=tags.get("k", "rsa"),
                public_key_present=bool(tags.get("p")),
            ))

    return results


def parse_auth_results_header(header: str | None) -> dict[str, AuthStatus]:
    """Parse an Authentication-Results header into per-method status."""
    if not header:
        return {}

    results: dict[str, AuthStatus] = {}
    for method in ("spf", "dkim", "dmarc"):
        pattern = rf"{method}\s*=\s*(\w+)"
        match = re.search(pattern, header, re.IGNORECASE)
        if match:
            val = match.group(1).lower()
            try:
                results[method] = AuthStatus(val)
            except ValueError:
                results[method] = AuthStatus.UNKNOWN

    return results


def validate_email_auth(
    sender_domain: str,
    auth_results_header: str | None = None,
    dkim_selectors: list[str] | None = None,
) -> AuthValidation:
    """
    Full email authentication validation.

    Performs live DNS lookups for SPF, DMARC, and DKIM records,
    and parses Authentication-Results header if provided.
    """
    spf = check_spf(sender_domain)
    dmarc = check_dmarc(sender_domain)
    dkim = check_dkim(sender_domain, dkim_selectors)
    parsed = parse_auth_results_header(auth_results_header)

    anomalies: list[str] = []

    if not spf.exists:
        anomalies.append(f"No SPF record found for {sender_domain}")
    elif spf.all_qualifier in ("+all", "?all"):
        anomalies.append(f"Weak SPF policy: {spf.all_qualifier} (allows spoofing)")

    if not dmarc.exists:
        anomalies.append(f"No DMARC record found for {sender_domain}")
    elif dmarc.policy == "none":
        anomalies.append(f"DMARC policy is 'none' (monitoring only, no enforcement)")

    if not dkim:
        anomalies.append(f"No DKIM records found for {sender_domain}")

    # Cross-check with Authentication-Results
    if parsed.get("spf") == AuthStatus.FAIL:
        anomalies.append("SPF check FAILED per Authentication-Results header")
    if parsed.get("dkim") == AuthStatus.FAIL:
        anomalies.append("DKIM check FAILED per Authentication-Results header")
    if parsed.get("dmarc") == AuthStatus.FAIL:
        anomalies.append("DMARC check FAILED per Authentication-Results header")

    return AuthValidation(
        domain=sender_domain,
        spf=spf, dmarc=dmarc,
        dkim_selectors=dkim,
        parsed_auth_results=parsed,
        anomalies=anomalies,
    )
