"""
Multi-signal risk scoring engine.

Combines signals from all analysis modules into a composite risk score:
- Email authentication anomalies (SPF/DKIM/DMARC)
- URL analysis flags
- IOC density and types
- Header anomalies (Reply-To mismatch, display name spoofing)
- Social engineering keyword patterns
- Attachment risk (executable types, macros)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum

from .ioc import IOCReport
from .url_intel import URLAnalysis


class ThreatLevel(str, Enum):
    CLEAN = "Clean"
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class SignalCategory(str, Enum):
    AUTH = "Authentication"
    URL = "URL Analysis"
    SOCIAL_ENG = "Social Engineering"
    ATTACHMENT = "Attachment"
    HEADER = "Header Anomaly"
    IOC = "IOC Density"


@dataclass
class Signal:
    category: SignalCategory
    description: str
    points: int
    severity: str = "info"  # info, warning, critical


@dataclass
class RiskReport:
    total_score: int
    level: ThreatLevel
    signals: list[Signal]
    category_scores: dict[str, int]
    summary: str
    recommendation: str


# ── Social engineering patterns ─────────────────────────────────
_SE_PATTERNS: list[tuple[str, str, int]] = [
    # Urgency
    (r"\burgent\b", "Urgency keyword: 'urgent'", 2),
    (r"\bimmediately\b", "Urgency keyword: 'immediately'", 2),
    (r"\bact\s+now\b", "Urgency: 'act now'", 3),
    (r"\bexpir(e|es|ed|ing)\b", "Urgency: expiration language", 2),
    (r"\bsuspend(ed)?\b", "Urgency: suspension language", 2),
    (r"\bdeactivat(e|ed)\b", "Urgency: deactivation threat", 2),
    (r"\bfinal\s+(notice|warning)\b", "Urgency: final notice/warning", 3),
    (r"\b(within|in)\s+\d+\s*(hours?|minutes?|days?)\b", "Time pressure with deadline", 2),

    # Credential harvesting
    (r"\bverify\s+your\s+(account|identity|information)\b", "Credential harvesting: verify request", 3),
    (r"\bconfirm\s+your\s+(password|identity|account)\b", "Credential harvesting: confirmation request", 3),
    (r"\bupdate\s+your\s+(payment|billing|account)\b", "Credential harvesting: update request", 3),
    (r"\breset\s+your\s+password\b", "Credential harvesting: password reset", 2),
    (r"\bssn\b|\bsocial\s+security\b", "PII request: SSN/Social Security", 5),
    (r"\bcredit\s+card\b", "PII request: credit card", 4),
    (r"\bbank\s+account\b", "PII request: bank account", 4),

    # Impersonation signals
    (r"\bdear\s+(customer|user|member|valued|sir|madam)\b", "Generic salutation (impersonation indicator)", 2),
    (r"\bsecurity\s+(team|department|alert|notice)\b", "Impersonation: security team", 2),
    (r"\bcustomer\s+(support|service)\b", "Impersonation: customer support", 1),

    # Threats
    (r"\bunauthorized\s+(access|activity|transaction|login)\b", "Threat language: unauthorized activity", 3),
    (r"\blegal\s+action\b", "Threat: legal action", 3),
    (r"\baccount\s+(locked|blocked|suspended|closed|terminated)\b", "Threat: account action", 3),
    (r"\bpermanently\s+(delete|close|suspend|block)\b", "Threat: permanent action", 3),

    # Too-good-to-be-true
    (r"\b(you('ve)?|you\s+have)\s+(won|been\s+selected)\b", "Lure: prize/selection claim", 4),
    (r"\bcongratulations\b", "Lure: congratulations", 2),
    (r"\bfree\s+(gift|prize|money|offer)\b", "Lure: free offer", 3),
    (r"\binheritance\b", "Lure: inheritance scam", 4),
    (r"\blottery\b", "Lure: lottery scam", 4),

    # Link/attachment pressure
    (r"\bclick\s+(here|below|the\s+link|this)\b", "Link pressure: click directive", 2),
    (r"\bopen\s+the\s+attach(ment|ed)\b", "Attachment pressure: open directive", 3),
    (r"\benable\s+(macro|content|editing)\b", "Macro enable request (malware delivery)", 5),
    (r"\bdownload\s+and\s+(run|open|execute)\b", "Execute directive (malware delivery)", 5),
]

# Risky attachment extensions
_DANGEROUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".vbs", ".vbe", ".js",
    ".jse", ".wsf", ".wsh", ".ps1", ".psc1", ".reg", ".lnk",
    ".inf", ".msi", ".msp", ".com", ".pif", ".hta",
    ".cpl", ".msc", ".jar", ".docm", ".xlsm", ".pptm",
    ".dotm", ".xltm", ".potm", ".ppam", ".sldm",
}

_SUSPICIOUS_EXTENSIONS = {
    ".zip", ".rar", ".7z", ".tar", ".gz", ".iso", ".img",
    ".doc", ".xls", ".ppt", ".rtf", ".pdf",
    ".html", ".htm", ".svg",
}


def _score_social_engineering(text: str) -> list[Signal]:
    """Score social engineering indicators in text."""
    signals: list[Signal] = []
    lower = text.lower()
    for pattern, desc, pts in _SE_PATTERNS:
        if re.search(pattern, lower, re.IGNORECASE):
            signals.append(Signal(
                category=SignalCategory.SOCIAL_ENG,
                description=desc,
                points=pts,
                severity="critical" if pts >= 4 else "warning",
            ))
    return signals


def _score_attachments(
    attachments: list[dict[str, str]],
) -> list[Signal]:
    """Score attachment risk based on file extensions and types."""
    signals: list[Signal] = []
    for att in attachments:
        fname = att.get("filename", "").lower()
        for ext in _DANGEROUS_EXTENSIONS:
            if fname.endswith(ext):
                signals.append(Signal(
                    category=SignalCategory.ATTACHMENT,
                    description=f"Dangerous attachment type: {fname} ({ext})",
                    points=5,
                    severity="critical",
                ))
                break
        else:
            for ext in _SUSPICIOUS_EXTENSIONS:
                if fname.endswith(ext):
                    signals.append(Signal(
                        category=SignalCategory.ATTACHMENT,
                        description=f"Suspicious attachment type: {fname} ({ext})",
                        points=2,
                        severity="warning",
                    ))
                    break
    return signals


def score_email(
    header_anomalies: list[str],
    auth_anomalies: list[str],
    url_analyses: list[URLAnalysis],
    ioc_report: IOCReport,
    body_text: str,
    attachments: list[dict[str, str]] | None = None,
) -> RiskReport:
    """
    Multi-signal risk scoring.

    Combines all analysis dimensions into a single composite score
    with detailed signal breakdown.
    """
    signals: list[Signal] = []

    # ── Header anomalies ──
    for anomaly in header_anomalies:
        signals.append(Signal(
            category=SignalCategory.HEADER,
            description=anomaly,
            points=3,
            severity="warning",
        ))

    # ── Auth anomalies ──
    for anomaly in auth_anomalies:
        pts = 4 if "FAIL" in anomaly.upper() else 2
        signals.append(Signal(
            category=SignalCategory.AUTH,
            description=anomaly,
            points=pts,
            severity="critical" if pts >= 4 else "warning",
        ))

    # ── URL signals ──
    for ua in url_analyses:
        for flag in ua.flags:
            signals.append(Signal(
                category=SignalCategory.URL,
                description=f"{ua.domain}: {flag}",
                points=ua.risk_points // max(len(ua.flags), 1),
                severity="critical" if ua.risk_points >= 4 else "warning",
            ))

    # ── Social engineering ──
    signals.extend(_score_social_engineering(body_text))

    # ── Attachments ──
    if attachments:
        signals.extend(_score_attachments(attachments))

    # ── IOC density ──
    ioc_total = ioc_report.total
    if ioc_total > 10:
        signals.append(Signal(
            category=SignalCategory.IOC,
            description=f"High IOC density: {ioc_total} indicators extracted",
            points=2,
            severity="info",
        ))

    # ── Compute totals ──
    total = sum(s.points for s in signals)

    category_scores: dict[str, int] = {}
    for s in signals:
        cat = s.category.value
        category_scores[cat] = category_scores.get(cat, 0) + s.points

    # ── Level determination ──
    if total >= 25:
        level = ThreatLevel.CRITICAL
    elif total >= 15:
        level = ThreatLevel.HIGH
    elif total >= 8:
        level = ThreatLevel.MEDIUM
    elif total >= 3:
        level = ThreatLevel.LOW
    else:
        level = ThreatLevel.CLEAN

    # ── Recommendations ──
    recs = {
        ThreatLevel.CRITICAL: "BLOCK immediately. Quarantine email. Extract IOCs for threat intel sharing. Consider filing abuse report.",
        ThreatLevel.HIGH: "Quarantine email. Investigate sender domain and URLs. Extract and share IOCs.",
        ThreatLevel.MEDIUM: "Flag for manual review. Verify sender authenticity. Check URLs before clicking.",
        ThreatLevel.LOW: "Low risk but exercise caution. Verify sender if unexpected.",
        ThreatLevel.CLEAN: "No significant threats detected. Standard email hygiene applies.",
    }

    summary_parts = []
    if category_scores:
        top = sorted(category_scores.items(), key=lambda x: x[1], reverse=True)
        summary_parts.append(f"Top signals: {', '.join(f'{k} ({v} pts)' for k, v in top[:3])}")
    summary_parts.append(f"{len(signals)} total signals detected across {len(category_scores)} categories")

    return RiskReport(
        total_score=total,
        level=level,
        signals=signals,
        category_scores=category_scores,
        summary=". ".join(summary_parts),
        recommendation=recs[level],
    )
