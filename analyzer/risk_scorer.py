"""Risk scoring engine — combines URL + keyword signals into a final verdict."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum

from .url_extractor import URLFinding
from .keyword_detector import KeywordHit


class RiskLevel(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"


@dataclass
class RiskReport:
    total_score: int
    level: RiskLevel
    url_findings: list[URLFinding]
    keyword_hits: list[KeywordHit]
    summary_lines: list[str] = field(default_factory=list)


# ── Thresholds ──────────────────────────────────────────────────
_MEDIUM_THRESHOLD = 5
_HIGH_THRESHOLD = 12


def score_email(
    url_findings: list[URLFinding],
    keyword_hits: list[KeywordHit],
) -> RiskReport:
    """Produce a risk report from URL findings + keyword hits."""
    url_score = sum(f.risk_points for f in url_findings)
    keyword_score = sum(h.risk_points for h in keyword_hits)
    total = url_score + keyword_score

    if total >= _HIGH_THRESHOLD:
        level = RiskLevel.HIGH
    elif total >= _MEDIUM_THRESHOLD:
        level = RiskLevel.MEDIUM
    else:
        level = RiskLevel.LOW

    # Build human-readable summary
    lines: list[str] = []
    if url_findings:
        sus_urls = [f for f in url_findings if f.risk_points > 0]
        lines.append(f"🔗 {len(url_findings)} URL(s) found, {len(sus_urls)} suspicious")
        for f in sus_urls:
            reasons = []
            if f.suspicious_tld:
                reasons.append("suspicious TLD")
            if f.is_shortener:
                reasons.append("URL shortener")
            if f.is_ip_based:
                reasons.append("IP-based URL")
            if f.has_at_sign:
                reasons.append("@ in URL (redirect trick)")
            lines.append(f"  ⚠️ {f.url} — {', '.join(reasons)}")

    if keyword_hits:
        categories = set(h.category for h in keyword_hits)
        lines.append(f"🔑 {len(keyword_hits)} keyword indicator(s) across {len(categories)} category(ies)")
        for h in keyword_hits:
            lines.append(f"  • \"{h.keyword}\" [{h.category}] ×{h.count} (+{h.risk_points} pts)")

    lines.append(f"\n📊 Total risk score: {total} → {level.value}")

    return RiskReport(
        total_score=total,
        level=level,
        url_findings=url_findings,
        keyword_hits=keyword_hits,
        summary_lines=lines,
    )
