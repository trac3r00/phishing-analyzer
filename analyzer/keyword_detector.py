"""Keyword-based phishing indicator detection."""

from __future__ import annotations

import re
from dataclasses import dataclass

# ── Keyword categories with weights ────────────────────────────
_KEYWORD_RULES: list[tuple[str, str, int]] = [
    # (pattern, category, weight)
    # Urgency / pressure
    (r"\burgent\b", "urgency", 2),
    (r"\bimmediately\b", "urgency", 2),
    (r"\bact\s+now\b", "urgency", 3),
    (r"\bexpir(e|es|ed|ing)\b", "urgency", 2),
    (r"\bsuspend(ed)?\b", "urgency", 2),
    (r"\bdeactivat(e|ed)\b", "urgency", 2),
    (r"\blimited\s+time\b", "urgency", 2),
    (r"\bfinal\s+(notice|warning)\b", "urgency", 3),
    (r"\byour\s+account\s+(has\s+been|will\s+be|is)\b", "urgency", 2),

    # Credential harvesting
    (r"\bverify\s+your\s+(account|identity|information)\b", "credential_harvesting", 3),
    (r"\bconfirm\s+your\s+(password|identity|account)\b", "credential_harvesting", 3),
    (r"\bupdate\s+your\s+(payment|billing|account)\b", "credential_harvesting", 3),
    (r"\b(sign|log)\s*in\s+(here|now|immediately)\b", "credential_harvesting", 2),
    (r"\breset\s+your\s+password\b", "credential_harvesting", 2),
    (r"\bssn\b", "credential_harvesting", 4),
    (r"\bcredit\s+card\b", "credential_harvesting", 3),
    (r"\bsocial\s+security\b", "credential_harvesting", 4),

    # Impersonation signals
    (r"\bdear\s+(customer|user|member|valued)\b", "impersonation", 2),
    (r"\b(paypal|apple|microsoft|amazon|netflix|google|facebook)\b", "impersonation", 1),
    (r"\bcustomer\s+support\b", "impersonation", 1),
    (r"\bsecurity\s+(team|department|alert)\b", "impersonation", 2),

    # Threat / fear
    (r"\bunauthorized\s+(access|activity|transaction)\b", "threat", 3),
    (r"\bfraudulent\b", "threat", 2),
    (r"\blegal\s+action\b", "threat", 3),
    (r"\blaw\s+enforcement\b", "threat", 2),
    (r"\baccount\s+(locked|blocked|suspended|closed)\b", "threat", 3),

    # Too-good-to-be-true
    (r"\byou('ve)?\s+(won|been\s+selected)\b", "lure", 3),
    (r"\bcongratulations\b", "lure", 2),
    (r"\bfree\s+(gift|prize|money)\b", "lure", 3),
    (r"\bclaim\s+your\b", "lure", 2),
    (r"\binheritance\b", "lure", 3),
    (r"\blottery\b", "lure", 3),

    # Attachment / link pressure
    (r"\bclick\s+(here|below|the\s+link)\b", "link_pressure", 2),
    (r"\bopen\s+the\s+attached\b", "link_pressure", 2),
    (r"\bdownload\s+(the\s+)?attach(ment|ed)\b", "link_pressure", 2),
    (r"\benable\s+(macro|content|editing)\b", "link_pressure", 3),
]


@dataclass
class KeywordHit:
    keyword: str
    category: str
    weight: int
    count: int

    @property
    def risk_points(self) -> int:
        return self.weight * self.count


def detect_keywords(text: str) -> list[KeywordHit]:
    """Scan text for phishing indicator keywords. Returns hits with risk points."""
    hits: list[KeywordHit] = []
    lower_text = text.lower()

    for pattern, category, weight in _KEYWORD_RULES:
        matches = re.findall(pattern, lower_text, re.IGNORECASE)
        if matches:
            # The matched text for display
            display = re.search(pattern, text, re.IGNORECASE)
            keyword = display.group(0) if display else pattern
            hits.append(KeywordHit(
                keyword=keyword,
                category=category,
                weight=weight,
                count=len(matches),
            ))

    return hits
