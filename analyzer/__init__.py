"""
Phishing Email Analyzer — core analysis engine.

Extracts URLs, detects suspicious keywords, and produces a risk score.
"""

from .url_extractor import extract_urls, analyze_urls
from .keyword_detector import detect_keywords
from .risk_scorer import score_email, RiskLevel

__all__ = [
    "extract_urls",
    "analyze_urls",
    "detect_keywords",
    "score_email",
    "RiskLevel",
]
