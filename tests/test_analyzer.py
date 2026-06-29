"""Tests for the phishing email analyzer."""

import pytest
from analyzer.url_extractor import extract_urls, analyze_urls
from analyzer.keyword_detector import detect_keywords
from analyzer.risk_scorer import score_email, RiskLevel


# ── Sample emails ───────────────────────────────────────────────
PHISH_EMAIL = """From: security@paypa1-support.xyz
Subject: URGENT: Your account has been suspended!

Dear Valued Customer,

We detected unauthorized access to your PayPal account. Your account has been
temporarily suspended. Verify your identity immediately:

    http://192.168.1.100/verify?user=victim
    https://bit.ly/3xFake

Act now or your account will be permanently closed and legal action may follow.
Click here to restore access. Download the attached file and enable macros.

PayPal Security Team
"""

BENIGN_EMAIL = """From: alice@company.com
Subject: Meeting tomorrow

Hi Bob,

Just a reminder about our 10am meeting tomorrow to discuss the Q3 roadmap.
I've attached the agenda. Let me know if you have any questions.

Best,
Alice
"""


# ── URL Extraction ──────────────────────────────────────────────
class TestURLExtraction:
    def test_extracts_urls(self):
        urls = extract_urls(PHISH_EMAIL)
        assert len(urls) == 2

    def test_no_urls_in_benign(self):
        urls = extract_urls(BENIGN_EMAIL)
        assert len(urls) == 0

    def test_ip_based_url_flagged(self):
        urls = extract_urls("Visit http://192.168.1.100/login")
        findings = analyze_urls(urls)
        assert findings[0].is_ip_based is True
        assert findings[0].risk_points >= 3

    def test_shortener_flagged(self):
        urls = extract_urls("Click https://bit.ly/3xFake")
        findings = analyze_urls(urls)
        assert findings[0].is_shortener is True

    def test_suspicious_tld_flagged(self):
        urls = extract_urls("Go to http://evil-site.xyz/phish")
        findings = analyze_urls(urls)
        assert findings[0].suspicious_tld is True

    def test_at_sign_flagged(self):
        urls = extract_urls("http://legit.com@evil.com/steal")
        findings = analyze_urls(urls)
        assert findings[0].has_at_sign is True


# ── Keyword Detection ──────────────────────────────────────────
class TestKeywordDetection:
    def test_detects_urgency_keywords(self):
        hits = detect_keywords("URGENT: Act now or your account expires!")
        categories = {h.category for h in hits}
        assert "urgency" in categories

    def test_detects_credential_harvesting(self):
        hits = detect_keywords("Please verify your account and confirm your password.")
        categories = {h.category for h in hits}
        assert "credential_harvesting" in categories

    def test_no_hits_on_benign(self):
        hits = detect_keywords(BENIGN_EMAIL)
        total_pts = sum(h.risk_points for h in hits)
        # Benign email should have very low score
        assert total_pts < 5

    def test_detects_threat_language(self):
        hits = detect_keywords("Unauthorized access detected. Legal action will be taken.")
        categories = {h.category for h in hits}
        assert "threat" in categories


# ── Risk Scoring ───────────────────────────────────────────────
class TestRiskScoring:
    def test_phish_email_high_risk(self):
        urls = extract_urls(PHISH_EMAIL)
        url_findings = analyze_urls(urls)
        keyword_hits = detect_keywords(PHISH_EMAIL)
        report = score_email(url_findings, keyword_hits)
        assert report.level == RiskLevel.HIGH
        assert report.total_score >= 12

    def test_benign_email_low_risk(self):
        urls = extract_urls(BENIGN_EMAIL)
        url_findings = analyze_urls(urls)
        keyword_hits = detect_keywords(BENIGN_EMAIL)
        report = score_email(url_findings, keyword_hits)
        assert report.level == RiskLevel.LOW
        assert report.total_score < 5

    def test_medium_risk(self):
        medium_email = "Click here to verify your account: http://example.com/verify"
        urls = extract_urls(medium_email)
        url_findings = analyze_urls(urls)
        keyword_hits = detect_keywords(medium_email)
        report = score_email(url_findings, keyword_hits)
        assert report.level in (RiskLevel.MEDIUM, RiskLevel.HIGH)
