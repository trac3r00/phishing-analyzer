"""Tests for PhishGuard core modules."""

import pytest
from pathlib import Path

SAMPLES_DIR = Path(__file__).parent.parent / "samples"


# ── Email Parser Tests ──────────────────────────────────────────
class TestEmailParser:
    def test_parse_phishing_eml(self):
        from phishguard.core import parse_eml
        parsed = parse_eml(SAMPLES_DIR / "phish_paypal.eml")

        assert parsed.subject == "URGENT: Your account has been suspended - Action Required"
        assert parsed.from_addr == "security-alert@paypa1-support.xyz"
        assert parsed.from_display == "PayPal Security Team"
        assert "victim@company.com" in parsed.to_addrs
        assert parsed.reply_to == "phisher-reply@gmail.com"
        assert parsed.return_path == "bounces@paypa1-support.xyz"

        # Should detect Reply-To mismatch
        assert any("Reply-To mismatch" in a for a in parsed.anomalies)
        # Should detect Return-Path mismatch
        assert any("Return-Path mismatch" in a for a in parsed.anomalies)

        # Body should be present
        assert "unauthorized access" in parsed.body_text.lower()
        assert "<html>" in parsed.body_html.lower()

        # Attachments
        assert len(parsed.attachments) >= 1
        assert parsed.attachments[0].filename == "security-form.exe"

        # Received hops
        assert len(parsed.received_hops) >= 2

    def test_parse_benign_eml(self):
        from phishguard.core import parse_eml
        parsed = parse_eml(SAMPLES_DIR / "benign_meeting.eml")

        assert parsed.subject == "Meeting agenda for Monday"
        assert parsed.from_addr == "alice.johnson@company.com"
        assert len(parsed.anomalies) == 0  # No anomalies
        assert len(parsed.attachments) == 0
        assert "sprint review" in parsed.body_text.lower()

    def test_auth_results_parsed(self):
        from phishguard.core import parse_eml
        parsed = parse_eml(SAMPLES_DIR / "phish_paypal.eml")
        assert parsed.auth_results is not None
        assert "fail" in parsed.auth_results.lower()


# ── IOC Extraction Tests ───────────────────────────────────────
class TestIOCExtraction:
    def test_extract_urls(self):
        from phishguard.core.ioc import extract_iocs
        text = "Visit http://evil.xyz/steal and https://bit.ly/fake"
        report = extract_iocs(text)
        assert len(report.urls) == 2

    def test_extract_ips(self):
        from phishguard.core.ioc import extract_iocs
        text = "Server at 192.168.1.100 and 10.0.0.5"
        report = extract_iocs(text)
        assert len(report.ipv4) == 2

    def test_extract_emails(self):
        from phishguard.core.ioc import extract_iocs
        text = "Contact phisher@evil.com or victim@company.com"
        report = extract_iocs(text)
        assert len(report.emails) == 2

    def test_extract_hashes(self):
        from phishguard.core.ioc import extract_iocs
        text = "Hash: d41d8cd98f00b204e9800998ecf8427e (MD5)"
        report = extract_iocs(text)
        assert len(report.hashes) >= 1

    def test_extract_domains(self):
        from phishguard.core.ioc import extract_iocs
        text = "The domain paypa1-support.xyz was used"
        report = extract_iocs(text)
        domains = [i.value for i in report.domains]
        assert "paypa1-support.xyz" in domains

    def test_safe_domains_excluded(self):
        from phishguard.core.ioc import extract_iocs
        text = "Schema from schemas.microsoft.com and w3.org"
        report = extract_iocs(text)
        domain_vals = {i.value for i in report.domains}
        assert "w3.org" not in domain_vals
        assert "schemas.microsoft.com" not in domain_vals

    def test_defanging(self):
        from phishguard.core.ioc import extract_iocs
        report = extract_iocs("Visit http://evil.com/phish")
        url_ioc = report.urls[0]
        assert "[.]" in url_ioc.defanged
        assert "hxxp" in url_ioc.defanged


# ── URL Intelligence Tests ─────────────────────────────────────
class TestURLIntel:
    def test_extract_urls_from_text_and_html(self):
        from phishguard.core.url_intel import extract_urls
        text = "Click http://evil.xyz/steal"
        html = '<a href="https://bit.ly/fake">link</a>'
        urls = extract_urls(text, html)
        assert len(urls) == 2

    def test_defang(self):
        from phishguard.core.url_intel import defang_url
        assert defang_url("https://evil.com/phish") == "hxxps://evil[.]com/phish"

    def test_suspicious_tld(self):
        from phishguard.core.url_intel import analyze_url
        result = analyze_url("http://evil.xyz/steal", follow_redirects=False)
        assert result.suspicious_tld is True
        assert any("Suspicious TLD" in f for f in result.flags)

    def test_shortener(self):
        from phishguard.core.url_intel import analyze_url
        result = analyze_url("https://bit.ly/fake", follow_redirects=False)
        assert result.is_shortener is True

    def test_ip_based_url(self):
        from phishguard.core.url_intel import analyze_url
        result = analyze_url("http://192.168.1.100/login", follow_redirects=False)
        assert result.is_ip_based is True
        assert result.risk_points >= 4

    def test_at_sign_trick(self):
        from phishguard.core.url_intel import analyze_url
        result = analyze_url("http://legit.com@evil.com/steal", follow_redirects=False)
        assert result.has_at_sign is True


# ── Risk Scorer Tests ──────────────────────────────────────────
class TestRiskScorer:
    def test_phishing_email_high_risk(self):
        from phishguard.core import parse_eml
        from phishguard.core.ioc import extract_iocs
        from phishguard.core.url_intel import extract_urls, analyze_urls
        from phishguard.core.scorer import score_email, ThreatLevel

        parsed = parse_eml(SAMPLES_DIR / "phish_paypal.eml")
        iocs = extract_iocs(parsed.body_text)
        urls = extract_urls(parsed.body_text, parsed.body_html)
        url_results = analyze_urls(urls, follow_redirects=False)

        risk = score_email(
            header_anomalies=parsed.anomalies,
            auth_anomalies=[],
            url_analyses=url_results,
            ioc_report=iocs,
            body_text=parsed.body_text,
            attachments=[{"filename": a.filename, "content_type": a.content_type}
                         for a in parsed.attachments],
        )

        assert risk.level in (ThreatLevel.HIGH, ThreatLevel.CRITICAL)
        assert risk.total_score >= 15

    def test_benign_email_low_risk(self):
        from phishguard.core import parse_eml
        from phishguard.core.ioc import extract_iocs
        from phishguard.core.url_intel import extract_urls, analyze_urls
        from phishguard.core.scorer import score_email, ThreatLevel

        parsed = parse_eml(SAMPLES_DIR / "benign_meeting.eml")
        iocs = extract_iocs(parsed.body_text)
        urls = extract_urls(parsed.body_text, parsed.body_html)
        url_results = analyze_urls(urls, follow_redirects=False)

        risk = score_email(
            header_anomalies=parsed.anomalies,
            auth_anomalies=[],
            url_analyses=url_results,
            ioc_report=iocs,
            body_text=parsed.body_text,
        )

        assert risk.level in (ThreatLevel.CLEAN, ThreatLevel.LOW)
        assert risk.total_score < 8

    def test_social_engineering_detection(self):
        from phishguard.core.scorer import _score_social_engineering
        signals = _score_social_engineering(
            "URGENT: Verify your account immediately. Your account has been suspended. "
            "Click here to confirm your password. Legal action will be taken."
        )
        categories = {s.description for s in signals}
        assert any("Urgency" in c for c in categories)
        assert any("Credential harvesting" in c for c in categories)


# ── Auth Validation Tests ──────────────────────────────────────
class TestAuthValidation:
    def test_parse_auth_results_header(self):
        from phishguard.core.auth import parse_auth_results_header, AuthStatus
        result = parse_auth_results_header(
            "mx.victim.com; spf=fail; dkim=fail; dmarc=fail"
        )
        assert result["spf"] == AuthStatus.FAIL
        assert result["dkim"] == AuthStatus.FAIL
        assert result["dmarc"] == AuthStatus.FAIL

    def test_parse_auth_results_pass(self):
        from phishguard.core.auth import parse_auth_results_header, AuthStatus
        result = parse_auth_results_header(
            "mx.company.com; spf=pass; dkim=pass; dmarc=pass"
        )
        assert result["spf"] == AuthStatus.PASS

    def test_parse_empty_header(self):
        from phishguard.core.auth import parse_auth_results_header
        result = parse_auth_results_header(None)
        assert result == {}


# ── STIX Export Tests ──────────────────────────────────────────
class TestSTIXExport:
    def test_export_bundle(self):
        from phishguard.core.ioc import extract_iocs
        from phishguard.reports import export_stix_bundle

        iocs = extract_iocs(
            "Phishing from http://evil.xyz/steal by 192.168.1.100 "
            "hash d41d8cd98f00b204e9800998ecf8427e"
        )
        bundle = export_stix_bundle(
            ioc_report=iocs,
            email_subject="Test Phish",
            risk_level="High",
            risk_score=25,
        )

        assert bundle["type"] == "bundle"
        assert len(bundle["objects"]) > 0
        types = {obj["type"] for obj in bundle["objects"]}
        assert "indicator" in types
        assert "identity" in types
        assert "report" in types

    def test_stix_patterns_valid(self):
        from phishguard.reports import _ioc_to_stix_pattern
        from phishguard.core.ioc import IOC, IOCType

        ip_ioc = IOC(type=IOCType.IPV4, value="192.168.1.1")
        pattern = _ioc_to_stix_pattern(ip_ioc)
        assert pattern == "[ipv4-addr:value = '192.168.1.1']"

        url_ioc = IOC(type=IOCType.URL, value="http://evil.com")
        pattern = _ioc_to_stix_pattern(url_ioc)
        assert "url:value" in pattern
