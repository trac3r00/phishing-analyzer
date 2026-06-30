"""
Threat intelligence enrichment — VirusTotal & AbuseIPDB.

API-key driven enrichment for IOCs extracted from phishing emails.
Both services offer free tiers suitable for SOC use.
"""

from __future__ import annotations

import os
from dataclasses import dataclass

import requests


@dataclass
class VTResult:
    resource: str
    detected: bool
    positives: int
    total: int
    scan_date: str
    permalink: str
    error: str | None = None


@dataclass
class AbuseIPDBResult:
    ip: str
    is_public: bool
    abuse_confidence: int  # 0-100
    total_reports: int
    country: str
    isp: str
    domain: str
    usage_type: str
    error: str | None = None


class VirusTotalClient:
    """VirusTotal API v3 client for URL/hash/domain checks."""

    BASE = "https://www.virustotal.com/api/v3"

    def __init__(self, api_key: str | None = None):
        self.api_key = api_key or os.getenv("VT_API_KEY", "")
        self.session = requests.Session()
        self.session.headers["x-apikey"] = self.api_key

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    def check_url(self, url: str) -> VTResult:
        """Check a URL against VirusTotal."""
        if not self.configured:
            return VTResult(resource=url, detected=False, positives=0, total=0,
                            scan_date="", permalink="", error="No VT API key configured")
        try:
            # URL scan endpoint
            import base64
            url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
            resp = self.session.get(f"{self.BASE}/urls/{url_id}", timeout=15)
            if resp.status_code == 404:
                return VTResult(resource=url, detected=False, positives=0, total=0,
                                scan_date="", permalink="", error="Not found in VT")
            resp.raise_for_status()
            data = resp.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            positives = stats.get("malicious", 0) + stats.get("suspicious", 0)
            total = sum(stats.values())
            return VTResult(
                resource=url,
                detected=positives > 0,
                positives=positives,
                total=total,
                scan_date=data.get("last_analysis_date", ""),
                permalink=f"https://www.virustotal.com/gui/url/{url_id}",
            )
        except Exception as e:
            return VTResult(resource=url, detected=False, positives=0, total=0,
                            scan_date="", permalink="", error=str(e))

    def check_hash(self, file_hash: str) -> VTResult:
        """Check a file hash against VirusTotal."""
        if not self.configured:
            return VTResult(resource=file_hash, detected=False, positives=0, total=0,
                            scan_date="", permalink="", error="No VT API key configured")
        try:
            resp = self.session.get(f"{self.BASE}/files/{file_hash}", timeout=15)
            if resp.status_code == 404:
                return VTResult(resource=file_hash, detected=False, positives=0, total=0,
                                scan_date="", permalink="", error="Not found in VT")
            resp.raise_for_status()
            data = resp.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            positives = stats.get("malicious", 0) + stats.get("suspicious", 0)
            total = sum(stats.values())
            return VTResult(
                resource=file_hash,
                detected=positives > 0,
                positives=positives,
                total=total,
                scan_date=data.get("last_analysis_date", ""),
                permalink=f"https://www.virustotal.com/gui/file/{file_hash}",
            )
        except Exception as e:
            return VTResult(resource=file_hash, detected=False, positives=0, total=0,
                            scan_date="", permalink="", error=str(e))

    def check_domain(self, domain: str) -> VTResult:
        """Check a domain against VirusTotal."""
        if not self.configured:
            return VTResult(resource=domain, detected=False, positives=0, total=0,
                            scan_date="", permalink="", error="No VT API key configured")
        try:
            resp = self.session.get(f"{self.BASE}/domains/{domain}", timeout=15)
            if resp.status_code == 404:
                return VTResult(resource=domain, detected=False, positives=0, total=0,
                                scan_date="", permalink="", error="Not found in VT")
            resp.raise_for_status()
            data = resp.json().get("data", {}).get("attributes", {})
            stats = data.get("last_analysis_stats", {})
            positives = stats.get("malicious", 0) + stats.get("suspicious", 0)
            total = sum(stats.values())
            return VTResult(
                resource=domain,
                detected=positives > 0,
                positives=positives,
                total=total,
                scan_date=data.get("last_analysis_date", ""),
                permalink=f"https://www.virustotal.com/gui/domain/{domain}",
            )
        except Exception as e:
            return VTResult(resource=domain, detected=False, positives=0, total=0,
                            scan_date="", permalink="", error=str(e))


class AbuseIPDBClient:
    """AbuseIPDB API v2 client for IP reputation checks."""

    BASE = "https://api.abuseipdb.com/api/v2"

    def __init__(self, api_key: str | None = None):
        self.api_key = api_key or os.getenv("ABUSEIPDB_API_KEY", "")
        self.session = requests.Session()
        self.session.headers["Key"] = self.api_key
        self.session.headers["Accept"] = "application/json"

    @property
    def configured(self) -> bool:
        return bool(self.api_key)

    def check_ip(self, ip: str, max_age_days: int = 90) -> AbuseIPDBResult:
        """Check an IP address against AbuseIPDB."""
        if not self.configured:
            return AbuseIPDBResult(ip=ip, is_public=False, abuse_confidence=0,
                                   total_reports=0, country="", isp="", domain="",
                                   usage_type="", error="No AbuseIPDB API key configured")
        try:
            resp = self.session.get(
                f"{self.BASE}/check",
                params={"ipAddress": ip, "maxAgeInDays": max_age_days},
                timeout=15,
            )
            resp.raise_for_status()
            data = resp.json().get("data", {})
            return AbuseIPDBResult(
                ip=ip,
                is_public=data.get("isPublic", False),
                abuse_confidence=data.get("abuseConfidenceScore", 0),
                total_reports=data.get("totalReports", 0),
                country=data.get("countryCode", ""),
                isp=data.get("isp", ""),
                domain=data.get("domain", ""),
                usage_type=data.get("usageType", ""),
            )
        except Exception as e:
            return AbuseIPDBResult(ip=ip, is_public=False, abuse_confidence=0,
                                   total_reports=0, country="", isp="", domain="",
                                   usage_type="", error=str(e))
