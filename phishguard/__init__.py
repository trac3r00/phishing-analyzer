"""
PhishGuard — Production-grade phishing email analysis toolkit.

Modules:
    core.parser      — .eml parsing, header extraction, body + attachment handling
    core.auth        — SPF / DKIM / DMARC record validation
    core.url_intel    — URL extraction, redirect chain tracing, defanging
    core.ioc         — IOC extraction (IPs, domains, hashes, emails)
    core.scorer      — Multi-signal risk scoring engine
    intel.virustotal — VirusTotal API integration
    intel.abuseipdb  — AbuseIPDB API integration
    intel.whois_info — WHOIS lookup for domains
    reports.stix     — STIX 2.1 bundle export
    reports.html     — Analyst-ready HTML report generation
    yara_rules       — Built-in YARA rules for attachment scanning
"""

__version__ = "0.1.0"
