# 🛡️ PhishGuard

> Production-grade phishing email analysis toolkit for SOC / IR teams

![Python](https://img.shields.io/badge/Python-3.11+-blue)
![License](https://img.shields.io/badge/License-MIT-green)
![STIX](https://img.shields.io/badge/STIX-2.1-orange)
![YARA](https://img.shields.io/badge/YARA-rules-red)

## What It Does

PhishGuard takes a `.eml` file and runs a **full analysis pipeline** used in real SOC environments:

| Module | Function |
|--------|----------|
| **Email Parser** | RFC 5322 header extraction, multipart body parsing, attachment extraction with hash computation (MD5/SHA1/SHA256), received-hop chain reconstruction |
| **Auth Validator** | Live DNS lookups for SPF, DMARC, DKIM records. Parses Authentication-Results headers. Flags missing/weak policies |
| **URL Intelligence** | URL extraction from text + HTML, redirect chain tracing (HTTP 3xx), defanging for safe sharing, homoglyph detection, suspicious TLD/shortener/IP-URL flagging |
| **IOC Extractor** | Extracts IPv4, IPv6, domains, email addresses, URLs, file hashes (MD5/SHA1/SHA256). Deduplication + defanging |
| **YARA Scanner** | Scans attachments against 7 built-in rules: VBA macros, obfuscated macros, HTML credential forms, disguised executables, JS droppers, suspicious PDFs, RTF exploits |
| **Threat Intel** | VirusTotal API v3 (URL/hash/domain checks), AbuseIPDB v2 (IP reputation) |
| **Risk Scorer** | Multi-signal composite scoring across 6 categories: Auth, URL, Social Engineering, Attachment, Header Anomaly, IOC Density. Outputs: Clean / Low / Medium / High / Critical |
| **STIX 2.1 Export** | Full STIX bundle with Indicators, ThreatActor, Relationships, Report objects. Ready for MISP/OpenCTI import |

## Quick Start

```bash
git clone https://github.com/trac3r00/phishing-analyzer.git
cd phishing-analyzer
python3 -m venv .venv && source .venv/bin/activate
pip install -e "."

# Full analysis
phishguard analyze samples/phish_paypal.eml

# With STIX export
phishguard analyze samples/phish_paypal.eml --stix report.stix.json

# Extract IOCs only (defanged for safe sharing)
phishguard ioc samples/phish_paypal.eml --defanged

# Check domain authentication
phishguard auth-check paypa1-support.xyz
```

### Optional: YARA scanning

```bash
pip install yara-python
# Attachments will now be scanned automatically
```

### Optional: Threat Intel enrichment

```bash
export VT_API_KEY="your-virustotal-api-key"
export ABUSEIPDB_API_KEY="your-abuseipdb-key"
```

## CLI Commands

```
phishguard analyze <file.eml>     Full analysis pipeline
    --json                        Output structured JSON
    --stix <output.json>          Export STIX 2.1 bundle
    --no-dns                      Skip DNS lookups (offline mode)
    --no-redirects                Skip URL redirect tracing

phishguard ioc <file.eml>        Extract IOCs
    --defanged                    Output defanged values

phishguard auth-check <domain>   Check SPF/DKIM/DMARC
```

## Example Output

```
════════════════════════════════════════════════════════════
  PhishGuard — Phishing Email Analysis Report
════════════════════════════════════════════════════════════

▶ Parsing email...
  Subject: URGENT: Your account has been suspended - Action Required
  From:    PayPal Security Team <security-alert@paypa1-support.xyz>
  To:      victim@company.com
  Attachments: 1

⚠ Header Anomalies:
  • Reply-To mismatch: From≠Reply-To (phisher-reply@gmail.com)
  • Return-Path mismatch: From≠Return-Path

▶ Extracting IOCs...
  IPs: 2 | Domains: 6 | URLs: 4 | Emails: 5 | Total: 17

▶ Analyzing URLs...
  [SUSPICIOUS] hxxp://192[.]168[.]44[.]2/paypal-verify  — IP-based URL
  [SUSPICIOUS] hxxp://paypa1-support[.]xyz/verify       — Suspicious TLD (.xyz)
  [SUSPICIOUS] hxxps://bit[.]ly/3xR9fakePayPal          — URL shortener

════════════════════════════════════════════════════════════
  VERDICT: Critical (Score: 53)
  Top signals: Social Engineering (31 pts), URL Analysis (9 pts)
  Recommendation: BLOCK immediately. Quarantine email. Extract IOCs.
════════════════════════════════════════════════════════════
```

## Architecture

```
.eml file
    │
    ▼
┌──────────────┐     ┌─────────────────┐
│ Email Parser │────▶│  Auth Validator  │
│ headers/body │     │  SPF/DKIM/DMARC  │
│ attachments  │     │  (live DNS)      │
└──────┬───────┘     └────────┬────────┘
       │                      │
       ▼                      ▼
┌──────────────┐     ┌─────────────────┐
│ IOC Extractor│     │ URL Intelligence│
│ IPs/domains/ │     │ redirect chain  │
│ hashes/emails│     │ TLD/shortener   │
└──────┬───────┘     │ homoglyphs      │
       │             └────────┬────────┘
       │                      │
       ▼                      ▼
┌──────────────┐     ┌─────────────────┐
│ YARA Scanner │     │ Threat Intel    │
│ 7 built-in   │     │ VirusTotal      │
│ rules        │     │ AbuseIPDB       │
└──────┬───────┘     └────────┬────────┘
       │                      │
       └──────────┬───────────┘
                  ▼
         ┌───────────────┐
         │  Risk Scorer  │
         │  6 categories │
         │  5 levels     │
         └───────┬───────┘
                 │
        ┌────────┴────────┐
        ▼                 ▼
┌──────────────┐  ┌──────────────┐
│  CLI Report  │  │  STIX 2.1    │
│  colored     │  │  Bundle      │
│  terminal    │  │  (JSON)      │
└──────────────┘  └──────────────┘
```

## Built-in YARA Rules

| Rule | Detects | Severity |
|------|---------|----------|
| `Phish_Office_Macro_VBA` | VBA macros with shell/PowerShell execution | High |
| `Phish_Office_Macro_Obfuscated` | Obfuscated VBA (Chr() concatenation, Base64) | Critical |
| `Phish_HTML_Credential_Form` | HTML files with password input + form action | High |
| `Phish_Executable_Disguised` | PE executables disguised as documents | Critical |
| `Phish_JavaScript_Dropper` | JavaScript with WScript/ActiveX download+execute | High |
| `Phish_PDF_Suspicious_Action` | PDFs with embedded JavaScript/Launch actions | Medium |
| `Phish_RTF_Exploit` | RTF with OLE objects (CVE-2017-11882 pattern) | Critical |

## Social Engineering Detection

40+ patterns across 6 categories:
- ⏰ **Urgency** — "act now", "expires", "final warning", deadline pressure
- 🎣 **Credential Harvesting** — "verify your account", "confirm password", PII requests
- 🎭 **Impersonation** — generic salutations, "security team", brand names
- ⚡ **Threat** — "unauthorized access", "legal action", account closure
- 🎁 **Lure** — "you've won", "free prize", "inheritance"
- 🔗 **Link/Attachment Pressure** — "click here", "enable macros", "download and run"

## Project Structure

```
phishing-analyzer/
├── phishguard/
│   ├── __init__.py
│   ├── cli.py                 # CLI interface
│   ├── core/
│   │   ├── __init__.py        # Email parser (.eml)
│   │   ├── auth.py            # SPF/DKIM/DMARC validation
│   │   ├── url_intel.py       # URL analysis + redirect tracing
│   │   ├── ioc.py             # IOC extraction
│   │   └── scorer.py          # Multi-signal risk scoring
│   ├── intel/
│   │   └── __init__.py        # VirusTotal + AbuseIPDB clients
│   ├── reports/
│   │   └── __init__.py        # STIX 2.1 bundle export
│   └── yara_rules/
│       ├── __init__.py        # YARA scanner engine
│       └── phishing.yar       # 7 built-in detection rules
├── samples/                   # Sample .eml files
├── tests/                     # 24 test cases
├── pyproject.toml
└── README.md
```

## Running Tests

```bash
source .venv/bin/activate
pytest tests/ -v
```

## Integrations

PhishGuard is designed to fit into existing SOC workflows:

- **SIEM**: JSON output (`--json`) feeds into Splunk, Elastic, etc.
- **Threat Intel Platforms**: STIX 2.1 bundles import directly into MISP, OpenCTI, ThreatConnect
- **Ticketing**: Defanged IOC output is safe for Jira/ServiceNow tickets
- **SOAR**: CLI return codes enable automation (0=clean, 1=error)
- **CI/CD**: Run as a pre-deploy check on email templates

## Safety Note

⚠️ **Use sample/test emails only.** Do not paste real customer or production emails containing PII into any public tool or AI service.

## License

MIT
