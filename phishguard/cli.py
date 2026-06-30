"""
PhishGuard CLI — analyze phishing emails from the command line.

Usage:
    phishguard analyze email.eml [--json] [--stix output.json] [--no-dns] [--no-redirects]
    phishguard ioc email.eml [--defanged]
    phishguard auth-check domain.com
    phishguard scan-attachment file.docx [--yara-rules custom.yar]
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .core import parse_eml
from .core.auth import validate_email_auth
from .core.ioc import extract_iocs, IOCType
from .core.url_intel import extract_urls, analyze_urls, defang_url
from .core.scorer import score_email, ThreatLevel
from .reports import export_stix_bundle, save_stix_bundle


def _color(text: str, code: str) -> str:
    """ANSI color wrapper."""
    if not sys.stdout.isatty():
        return text
    colors = {
        "red": "\033[91m", "green": "\033[92m", "yellow": "\033[93m",
        "blue": "\033[94m", "magenta": "\033[95m", "cyan": "\033[96m",
        "bold": "\033[1m", "reset": "\033[0m",
    }
    return f"{colors.get(code, '')}{text}{colors.get('reset', '')}"


def _level_color(level: ThreatLevel) -> str:
    colors = {
        ThreatLevel.CLEAN: "green",
        ThreatLevel.LOW: "blue",
        ThreatLevel.MEDIUM: "yellow",
        ThreatLevel.HIGH: "red",
        ThreatLevel.CRITICAL: "magenta",
    }
    return colors.get(level, "reset")


def cmd_analyze(args: argparse.Namespace) -> int:
    """Full email analysis pipeline."""
    eml_path = Path(args.file)
    if not eml_path.exists():
        print(f"Error: file not found: {eml_path}", file=sys.stderr)
        return 1

    print(_color("═" * 60, "bold"))
    print(_color("  PhishGuard — Phishing Email Analysis Report", "bold"))
    print(_color("═" * 60, "bold"))

    # ── Parse ──
    print(f"\n{_color('▶ Parsing email...', 'cyan')}")
    parsed = parse_eml(eml_path)
    print(f"  Subject: {parsed.subject}")
    print(f"  From:    {parsed.from_display} <{parsed.from_addr}>")
    print(f"  To:      {', '.join(parsed.to_addrs)}")
    print(f"  Date:    {parsed.date}")
    print(f"  Attachments: {len(parsed.attachments)}")

    if parsed.anomalies:
        print(f"\n{_color('⚠ Header Anomalies:', 'yellow')}")
        for a in parsed.anomalies:
            print(f"  • {a}")

    # ── Auth ──
    auth_anomalies: list[str] = []
    if not args.no_dns:
        print(f"\n{_color('▶ Checking email authentication (DNS)...', 'cyan')}")
        sender_domain = parsed.from_addr.split("@")[-1] if "@" in parsed.from_addr else ""
        if sender_domain:
            auth = validate_email_auth(sender_domain, parsed.auth_results)
            print(f"  SPF:   {'✓ Found' if auth.spf.exists else '✗ Missing'}")
            if auth.spf.exists:
                print(f"         Policy: {auth.spf.all_qualifier}")
            print(f"  DMARC: {'✓ Found' if auth.dmarc.exists else '✗ Missing'}")
            if auth.dmarc.exists:
                print(f"         Policy: p={auth.dmarc.policy}")
            print(f"  DKIM:  {len(auth.dkim_selectors)} selector(s) found")
            auth_anomalies = auth.anomalies
            if auth_anomalies:
                for a in auth_anomalies:
                    print(f"  {_color('⚠', 'yellow')} {a}")
    else:
        print(f"\n{_color('▶ DNS checks skipped (--no-dns)', 'yellow')}")

    # ── IOC Extraction ──
    print(f"\n{_color('▶ Extracting IOCs...', 'cyan')}")
    full_text = f"{parsed.body_text}\n{parsed.body_html}"
    # Also scan headers
    header_text = "\n".join(
        f"{k}: {v}" for k, vals in parsed.headers.items() for v in vals
    )
    body_iocs = extract_iocs(full_text, source_label="body")
    header_iocs = extract_iocs(header_text, source_label="headers")

    # Merge
    all_iocs = body_iocs
    for ioc in header_iocs.all_iocs():
        key = (ioc.type, ioc.value.lower())
        existing_keys = {(i.type, i.value.lower()) for i in all_iocs.all_iocs()}
        if key not in existing_keys:
            match ioc.type:
                case IOCType.IPV4:
                    all_iocs.ipv4.append(ioc)
                case IOCType.DOMAIN:
                    all_iocs.domains.append(ioc)
                case IOCType.EMAIL:
                    all_iocs.emails.append(ioc)
                case IOCType.URL:
                    all_iocs.urls.append(ioc)
                case _:
                    pass

    print(f"  IPs:      {len(all_iocs.ipv4)}")
    print(f"  Domains:  {len(all_iocs.domains)}")
    print(f"  Emails:   {len(all_iocs.emails)}")
    print(f"  URLs:     {len(all_iocs.urls)}")
    print(f"  Hashes:   {len(all_iocs.hashes)}")
    print(f"  Total:    {all_iocs.total}")

    # ── URL Analysis ──
    print(f"\n{_color('▶ Analyzing URLs...', 'cyan')}")
    raw_urls = extract_urls(parsed.body_text, parsed.body_html)
    url_results = analyze_urls(raw_urls, follow_redirects=not args.no_redirects)
    for ua in url_results:
        status = _color("SUSPICIOUS", "red") if ua.flags else _color("OK", "green")
        print(f"  [{status}] {ua.defanged}")
        for flag in ua.flags:
            print(f"      └─ {flag}")
        if ua.redirect_chain and len(ua.redirect_chain) > 1:
            print(f"      └─ Redirect chain: {len(ua.redirect_chain)} hops → {ua.final_url}")

    # ── YARA scan ──
    if parsed.attachments:
        print(f"\n{_color('▶ Scanning attachments (YARA)...', 'cyan')}")
        from .yara_rules import scan_data, is_yara_available
        if is_yara_available():
            for att in parsed.attachments:
                result = scan_data(att.data, att.filename)
                if result.has_matches:
                    print(f"  {_color('⚠ MATCH', 'red')} {att.filename}:")
                    for m in result.matches:
                        sev = m.meta.get("severity", "unknown")
                        print(f"      Rule: {m.rule} (severity: {sev})")
                else:
                    print(f"  {_color('✓', 'green')} {att.filename}: clean")
        else:
            print(f"  {_color('⚠', 'yellow')} yara-python not installed, skipping")

    # ── Risk Score ──
    print(f"\n{_color('▶ Computing risk score...', 'cyan')}")
    att_dicts = [{"filename": a.filename, "content_type": a.content_type}
                 for a in parsed.attachments]
    risk = score_email(
        header_anomalies=parsed.anomalies,
        auth_anomalies=auth_anomalies,
        url_analyses=url_results,
        ioc_report=all_iocs,
        body_text=parsed.body_text,
        attachments=att_dicts,
    )

    lc = _level_color(risk.level)
    print(f"\n{_color('═' * 60, 'bold')}")
    print(f"  VERDICT: {_color(risk.level.value, lc)} (Score: {risk.total_score})")
    print(f"  {risk.summary}")
    print(f"  Recommendation: {risk.recommendation}")
    print(f"{_color('═' * 60, 'bold')}")

    if args.json:
        output = {
            "subject": parsed.subject,
            "from": parsed.from_addr,
            "risk_level": risk.level.value,
            "risk_score": risk.total_score,
            "signals": [
                {"category": s.category.value, "description": s.description,
                 "points": s.points, "severity": s.severity}
                for s in risk.signals
            ],
            "iocs": {
                "ipv4": [i.value for i in all_iocs.ipv4],
                "domains": [i.value for i in all_iocs.domains],
                "urls": [i.defanged for i in all_iocs.urls],
                "emails": [i.value for i in all_iocs.emails],
                "hashes": [i.value for i in all_iocs.hashes],
            },
            "recommendation": risk.recommendation,
        }
        print(f"\n{json.dumps(output, indent=2)}")

    # ── STIX export ──
    if args.stix:
        print(f"\n{_color('▶ Exporting STIX 2.1 bundle...', 'cyan')}")
        bundle = export_stix_bundle(
            ioc_report=all_iocs,
            email_subject=parsed.subject,
            email_from=parsed.from_addr,
            risk_level=risk.level.value,
            risk_score=risk.total_score,
            analysis_summary=risk.summary,
        )
        path = save_stix_bundle(bundle, args.stix)
        print(f"  Saved to: {path}")
        print(f"  Objects: {len(bundle.get('objects', []))}")

    return 0


def cmd_ioc(args: argparse.Namespace) -> int:
    """Extract IOCs from an email file."""
    eml_path = Path(args.file)
    if not eml_path.exists():
        print(f"Error: file not found: {eml_path}", file=sys.stderr)
        return 1

    parsed = parse_eml(eml_path)
    full_text = f"{parsed.body_text}\n{parsed.body_html}"
    report = extract_iocs(full_text)

    for label, iocs in [
        ("IPv4", report.ipv4), ("Domains", report.domains),
        ("Emails", report.emails), ("URLs", report.urls),
        ("Hashes", report.hashes),
    ]:
        if iocs:
            print(f"\n{_color(f'── {label} ──', 'bold')}")
            for ioc in iocs:
                val = ioc.defanged if args.defanged and ioc.defanged else ioc.value
                print(f"  {val}")

    print(f"\n  Total: {report.total} IOCs")
    return 0


def cmd_auth_check(args: argparse.Namespace) -> int:
    """Check email authentication for a domain."""
    domain = args.domain

    print(f"\n{_color(f'Email Authentication Check: {domain}', 'bold')}")
    auth = validate_email_auth(domain)

    print(f"\n{_color('SPF:', 'cyan')}")
    if auth.spf.exists:
        print(f"  Record: {auth.spf.raw}")
        print(f"  Policy: {auth.spf.all_qualifier}")
        print(f"  Includes: {', '.join(auth.spf.includes) if auth.spf.includes else 'none'}")
    else:
        print(f"  {_color('NOT FOUND', 'red')}")

    print(f"\n{_color('DMARC:', 'cyan')}")
    if auth.dmarc.exists:
        print(f"  Record: {auth.dmarc.raw}")
        print(f"  Policy: p={auth.dmarc.policy}")
        if auth.dmarc.rua:
            print(f"  Aggregate reports: {', '.join(auth.dmarc.rua)}")
    else:
        print(f"  {_color('NOT FOUND', 'red')}")

    print(f"\n{_color('DKIM:', 'cyan')}")
    if auth.dkim_selectors:
        for dk in auth.dkim_selectors:
            print(f"  Selector '{dk.selector}': key_type={dk.key_type}, has_key={dk.public_key_present}")
    else:
        print(f"  No selectors found (tried {len(auth.anomalies)} common selectors)")

    if auth.anomalies:
        print(f"\n{_color('Anomalies:', 'yellow')}")
        for a in auth.anomalies:
            print(f"  ⚠ {a}")

    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="phishguard",
        description="PhishGuard — Production-grade phishing email analysis toolkit",
    )
    sub = parser.add_subparsers(dest="command", help="Available commands")

    # analyze
    p_analyze = sub.add_parser("analyze", help="Full email analysis pipeline")
    p_analyze.add_argument("file", help="Path to .eml file")
    p_analyze.add_argument("--json", action="store_true", help="Output structured JSON")
    p_analyze.add_argument("--stix", metavar="FILE", help="Export STIX 2.1 bundle")
    p_analyze.add_argument("--no-dns", action="store_true", help="Skip DNS lookups")
    p_analyze.add_argument("--no-redirects", action="store_true", help="Skip URL redirect tracing")

    # ioc
    p_ioc = sub.add_parser("ioc", help="Extract IOCs from email")
    p_ioc.add_argument("file", help="Path to .eml file")
    p_ioc.add_argument("--defanged", action="store_true", help="Output defanged IOCs")

    # auth-check
    p_auth = sub.add_parser("auth-check", help="Check email auth (SPF/DKIM/DMARC) for a domain")
    p_auth.add_argument("domain", help="Domain to check")

    args = parser.parse_args()

    if args.command == "analyze":
        return cmd_analyze(args)
    elif args.command == "ioc":
        return cmd_ioc(args)
    elif args.command == "auth-check":
        return cmd_auth_check(args)
    else:
        parser.print_help()
        return 0


if __name__ == "__main__":
    sys.exit(main())
