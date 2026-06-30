"""
STIX 2.1 report exporter.

Converts PhishGuard analysis results into a STIX 2.1 Bundle containing:
- Indicator objects for each IOC (with STIX patterns)
- ObservedData for email metadata
- ThreatActor (generic phishing actor)
- Relationships linking IOCs to the campaign
- Report object summarizing the analysis
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from stix2 import (  # type: ignore[import-untyped]
    Bundle,
    Identity,
    Indicator,
    Malware,
    ObservedData,
    Relationship,
    Report,
    ThreatActor,
)

from ..core.ioc import IOC, IOCReport, IOCType


# ── STIX Pattern mapping ───────────────────────────────────────
def _ioc_to_stix_pattern(ioc: IOC) -> str | None:
    """Convert an IOC to a STIX 2.1 pattern string."""
    v = ioc.value.replace("'", "\\'")
    match ioc.type:
        case IOCType.IPV4:
            return f"[ipv4-addr:value = '{v}']"
        case IOCType.IPV6:
            return f"[ipv6-addr:value = '{v}']"
        case IOCType.DOMAIN:
            return f"[domain-name:value = '{v}']"
        case IOCType.EMAIL:
            return f"[email-addr:value = '{v}']"
        case IOCType.URL:
            return f"[url:value = '{v}']"
        case IOCType.MD5:
            return f"[file:hashes.MD5 = '{v}']"
        case IOCType.SHA1:
            return f"[file:hashes.'SHA-1' = '{v}']"
        case IOCType.SHA256:
            return f"[file:hashes.'SHA-256' = '{v}']"
        case _:
            return None


def _stix_indicator_type(ioc: IOC) -> list[str]:
    """Map IOC type to STIX indicator types."""
    match ioc.type:
        case IOCType.URL | IOCType.DOMAIN:
            return ["malicious-activity", "phishing"]
        case IOCType.IPV4 | IOCType.IPV6:
            return ["malicious-activity"]
        case IOCType.MD5 | IOCType.SHA1 | IOCType.SHA256:
            return ["malicious-activity"]
        case IOCType.EMAIL:
            return ["attribution"]
        case _:
            return ["malicious-activity"]


def export_stix_bundle(
    ioc_report: IOCReport,
    email_subject: str = "",
    email_from: str = "",
    risk_level: str = "",
    risk_score: int = 0,
    analysis_summary: str = "",
) -> dict:
    """
    Export analysis results as a STIX 2.1 Bundle.

    Returns the Bundle as a dict (serializable to JSON).
    """
    now = datetime.now(timezone.utc)
    objects = []

    # ── Identity (the analyzer tool) ───────────────────────
    identity = Identity(
        name="PhishGuard",
        identity_class="system",
        description="Automated phishing email analysis toolkit",
    )
    objects.append(identity)

    # ── Threat Actor (generic phishing) ────────────────────
    threat_actor = ThreatActor(
        name="Unknown Phishing Actor",
        threat_actor_types=["criminal"],
        description=f"Threat actor associated with phishing email: {email_subject}",
        created_by_ref=identity.id,
    )
    objects.append(threat_actor)

    # ── Indicators from IOCs ───────────────────────────────
    indicators = []
    for ioc in ioc_report.all_iocs():
        pattern = _ioc_to_stix_pattern(ioc)
        if not pattern:
            continue

        indicator = Indicator(
            name=f"PhishGuard IOC: {ioc.type.value}",
            description=f"Extracted from phishing email analysis. Source: {ioc.source}. Value: {ioc.value}",
            pattern=pattern,
            pattern_type="stix",
            indicator_types=_stix_indicator_type(ioc),
            valid_from=now,
            created_by_ref=identity.id,
            labels=["phishing", ioc.type.value],
        )
        indicators.append(indicator)
        objects.append(indicator)

        # Relationship: indicator → threat_actor
        rel = Relationship(
            relationship_type="indicates",
            source_ref=indicator.id,
            target_ref=threat_actor.id,
            created_by_ref=identity.id,
        )
        objects.append(rel)

    # ── Report ─────────────────────────────────────────────
    report_desc = (
        f"Phishing email analysis report.\n"
        f"Subject: {email_subject}\n"
        f"From: {email_from}\n"
        f"Risk Level: {risk_level} (Score: {risk_score})\n"
        f"IOCs extracted: {ioc_report.total}\n"
        f"\n{analysis_summary}"
    )

    report = Report(
        name=f"PhishGuard Analysis: {email_subject or 'Unknown'}",
        description=report_desc,
        report_types=["threat-report"],
        published=now,
        object_refs=[o.id for o in objects],
        created_by_ref=identity.id,
        labels=["phishing"],
    )
    objects.append(report)

    # ── Bundle ─────────────────────────────────────────────
    bundle = Bundle(objects=objects)
    return json.loads(bundle.serialize())


def save_stix_bundle(bundle: dict, output_path: str) -> str:
    """Save a STIX bundle to a JSON file."""
    from pathlib import Path
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(bundle, indent=2))
    return str(path.resolve())
