"""
Email parser — parse .eml files into a structured analysis-ready object.

Handles:
- Full RFC 5322 header extraction
- Multipart body parsing (text/plain, text/html)
- Attachment extraction with hash computation (MD5, SHA1, SHA256)
- Received-hop chain reconstruction
- Return-Path / Reply-To mismatch detection
"""

from __future__ import annotations

import email
import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.message import EmailMessage
from pathlib import Path
from typing import BinaryIO


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    md5: str
    sha1: str
    sha256: str
    data: bytes = field(repr=False)


@dataclass
class ReceivedHop:
    """One hop from a Received: header."""
    raw: str
    from_host: str | None = None
    by_host: str | None = None
    ip: str | None = None
    timestamp: str | None = None


@dataclass
class ParsedEmail:
    """Structured representation of a parsed email."""
    # Identity
    message_id: str
    subject: str
    from_addr: str
    from_display: str
    to_addrs: list[str]
    cc_addrs: list[str]
    reply_to: str | None
    return_path: str | None
    date: str | None

    # Headers (raw dict for full access)
    headers: dict[str, list[str]]

    # Auth headers (pre-extracted)
    auth_results: str | None
    received_spf: str | None

    # Body
    body_text: str
    body_html: str

    # Hop chain
    received_hops: list[ReceivedHop]

    # Attachments
    attachments: list[Attachment]

    # Anomalies detected during parsing
    anomalies: list[str] = field(default_factory=list)


_IP_RE = re.compile(r"\[?(\d{1,3}(?:\.\d{1,3}){3})\]?")
_FROM_RE = re.compile(r"from\s+([\w.\-]+)", re.IGNORECASE)
_BY_RE = re.compile(r"by\s+([\w.\-]+)", re.IGNORECASE)
_TIMESTAMP_RE = re.compile(r";\s*(.+)$")


def _extract_addr(header_value: str | None) -> str:
    """Extract bare email address from a header value like 'Name <addr>'."""
    if not header_value:
        return ""
    match = re.search(r"<([^>]+)>", header_value)
    return match.group(1).strip() if match else header_value.strip()


def _extract_display(header_value: str | None) -> str:
    """Extract display name from a header value like 'Name <addr>'."""
    if not header_value:
        return ""
    match = re.match(r"^(.+?)\s*<", header_value)
    return match.group(1).strip().strip('"') if match else ""


def _hash_data(data: bytes) -> tuple[str, str, str]:
    return (
        hashlib.md5(data).hexdigest(),
        hashlib.sha1(data).hexdigest(),
        hashlib.sha256(data).hexdigest(),
    )


def _parse_received_hop(raw: str) -> ReceivedHop:
    """Parse a single Received: header into structured hop."""
    from_match = _FROM_RE.search(raw)
    by_match = _BY_RE.search(raw)
    ip_match = _IP_RE.search(raw)
    ts_match = _TIMESTAMP_RE.search(raw)

    return ReceivedHop(
        raw=raw.strip(),
        from_host=from_match.group(1) if from_match else None,
        by_host=by_match.group(1) if by_match else None,
        ip=ip_match.group(1) if ip_match else None,
        timestamp=ts_match.group(1).strip() if ts_match else None,
    )


def parse_eml(source: str | Path | BinaryIO) -> ParsedEmail:
    """
    Parse an .eml file into a ParsedEmail object.

    Args:
        source: file path (str/Path) or file-like object with .read()

    Returns:
        ParsedEmail with all extracted fields
    """
    if isinstance(source, (str, Path)):
        raw_bytes = Path(source).read_bytes()
    else:
        raw_bytes = source.read()

    msg: EmailMessage = email.message_from_bytes(raw_bytes, policy=policy.default)

    # ── Headers ─────────────────────────────────────────────
    headers: dict[str, list[str]] = {}
    for key in msg.keys():
        k = key.lower()
        headers.setdefault(k, [])
        headers[k].append(str(msg[key]))

    from_raw = msg.get("From", "")
    from_addr = _extract_addr(from_raw)
    from_display = _extract_display(from_raw)

    to_raw = msg.get("To", "")
    to_addrs = [_extract_addr(a.strip()) for a in to_raw.split(",") if a.strip()]

    cc_raw = msg.get("Cc", "")
    cc_addrs = [_extract_addr(a.strip()) for a in cc_raw.split(",") if a.strip()] if cc_raw else []

    reply_to = _extract_addr(msg.get("Reply-To"))
    return_path = _extract_addr(msg.get("Return-Path"))

    # ── Body ────────────────────────────────────────────────
    body_text = ""
    body_html = ""
    attachments: list[Attachment] = []

    if msg.is_multipart():
        for part in msg.walk():
            ct = part.get_content_type()
            disp = str(part.get("Content-Disposition", ""))

            if "attachment" in disp or (ct not in ("text/plain", "text/html", "multipart/mixed",
                                                     "multipart/alternative", "multipart/related")):
                # Treat as attachment
                payload = part.get_payload(decode=True)
                if payload:
                    md5, sha1, sha256 = _hash_data(payload)
                    attachments.append(Attachment(
                        filename=part.get_filename() or "unknown",
                        content_type=ct,
                        size=len(payload),
                        md5=md5, sha1=sha1, sha256=sha256,
                        data=payload,
                    ))
            elif ct == "text/plain" and not body_text:
                body_text = part.get_payload(decode=True).decode("utf-8", errors="replace")
            elif ct == "text/html" and not body_html:
                body_html = part.get_payload(decode=True).decode("utf-8", errors="replace")
    else:
        payload = msg.get_payload(decode=True)
        if payload:
            text = payload.decode("utf-8", errors="replace")
            if msg.get_content_type() == "text/html":
                body_html = text
            else:
                body_text = text

    # ── Received hops (ordered: first = most recent MTA) ───
    received_headers = headers.get("received", [])
    received_hops = [_parse_received_hop(r) for r in received_headers]

    # ── Anomalies ───────────────────────────────────────────
    anomalies: list[str] = []

    # Reply-To ≠ From
    if reply_to and reply_to.lower() != from_addr.lower():
        anomalies.append(
            f"Reply-To mismatch: From={from_addr}, Reply-To={reply_to}"
        )

    # Return-Path ≠ From
    if return_path and return_path.lower() != from_addr.lower():
        anomalies.append(
            f"Return-Path mismatch: From={from_addr}, Return-Path={return_path}"
        )

    # Display name spoofing (display looks like an email address)
    if from_display and re.search(r"@", from_display):
        anomalies.append(
            f"Display name contains email (spoofing indicator): '{from_display}'"
        )

    return ParsedEmail(
        message_id=msg.get("Message-ID", ""),
        subject=msg.get("Subject", ""),
        from_addr=from_addr,
        from_display=from_display,
        to_addrs=to_addrs,
        cc_addrs=cc_addrs,
        reply_to=reply_to or None,
        return_path=return_path or None,
        date=msg.get("Date"),
        headers=headers,
        auth_results=msg.get("Authentication-Results"),
        received_spf=msg.get("Received-SPF"),
        body_text=body_text,
        body_html=body_html,
        received_hops=received_hops,
        attachments=attachments,
        anomalies=anomalies,
    )
