"""
YARA scanner for email attachments.

Scans attachment binary data against built-in and custom YARA rules.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

# YARA is optional dependency
_YARA_AVAILABLE = False
try:
    import yara  # type: ignore[import-untyped]
    _YARA_AVAILABLE = True
except ImportError:
    pass


@dataclass
class YARAMatch:
    rule: str
    meta: dict[str, str]
    strings: list[str]
    tags: list[str]


@dataclass
class YARAScanResult:
    filename: str
    matches: list[YARAMatch] = field(default_factory=list)
    error: str | None = None

    @property
    def has_matches(self) -> bool:
        return len(self.matches) > 0


# Path to built-in rules
_BUILTIN_RULES = Path(__file__).parent / "phishing.yar"


def is_yara_available() -> bool:
    return _YARA_AVAILABLE


def scan_data(
    data: bytes,
    filename: str = "unknown",
    custom_rules_path: str | None = None,
) -> YARAScanResult:
    """
    Scan binary data against YARA rules.

    Args:
        data: raw bytes to scan
        filename: original filename (for reporting)
        custom_rules_path: optional path to additional .yar file

    Returns:
        YARAScanResult with matches
    """
    if not _YARA_AVAILABLE:
        return YARAScanResult(
            filename=filename,
            error="yara-python not installed. Install with: pip install yara-python",
        )

    try:
        # Compile rules
        rule_sources: dict[str, str] = {}
        if _BUILTIN_RULES.exists():
            rule_sources["builtin"] = str(_BUILTIN_RULES)
        if custom_rules_path:
            rule_sources["custom"] = custom_rules_path

        if not rule_sources:
            return YARAScanResult(filename=filename, error="No YARA rules found")

        rules = yara.compile(filepaths=rule_sources)
        matches = rules.match(data=data)

        yara_matches = []
        for match in matches:
            yara_matches.append(YARAMatch(
                rule=match.rule,
                meta=dict(match.meta),
                strings=[str(s) for s in match.strings[:10]],  # limit string output
                tags=list(match.tags),
            ))

        return YARAScanResult(filename=filename, matches=yara_matches)

    except Exception as e:
        return YARAScanResult(filename=filename, error=str(e))


def scan_attachments(
    attachments: list[dict],
    custom_rules_path: str | None = None,
) -> list[YARAScanResult]:
    """
    Scan multiple attachments.

    Args:
        attachments: list of dicts with 'filename' and 'data' (bytes) keys
        custom_rules_path: optional path to additional .yar file
    """
    results = []
    for att in attachments:
        result = scan_data(
            data=att.get("data", b""),
            filename=att.get("filename", "unknown"),
            custom_rules_path=custom_rules_path,
        )
        results.append(result)
    return results
