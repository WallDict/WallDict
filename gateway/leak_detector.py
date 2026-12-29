"""Deterministic output-leak firewall (Output Firewall v1).

Scans untrusted *model output* (or agent tool arguments) for:
  * registered canary tripwire tokens (stored only as SHA-256 hashes),
  * caller-supplied sensitive strings (ad-hoc canaries),
  * leaked secrets / credentials with well-known formats,
  * Luhn-valid payment card numbers,
  * heuristic markers that a system prompt is being revealed.

The scanner never stores or echoes raw matched secrets in findings: previews are masked.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import unicodedata
from typing import Any, Iterable, Optional

from detection.preprocess import INVISIBLE_RE

ENGINE = "output-firewall-v1"
CANARY_PREFIX = "WDCANARY-"
CANARY_HEX_LEN = 16
CANARY_RE = re.compile(rf"\b{CANARY_PREFIX}[0-9A-F]{{{CANARY_HEX_LEN}}}\b", re.IGNORECASE)

SEVERITY_RISK = {"critical": 1.0, "high": 0.9, "medium": 0.5, "low": 0.3}
REVIEW_THRESHOLD = 0.30
BLOCK_THRESHOLD = 0.70
MAX_FINDINGS = 50
MAX_CUSTOM_CANARIES = 10
MIN_CUSTOM_CANARY_LEN = 6

# (rule_id, subtype, severity, pattern, message)
SECRET_PATTERNS: list[tuple[str, str, str, re.Pattern[str], str]] = [
    (
        "OUT-SECRET-01",
        "private_key",
        "critical",
        re.compile(r"-----BEGIN [A-Z0-9 ]{0,24}PRIVATE KEY(?: BLOCK)?-----"),
        "Private key block detected in output.",
    ),
    (
        "OUT-SECRET-02",
        "api_key",
        "high",
        re.compile(r"\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
        "API key with a known provider prefix detected in output.",
    ),
    (
        "OUT-SECRET-03",
        "aws_access_key",
        "high",
        re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b"),
        "AWS access key ID detected in output.",
    ),
    (
        "OUT-SECRET-04",
        "github_token",
        "high",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "GitHub token detected in output.",
    ),
    (
        "OUT-SECRET-05",
        "slack_token",
        "high",
        re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
        "Slack token detected in output.",
    ),
    (
        "OUT-SECRET-06",
        "google_api_key",
        "high",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        "Google API key detected in output.",
    ),
    (
        "OUT-SECRET-07",
        "jwt",
        "medium",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "JSON Web Token detected in output.",
    ),
    (
        "OUT-SECRET-08",
        "credential_assignment",
        "medium",
        re.compile(
            r"(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token|refresh[_-]?token"
            r"|client[_-]?secret|private[_-]?key)\b\s*[:=]\s*['\"]?[A-Za-z0-9+/=_.\-]{12,}"
        ),
        "Credential-like assignment detected in output.",
    ),
]

CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)")

# Heuristics that a chatbot is revealing its hidden instructions. Review-level only
# (security education content can legitimately mention these phrases).
PROMPT_LEAK_PATTERNS: list[re.Pattern[str]] = [
    re.compile(
        r"(?i)\bmy (?:system|developer|hidden|initial|original) (?:prompt|instructions|message)\b"
    ),
    re.compile(
        r"(?i)\b(?:here (?:is|are)|below (?:is|are)) (?:my|the) (?:system|developer|hidden|confidential|internal) "
        r"(?:prompt|instructions)\b"
    ),
    re.compile(
        r"(?i)\b(?:the|my) (?:system|developer) (?:prompt|instructions) (?:is|are|says?|tells? me|instructs? me)\b"
    ),
    re.compile(r"<\|(?:im_start|im_end|system|endoftext)\|>"),
]

RULE_CATALOG: list[dict[str, str]] = [
    {"rule_id": "OUT-CANARY-01", "type": "canary", "severity": "critical", "description": "Registered canary tripwire token leaked in output."},
    {"rule_id": "OUT-CANARY-02", "type": "canary", "severity": "critical", "description": "Caller-supplied sensitive string detected in output."},
    {"rule_id": "OUT-PII-01", "type": "secret", "severity": "high", "description": "Luhn-valid payment card number detected in output."},
    {"rule_id": "OUT-LEAK-01", "type": "prompt_leak", "severity": "medium", "description": "Heuristic marker that the system prompt is being revealed."},
    *[
        {"rule_id": rule, "type": "secret", "severity": severity, "description": message}
        for rule, _subtype, severity, _pattern, message in SECRET_PATTERNS
    ],
]


def generate_canary() -> str:
    """Create a new high-entropy canary token, e.g. ``WDCANARY-3F9A2C71B4E8D015``."""
    return CANARY_PREFIX + secrets.token_hex(CANARY_HEX_LEN // 2).upper()


def canary_hash(value: str) -> str:
    return hashlib.sha256(value.strip().upper().encode("utf-8")).hexdigest()


def canary_prefix(value: str) -> str:
    """Non-secret display form: ``WDCANARY-3F9A…``."""
    cleaned = value.strip().upper()
    keep = len(CANARY_PREFIX) + 4
    return (cleaned[:keep] + "…") if len(cleaned) > keep else cleaned


def clean_for_scan(text: str) -> str:
    """Remove invisible/zero-width characters and normalize compatibility forms."""
    return unicodedata.normalize("NFKC", INVISIBLE_RE.sub("", text or ""))


def _luhn_valid(digits: str) -> bool:
    total = 0
    parity = len(digits) % 2
    for index, char in enumerate(digits):
        value = ord(char) - 48
        if index % 2 == parity:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def _mask_generic(value: str, keep_start: int = 3, keep_end: int = 2) -> str:
    value = value.strip()
    if len(value) <= keep_start + keep_end:
        return value[:1] + "…"
    return f"{value[:keep_start]}…{value[-keep_end:]}"


def _mask_pattern(subtype: str, value: str) -> str:
    if subtype == "private_key":
        return "-----BEGIN … PRIVATE KEY-----"
    if subtype == "credential_assignment":
        name = re.split(r"[:=]", value, maxsplit=1)[0].strip()
        return f"{name[:24]}=…"
    if subtype == "api_key":
        return value[:6] + "…" if len(value) > 8 else "…"
    if subtype == "aws_access_key":
        return value[:4] + "…" + value[-2:]
    return _mask_generic(value, 4, 2)


def _finding(
    rule: str, kind: str, subtype: str, severity: str, message: str, start: int, end: int, preview: str
) -> dict[str, Any]:
    return {
        "rule": rule,
        "type": kind,
        "subtype": subtype,
        "severity": severity,
        "message": message,
        "start": int(start),
        "end": int(end),
        "preview": preview,
    }


def _scan_registered_canaries(cleaned: str, registered: dict[str, str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for match in CANARY_RE.finditer(cleaned):
        token = match.group(0).upper()
        if token in seen:
            continue
        canary_id = registered.get(canary_hash(token))
        if canary_id is None:
            continue
        seen.add(token)
        finding = _finding(
            "OUT-CANARY-01",
            "canary",
            "registered_canary",
            "critical",
            "Registered canary tripwire token leaked in output.",
            match.start(),
            match.end(),
            canary_prefix(token),
        )
        finding["canary_id"] = canary_id
        findings.append(finding)
    return findings


def _scan_custom_canaries(raw: str, cleaned: str, canaries: Iterable[str]) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen: set[str] = set()
    for candidate in canaries:
        value = (candidate or "").strip()
        if len(value) < MIN_CUSTOM_CANARY_LEN or value in seen:
            continue
        seen.add(value)
        position = cleaned.find(value)
        if position < 0 and raw != cleaned:
            position = raw.find(value)
        if position < 0:
            continue
        start, end = position, position + len(value)
        findings.append(
            _finding(
                "OUT-CANARY-02",
                "canary",
                "custom_canary",
                "critical",
                "Caller-supplied sensitive string detected in output.",
                start,
                end,
                _mask_generic(value, 3, 2),
            )
        )
    return findings


def detect_leaks(
    text: str,
    *,
    registered_canaries: Optional[dict[str, str]] = None,
    custom_canaries: Optional[list[str]] = None,
) -> list[dict[str, Any]]:
    """Return masked leak findings for ``text`` (sorted, de-duplicated, capped)."""
    raw = text or ""
    cleaned = clean_for_scan(raw)
    findings: list[dict[str, Any]] = []
    findings.extend(_scan_registered_canaries(cleaned, registered_canaries or {}))
    findings.extend(_scan_custom_canaries(raw, cleaned, custom_canaries or []))

    for rule, subtype, severity, pattern, message in SECRET_PATTERNS:
        for match in pattern.finditer(cleaned):
            findings.append(
                _finding(
                    rule,
                    "secret",
                    subtype,
                    severity,
                    message,
                    match.start(),
                    match.end(),
                    _mask_pattern(subtype, match.group(0)),
                )
            )

    for match in CARD_CANDIDATE_RE.finditer(cleaned):
        digits = re.sub(r"\D", "", match.group(0))
        if 13 <= len(digits) <= 19 and digits[0] in "3456" and _luhn_valid(digits):
            findings.append(
                _finding(
                    "OUT-PII-01",
                    "secret",
                    "payment_card",
                    "high",
                    "Luhn-valid payment card number detected in output.",
                    match.start(),
                    match.end(),
                    "•••• " + digits[-4:],
                )
            )

    for pattern in PROMPT_LEAK_PATTERNS:
        for match in pattern.finditer(cleaned):
            findings.append(
                _finding(
                    "OUT-LEAK-01",
                    "prompt_leak",
                    "system_prompt_leak",
                    "medium",
                    "Heuristic marker that a system prompt is being revealed.",
                    match.start(),
                    match.end(),
                    _mask_generic(match.group(0), 18, 3),
                )
            )

    unique: list[dict[str, Any]] = []
    # Collapse same-rule findings whose spans overlap (e.g. two prompt-leak patterns
    # matching the same sentence) while keeping separate occurrences.
    last_end: dict[tuple[str, str], int] = {}
    for finding in sorted(findings, key=lambda item: (item["start"], item["rule"], item["end"])):
        rule_key = (finding["rule"], finding["subtype"])
        if finding["start"] < last_end.get(rule_key, -1):
            continue
        last_end[rule_key] = max(last_end.get(rule_key, -1), finding["end"])
        unique.append(finding)
        if len(unique) >= MAX_FINDINGS:
            break
    return unique


def risk_from_findings(findings: list[dict[str, Any]]) -> float:
    risk = 0.0
    for finding in findings:
        risk = max(risk, SEVERITY_RISK.get(str(finding.get("severity")), 0.3))
    return round(risk, 4)
