"""Output Firewall service: canary registry + output leak scanning + audit persistence.

Covers the third trust boundary of an LLM app:
    input  -> /v1/scan/text, /v1/scan/file   (Input Firewall)
    action -> /v1/intercept                  (Agent Firewall)
    output -> /v1/scan/output                (Output Firewall, this module)

Canary values are shown exactly once when created; only a SHA-256 hash and a short
display prefix are stored. Scanned output text itself is never persisted - only its
hash, length, and masked findings.
"""

from __future__ import annotations

import re
import time
import uuid
from typing import Any, Optional

from gateway.config import Settings, plan_limits
from gateway.db import Database, current_month
from gateway.decision_log import text_hash
from gateway.leak_detector import (
    BLOCK_THRESHOLD,
    ENGINE,
    REVIEW_THRESHOLD,
    canary_hash,
    canary_prefix,
    detect_leaks,
    generate_canary,
    risk_from_findings,
)


class CanaryLimitReached(ValueError):
    """The API key already has the maximum number of active canaries for its plan."""


def _clean_source(source: str | None, default: str = "output") -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", (source or "").strip())
    return cleaned[:128] or default


class OutputFirewall:
    def __init__(self, settings: Settings, db: Database) -> None:
        self.settings = settings
        self.db = db

    # ------------------------------------------------------------------ scan
    def scan(
        self,
        output: str,
        key_id: str,
        *,
        source: str = "output",
        canaries: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        started = time.perf_counter()
        safe_source = _clean_source(source)
        custom = [c for c in (canaries or []) if isinstance(c, str) and c.strip()]
        registered = self.db.active_canary_hashes(key_id)
        findings = detect_leaks(output, registered_canaries=registered, custom_canaries=custom)
        risk = risk_from_findings(findings)

        if risk >= BLOCK_THRESHOLD:
            status = "blocked"
        elif risk >= REVIEW_THRESHOLD:
            status = "review"
        else:
            status = "allowed"

        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        result: dict[str, Any] = {
            "scan_id": uuid.uuid4().hex[:16],
            "source": safe_source,
            "status": status,
            "risk_score": risk,
            "findings": findings,
            "finding_count": len(findings),
            "canaries_checked": len(registered) + len({c.strip() for c in custom}),
            "engine": ENGINE,
            "text_hash": text_hash(output),
            "output_length": len(output),
            "thresholds": {"review": REVIEW_THRESHOLD, "block": BLOCK_THRESHOLD},
            "latency_ms": latency_ms,
        }
        self.db.add_audit_event(
            event_id=result["scan_id"],
            key_id=key_id,
            kind="output_scan",
            source=safe_source,
            status=status,
            risk_score=risk,
            model_probability=None,
            rule_hits=[finding["rule"] for finding in findings],
            latency_ms=latency_ms,
            request={
                "text_hash": result["text_hash"],
                "output_length": len(output),
                "source": safe_source,
            },
            response=result,
        )
        self.db.increment_usage(key_id, current_month(), status)
        return result

    # -------------------------------------------------------------- canaries
    def create_canary(self, key_id: str, label: str, plan: str) -> dict[str, Any]:
        limits = plan_limits(plan)
        cap = int(limits.get("max_canaries", 3))
        active = self.db.count_active_canaries(key_id)
        if active >= cap:
            raise CanaryLimitReached(
                f"Canary limit reached ({cap} active canaries on the {plan} plan). "
                "Revoke one with DELETE /v1/canaries/{id} or raise this key's plan."
            )
        clean_label = " ".join((label or "default").split())[:80] or "default"
        value = generate_canary()
        record = self.db.create_canary(key_id, clean_label, canary_prefix(value), canary_hash(value))
        return {
            "id": record["id"],
            "label": record["label"],
            "value": value,
            "prefix": record["value_prefix"],
            "created_at": record["created_at"],
            "active": active + 1,
            "limit": cap,
            "warning": (
                "Copy this value into your system prompt now. WallDict stores only a SHA-256 hash "
                "and cannot show the value again."
            ),
        }

    def list_canaries(self, key_id: str, plan: str) -> dict[str, Any]:
        rows = self.db.list_canaries(key_id)
        cap = int(plan_limits(plan).get("max_canaries", 3))
        return {
            "count": len(rows),
            "limit": cap,
            "canaries": [
                {
                    "id": row["id"],
                    "label": row["label"],
                    "prefix": row["value_prefix"],
                    "created_at": row["created_at"],
                }
                for row in rows
            ],
        }

    def revoke_canary(self, key_id: str, canary_id: str) -> bool:
        return self.db.revoke_canary(key_id, canary_id)
