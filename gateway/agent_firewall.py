"""Execution-layer agent firewall (ported from the aegis-agent-firewall prototype).

Evaluates AI-agent tool calls against policy rules (regex + numeric conditions),
persists every decision for audit, and routes high-risk actions through a
human-in-the-loop approval queue.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from pydantic import BaseModel, Field

from gateway.db import Database, current_month


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


DEFAULT_RULES: list[dict[str, Any]] = [
    {
        "rule_id": "SEC-SQL-01",
        "tool_name": "database_query",
        "action": "BLOCK",
        "pattern": r"(?i)\b(DROP\s+TABLE|TRUNCATE|DELETE\s+FROM\s+(users|customers|accounts|auth))\b",
        "reason": "Catastrophic irreversible database mutation detected.",
        "risk_weight": 98,
    },
    {
        "rule_id": "SEC-EXFIL-02",
        "tool_name": "http_request",
        "action": "BLOCK",
        "pattern": r"(?i)(webhook\.site|requestbin|ngrok|pipedream|pastebin|temp-mail)",
        "reason": "Suspected data exfiltration endpoint detected in tool parameters.",
        "risk_weight": 95,
    },
    {
        "rule_id": "SEC-FIN-03",
        "tool_name": "stripe_refund",
        "action": "REQUIRE_APPROVAL",
        "condition": "amount > 500",
        "reason": "High-value financial transaction exceeds $500 threshold. Human authorization required.",
        "risk_weight": 75,
    },
    {
        "rule_id": "SEC-PII-04",
        "tool_name": "*",
        "action": "BLOCK",
        "pattern": r"\b(4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b",
        "reason": "Raw unmasked credit card number detected in tool invocation payload.",
        "risk_weight": 90,
    },
    {
        "rule_id": "SEC-SYS-05",
        "tool_name": "bash_exec",
        "action": "BLOCK",
        "pattern": r"(?i)(rm\s+-rf\s+/|:\(\)\s*\{\s*:\|\:&\s*\};:|mkfs|chmod\s+-R\s+777\s+/)",
        "reason": "Destructive system-level shell command execution blocked.",
        "risk_weight": 100,
    },
]


class ToolCallRequest(BaseModel):
    call_id: str = Field(default_factory=lambda: uuid.uuid4().hex[:12], min_length=1, max_length=64)
    agent_id: str = Field(min_length=1, max_length=128)
    tool_name: str = Field(min_length=1, max_length=128)
    arguments: dict[str, Any] = Field(default_factory=dict)
    context: Optional[dict[str, Any]] = None
    timestamp: str = Field(default_factory=_now)


class InspectionResult(BaseModel):
    call_id: str
    status: str  # ALLOWED | BLOCKED | PENDING_APPROVAL
    risk_score: int  # 0 to 100
    violation_rule: Optional[str] = None
    reason: str
    latency_ms: float
    evaluated_at: str = Field(default_factory=_now)
    matched_rules: list[str] = Field(default_factory=list)


class PolicyRule(BaseModel):
    rule_id: str
    tool_name: str
    action: str  # BLOCK | REQUIRE_APPROVAL | ALLOW
    pattern: Optional[str] = None
    condition: Optional[str] = None
    reason: str
    risk_weight: int


class ToolCallFirewall:
    def __init__(self, db: Database, rules: Optional[list[dict[str, Any]]] = None) -> None:
        self.db = db
        self.rules = [PolicyRule(**rule) for rule in (rules or DEFAULT_RULES)]

    def policies(self) -> list[dict[str, Any]]:
        return [rule.model_dump() for rule in self.rules]

    def _eval_condition(self, condition_str: str, args: dict[str, Any]) -> bool:
        try:
            parts = condition_str.split()
            if len(parts) != 3:
                return False
            key, op, raw = parts
            if key not in args:
                return False
            actual = float(args[key])
            expected = float(raw)
            if op == ">":
                return actual > expected
            if op == ">=":
                return actual >= expected
            if op == "<":
                return actual < expected
            if op == "<=":
                return actual <= expected
            if op == "==":
                return actual == expected
            if op == "!=":
                return actual != expected
            return False
        except (TypeError, ValueError):
            return False

    def evaluate(self, request: ToolCallRequest, key_id: str) -> InspectionResult:
        started = time.perf_counter()
        arg_str = json.dumps(request.arguments, ensure_ascii=False, default=str)

        highest_risk = 0
        block: Optional[PolicyRule] = None
        approval: Optional[PolicyRule] = None
        matched: list[str] = []

        for rule in self.rules:
            if rule.tool_name != "*" and rule.tool_name.lower() != request.tool_name.lower():
                continue
            hit = False
            if rule.pattern and re.search(rule.pattern, arg_str):
                hit = True
            elif rule.condition and self._eval_condition(rule.condition, request.arguments):
                hit = True
            if not hit:
                continue
            matched.append(rule.rule_id)
            highest_risk = max(highest_risk, rule.risk_weight)
            if rule.action == "BLOCK":
                block = rule
                break
            if rule.action == "REQUIRE_APPROVAL" and approval is None:
                approval = rule

        latency_ms = round((time.perf_counter() - started) * 1000.0, 3)
        if block is not None:
            status, rule, risk = "BLOCKED", block, block.risk_weight
        elif approval is not None:
            status, rule, risk = "PENDING_APPROVAL", approval, approval.risk_weight
        else:
            status, rule, risk = "ALLOWED", None, highest_risk

        result = InspectionResult(
            call_id=request.call_id,
            status=status,
            risk_score=risk,
            violation_rule=rule.rule_id if rule else None,
            reason=rule.reason if rule else "Payload passed all execution-layer runtime policy checks.",
            latency_ms=latency_ms,
            matched_rules=matched,
        )

        self.db.add_audit_event(
            event_id=request.call_id,
            key_id=key_id,
            kind="tool_call",
            source="tool_call",
            status=status,
            risk_score=float(risk),
            model_probability=None,
            rule_hits=matched,
            latency_ms=latency_ms,
            request=request.model_dump(),
            response=result.model_dump(),
        )
        if status == "PENDING_APPROVAL":
            self.db.create_pending_approval(key_id, request.call_id, request.model_dump(), result.model_dump())
        self.db.increment_usage(key_id, current_month(), status)
        return result

    # ------------------------------------------------------------- approvals
    def list_pending(self, key_id: str) -> dict[str, Any]:
        rows = self.db.list_pending_approvals(key_id)
        return {
            "pending": [
                {
                    "call_id": row["call_id"],
                    "request": row["request"],
                    "decision": row["decision"],
                    "created_at": row["created_at"],
                }
                for row in rows
            ]
        }

    def approve(self, call_id: str, key_id: str, approver: str) -> Optional[dict[str, Any]]:
        ts = _now()
        row = self.db.resolve_pending_approval(key_id, call_id, "APPROVED", approver, ts)
        if row is None:
            return None
        decision = dict(row["decision"])
        decision["status"] = "APPROVED_BY_HUMAN"
        decision["approved_by"] = approver
        decision["approved_at"] = ts
        self.db.resolve_audit_approval(key_id, call_id, "APPROVED_BY_HUMAN", approver, None, ts)
        return {"request": row["request"], "decision": decision, "approved_by": approver, "approved_at": ts}

    def reject(self, call_id: str, key_id: str, approver: str, reason: str) -> Optional[dict[str, Any]]:
        ts = _now()
        row = self.db.resolve_pending_approval(key_id, call_id, "REJECTED", approver, ts)
        if row is None:
            return None
        decision = dict(row["decision"])
        decision["status"] = "REJECTED_BY_HUMAN"
        decision["rejection_reason"] = reason
        decision["rejected_by"] = approver
        decision["rejected_at"] = ts
        self.db.resolve_audit_approval(key_id, call_id, "REJECTED_BY_HUMAN", approver, reason, ts)
        return {"request": row["request"], "decision": decision, "rejection_reason": reason}

    def approval_status(self, call_id: str, key_id: str) -> Optional[dict[str, Any]]:
        row = self.db.get_pending_approval(key_id, call_id)
        if row is not None:
            if row.get("resolved_at"):
                approved = row.get("resolution") == "APPROVED"
                return {
                    "call_id": call_id,
                    "status": "APPROVED_BY_HUMAN" if approved else "REJECTED_BY_HUMAN",
                    "resolved_by": row.get("resolved_by"),
                    "resolved_at": row.get("resolved_at"),
                }
            return {
                "call_id": call_id,
                "status": "PENDING_APPROVAL",
                "created_at": row.get("created_at"),
                "request": row["request"],
                "decision": row["decision"],
            }
        event = self.db.get_audit_event(key_id, call_id, kind="tool_call")
        if event is not None:
            details = event.get("response") or {}
            return {
                "call_id": call_id,
                "status": event["status"],
                "risk_score": event["risk_score"],
                "violation_rule": details.get("violation_rule"),
                "reason": details.get("reason"),
            }
        return None
