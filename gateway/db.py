"""SQLite persistence for API keys, audit events, approvals, usage and feedback.

SQLite keeps the MVP deployable as a single container with a mounted volume.
All access goes through short-lived connections so it is safe to call from
FastAPI's worker threads. For multi-node deployments swap this layer for
Postgres (see docs/LAUNCH_PLAN.md).
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

SCHEMA = """
CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    key_hash TEXT NOT NULL UNIQUE,
    prefix TEXT NOT NULL,
    name TEXT NOT NULL,
    plan TEXT NOT NULL DEFAULT 'free',
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    last_used_at TEXT
);

CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    source TEXT,
    status TEXT NOT NULL,
    risk_score REAL NOT NULL DEFAULT 0,
    model_probability REAL,
    rule_hits TEXT NOT NULL DEFAULT '[]',
    latency_ms REAL NOT NULL DEFAULT 0,
    request_json TEXT NOT NULL DEFAULT '{}',
    response_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    approved_by TEXT,
    approved_at TEXT,
    rejection_reason TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_key_id ON audit_events(key_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_key_status ON audit_events(key_id, status);
CREATE INDEX IF NOT EXISTS idx_audit_key_kind ON audit_events(key_id, kind);

CREATE TABLE IF NOT EXISTS pending_approvals (
    key_id TEXT NOT NULL,
    call_id TEXT NOT NULL,
    request_json TEXT NOT NULL,
    decision_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    resolved_at TEXT,
    resolution TEXT,
    resolved_by TEXT,
    PRIMARY KEY (key_id, call_id)
);

CREATE TABLE IF NOT EXISTS usage_counters (
    key_id TEXT NOT NULL,
    month TEXT NOT NULL,
    requests INTEGER NOT NULL DEFAULT 0,
    blocked INTEGER NOT NULL DEFAULT 0,
    review INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (key_id, month)
);

CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_id TEXT,
    text TEXT NOT NULL,
    label INTEGER NOT NULL,
    reason TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_feedback_created ON feedback(id DESC);

CREATE TABLE IF NOT EXISTS canaries (
    id TEXT PRIMARY KEY,
    key_id TEXT NOT NULL,
    label TEXT NOT NULL,
    value_prefix TEXT NOT NULL,
    value_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_canaries_key ON canaries(key_id);
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def current_month(now: datetime | None = None) -> str:
    return (now or datetime.now(timezone.utc)).strftime("%Y-%m")


def _hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def _json_loads(raw: str | None, default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


class Database:
    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    @contextmanager
    def connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(str(self.path), timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _init_schema(self) -> None:
        with self.connection() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.executescript(SCHEMA)

    def ping(self) -> bool:
        try:
            with self.connection() as conn:
                conn.execute("SELECT 1").fetchone()
            return True
        except sqlite3.Error:
            return False

    # ------------------------------------------------------------------ keys
    @staticmethod
    def _key_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        return {
            "id": row["id"],
            "name": row["name"],
            "plan": row["plan"],
            "prefix": row["prefix"],
            "created_at": row["created_at"],
            "revoked_at": row["revoked_at"],
            "last_used_at": row["last_used_at"],
        }

    def create_api_key(self, name: str, plan: str = "free") -> dict[str, Any]:
        raw_key = "wd_live_" + secrets.token_urlsafe(24)
        prefix = raw_key[:16]
        key_id = "key_" + secrets.token_hex(6)
        now = utc_now()
        with self.connection() as conn:
            conn.execute(
                "INSERT INTO api_keys (id, key_hash, prefix, name, plan, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (key_id, _hash_key(raw_key), prefix, name, plan, now),
            )
        return {
            "id": key_id,
            "name": name,
            "plan": plan,
            "prefix": prefix,
            "created_at": now,
            "revoked_at": None,
            "last_used_at": None,
            "key": raw_key,
        }

    def list_api_keys(self) -> list[dict[str, Any]]:
        with self.connection() as conn:
            rows = conn.execute("SELECT * FROM api_keys ORDER BY created_at DESC").fetchall()
        return [self._key_row(r) for r in rows]  # type: ignore[misc]

    def get_api_key(self, key_id: str) -> dict[str, Any] | None:
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM api_keys WHERE id = ?", (key_id,)).fetchone()
        return self._key_row(row)

    def get_api_key_by_hash(self, key_hash: str) -> dict[str, Any] | None:
        with self.connection() as conn:
            row = conn.execute("SELECT * FROM api_keys WHERE key_hash = ?", (key_hash,)).fetchone()
        return self._key_row(row)

    def touch_api_key(self, key_id: str, ts: str | None = None) -> None:
        with self.connection() as conn:
            conn.execute("UPDATE api_keys SET last_used_at = ? WHERE id = ?", (ts or utc_now(), key_id))

    def revoke_api_key(self, key_id: str) -> bool:
        with self.connection() as conn:
            cur = conn.execute(
                "UPDATE api_keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL",
                (utc_now(), key_id),
            )
            return cur.rowcount > 0

    def set_api_key_plan(self, key_id: str, plan: str) -> bool:
        with self.connection() as conn:
            cur = conn.execute("UPDATE api_keys SET plan = ? WHERE id = ?", (plan, key_id))
            return cur.rowcount > 0

    # ----------------------------------------------------------------- usage
    def get_usage(self, key_id: str, month: str | None = None) -> dict[str, int]:
        month = month or current_month()
        with self.connection() as conn:
            row = conn.execute(
                "SELECT requests, blocked, review FROM usage_counters WHERE key_id = ? AND month = ?",
                (key_id, month),
            ).fetchone()
        if row is None:
            return {"requests": 0, "blocked": 0, "review": 0}
        return {"requests": row["requests"], "blocked": row["blocked"], "review": row["review"]}

    def increment_usage(self, key_id: str, month: str, status: str) -> None:
        normalized = (status or "").lower()
        blocked = 1 if normalized == "blocked" else 0
        review = 1 if normalized in ("review", "pending_approval") else 0
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO usage_counters (key_id, month, requests, blocked, review)
                VALUES (?, ?, 1, ?, ?)
                ON CONFLICT(key_id, month) DO UPDATE SET
                    requests = requests + 1,
                    blocked = blocked + excluded.blocked,
                    review = review + excluded.review
                """,
                (key_id, month, blocked, review),
            )

    # ----------------------------------------------------------------- audit
    def add_audit_event(
        self,
        *,
        event_id: str,
        key_id: str,
        kind: str,
        status: str,
        source: str | None = None,
        risk_score: float = 0,
        model_probability: float | None = None,
        rule_hits: list[str] | None = None,
        latency_ms: float = 0,
        request: dict[str, Any] | None = None,
        response: dict[str, Any] | None = None,
        created_at: str | None = None,
    ) -> int:
        with self.connection() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_events
                    (event_id, key_id, kind, source, status, risk_score, model_probability,
                     rule_hits, latency_ms, request_json, response_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    key_id,
                    kind,
                    source,
                    status,
                    float(risk_score or 0),
                    None if model_probability is None else float(model_probability),
                    json.dumps(rule_hits or [], ensure_ascii=False),
                    float(latency_ms or 0),
                    json.dumps(request or {}, ensure_ascii=False, default=str),
                    json.dumps(response or {}, ensure_ascii=False, default=str),
                    created_at or utc_now(),
                ),
            )
            return int(cur.lastrowid)

    @staticmethod
    def _audit_row(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": row["id"],
            "event_id": row["event_id"],
            "kind": row["kind"],
            "source": row["source"],
            "status": row["status"],
            "risk_score": row["risk_score"],
            "model_probability": row["model_probability"],
            "rule_hits": _json_loads(row["rule_hits"], []),
            "latency_ms": row["latency_ms"],
            "request": _json_loads(row["request_json"], {}),
            "response": _json_loads(row["response_json"], {}),
            "created_at": row["created_at"],
            "approved_by": row["approved_by"],
            "approved_at": row["approved_at"],
            "rejection_reason": row["rejection_reason"],
        }

    def list_audit_events(
        self,
        key_id: str,
        *,
        limit: int = 50,
        offset: int = 0,
        status: str | None = None,
        kind: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        where = ["key_id = ?"]
        params: list[Any] = [key_id]
        if status:
            where.append("status = ?")
            params.append(status)
        if kind:
            where.append("kind = ?")
            params.append(kind)
        clause = " AND ".join(where)
        with self.connection() as conn:
            total = conn.execute(f"SELECT COUNT(*) AS n FROM audit_events WHERE {clause}", params).fetchone()["n"]
            rows = conn.execute(
                f"SELECT * FROM audit_events WHERE {clause} ORDER BY id DESC LIMIT ? OFFSET ?",
                [*params, int(limit), int(offset)],
            ).fetchall()
        return [self._audit_row(r) for r in rows], int(total)

    def get_audit_event(self, key_id: str, event_id: str, kind: str | None = None) -> dict[str, Any] | None:
        sql = "SELECT * FROM audit_events WHERE key_id = ? AND event_id = ?"
        params: list[Any] = [key_id, event_id]
        if kind:
            sql += " AND kind = ?"
            params.append(kind)
        sql += " ORDER BY id DESC LIMIT 1"
        with self.connection() as conn:
            row = conn.execute(sql, params).fetchone()
        return self._audit_row(row) if row else None

    def resolve_audit_approval(
        self,
        key_id: str,
        event_id: str,
        status: str,
        resolved_by: str,
        rejection_reason: str | None,
        ts: str | None = None,
    ) -> None:
        ts = ts or utc_now()
        with self.connection() as conn:
            conn.execute(
                """
                UPDATE audit_events
                SET status = ?, approved_by = ?, approved_at = ?, rejection_reason = ?
                WHERE key_id = ? AND event_id = ? AND status = 'PENDING_APPROVAL'
                """,
                (status, resolved_by, ts, rejection_reason, key_id, event_id),
            )

    def breakdown(self, key_id: str, kind: str | None = None) -> list[dict[str, Any]]:
        sql = (
            "SELECT status, kind, COUNT(*) AS n, AVG(latency_ms) AS avg_latency "
            "FROM audit_events WHERE key_id = ?"
        )
        params: list[Any] = [key_id]
        if kind:
            sql += " AND kind = ?"
            params.append(kind)
        sql += " GROUP BY status, kind"
        with self.connection() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [
            {"status": r["status"], "kind": r["kind"], "count": int(r["n"]), "avg_latency_ms": float(r["avg_latency"] or 0)}
            for r in rows
        ]

    def list_scan_reviews(self, key_id: str, limit: int = 100) -> list[dict[str, Any]]:
        with self.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM audit_events WHERE key_id = ? AND kind = 'scan' AND status = 'review' "
                "ORDER BY id DESC LIMIT ?",
                (key_id, int(limit)),
            ).fetchall()
        out = []
        for r in rows:
            item = self._audit_row(r)
            req = item["request"]
            resp = item["response"]
            out.append(
                {
                    "timestamp_utc": item["created_at"],
                    "source": item["source"],
                    "text_hash": req.get("text_hash") or resp.get("text_hash"),
                    "text_preview": req.get("text_preview", ""),
                    "risk_score": item["risk_score"],
                    "model_probability": item["model_probability"],
                    "rule_hits_count": len(item["rule_hits"]),
                    "rule_hits": "|".join(str(h)[:60] for h in item["rule_hits"])[:300],
                    "status": item["status"],
                    "latency_ms": item["latency_ms"],
                }
            )
        return out

    # ------------------------------------------------------------- approvals
    def create_pending_approval(
        self,
        key_id: str,
        call_id: str,
        request: dict[str, Any],
        decision: dict[str, Any],
        created_at: str | None = None,
    ) -> None:
        with self.connection() as conn:
            conn.execute(
                """
                INSERT INTO pending_approvals (key_id, call_id, request_json, decision_json, created_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(key_id, call_id) DO UPDATE SET
                    request_json = excluded.request_json,
                    decision_json = excluded.decision_json,
                    created_at = excluded.created_at,
                    resolved_at = NULL,
                    resolution = NULL,
                    resolved_by = NULL
                """,
                (
                    key_id,
                    call_id,
                    json.dumps(request, ensure_ascii=False, default=str),
                    json.dumps(decision, ensure_ascii=False, default=str),
                    created_at or utc_now(),
                ),
            )

    @staticmethod
    def _pending_row(row: sqlite3.Row | None) -> dict[str, Any] | None:
        if row is None:
            return None
        return {
            "key_id": row["key_id"],
            "call_id": row["call_id"],
            "request": _json_loads(row["request_json"], {}),
            "decision": _json_loads(row["decision_json"], {}),
            "created_at": row["created_at"],
            "resolved_at": row["resolved_at"],
            "resolution": row["resolution"],
            "resolved_by": row["resolved_by"],
        }

    def get_pending_approval(self, key_id: str, call_id: str) -> dict[str, Any] | None:
        with self.connection() as conn:
            row = conn.execute(
                "SELECT * FROM pending_approvals WHERE key_id = ? AND call_id = ?",
                (key_id, call_id),
            ).fetchone()
        return self._pending_row(row)

    def list_pending_approvals(self, key_id: str) -> list[dict[str, Any]]:
        with self.connection() as conn:
            rows = conn.execute(
                "SELECT * FROM pending_approvals WHERE key_id = ? AND resolved_at IS NULL "
                "ORDER BY created_at DESC",
                (key_id,),
            ).fetchall()
        return [self._pending_row(r) for r in rows]  # type: ignore[misc]

    def resolve_pending_approval(
        self,
        key_id: str,
        call_id: str,
        resolution: str,
        resolved_by: str,
        ts: str | None = None,
    ) -> dict[str, Any] | None:
        ts = ts or utc_now()
        with self.connection() as conn:
            cur = conn.execute(
                """
                UPDATE pending_approvals
                SET resolved_at = ?, resolution = ?, resolved_by = ?
                WHERE key_id = ? AND call_id = ? AND resolved_at IS NULL
                """,
                (ts, resolution, resolved_by, key_id, call_id),
            )
            if cur.rowcount == 0:
                return None
            row = conn.execute(
                "SELECT * FROM pending_approvals WHERE key_id = ? AND call_id = ?",
                (key_id, call_id),
            ).fetchone()
        return self._pending_row(row)

    # ------------------------------------------------------------- canaries
    def create_canary(self, key_id: str, label: str, value_prefix: str, value_hash: str) -> dict[str, Any]:
        """Store a canary tripwire. Only the hash and a masked prefix are persisted."""
        canary_id = "can_" + secrets.token_hex(6)
        now = utc_now()
        with self.connection() as conn:
            conn.execute(
                "INSERT INTO canaries (id, key_id, label, value_prefix, value_hash, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (canary_id, key_id, label, value_prefix, value_hash, now),
            )
        return {"id": canary_id, "label": label, "value_prefix": value_prefix, "created_at": now}

    def list_canaries(self, key_id: str, include_revoked: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT id, label, value_prefix, created_at, revoked_at FROM canaries WHERE key_id = ?"
        if not include_revoked:
            sql += " AND revoked_at IS NULL"
        sql += " ORDER BY created_at DESC"
        with self.connection() as conn:
            rows = conn.execute(sql, (key_id,)).fetchall()
        return [dict(row) for row in rows]

    def count_active_canaries(self, key_id: str) -> int:
        with self.connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS n FROM canaries WHERE key_id = ? AND revoked_at IS NULL", (key_id,)
            ).fetchone()
        return int(row["n"])

    def active_canary_hashes(self, key_id: str) -> dict[str, str]:
        """Map SHA-256 canary hash -> canary id for active canaries owned by this key."""
        with self.connection() as conn:
            rows = conn.execute(
                "SELECT id, value_hash FROM canaries WHERE key_id = ? AND revoked_at IS NULL", (key_id,)
            ).fetchall()
        return {row["value_hash"]: row["id"] for row in rows}

    def revoke_canary(self, key_id: str, canary_id: str) -> bool:
        with self.connection() as conn:
            cur = conn.execute(
                "UPDATE canaries SET revoked_at = ? WHERE key_id = ? AND id = ? AND revoked_at IS NULL",
                (utc_now(), key_id, canary_id),
            )
            return cur.rowcount > 0

    # -------------------------------------------------------------- feedback
    def add_feedback(self, key_id: str | None, text: str, label: int, reason: str) -> int:
        with self.connection() as conn:
            cur = conn.execute(
                "INSERT INTO feedback (key_id, text, label, reason, created_at) VALUES (?, ?, ?, ?, ?)",
                (key_id, text, int(label), reason, utc_now()),
            )
            return int(cur.lastrowid)

    def export_feedback(self, limit: int | None = None) -> list[dict[str, Any]]:
        sql = "SELECT created_at, text, label, reason FROM feedback ORDER BY id ASC"
        params: list[Any] = []
        if limit:
            sql += " LIMIT ?"
            params.append(int(limit))
        with self.connection() as conn:
            rows = conn.execute(sql, params).fetchall()
        return [
            {"timestamp_utc": r["created_at"], "text": r["text"], "label": r["label"], "reason": r["reason"] or "manual"}
            for r in rows
        ]
