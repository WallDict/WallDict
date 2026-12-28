"""Scanning service: rules + fine-tuned model fusion for text and files."""

from __future__ import annotations

import re
import threading
import time
import uuid
from pathlib import Path
from typing import Any

from detection.model_scorer import ModelScorer, resolve_model_path
from detection.rules import rule_score
from gateway.config import ROOT, Settings, plan_limits
from gateway.db import Database, current_month
from gateway.decision_log import DecisionLogger, text_hash
from gateway.extraction import ExtractionError, extract_file

PREVIEW_CHARS = 150


class ModelUnavailable(RuntimeError):
    """The classifier is not loaded (maps to HTTP 503)."""


def _safe_filename(filename: str | None) -> str:
    base = re.split(r"[\\/]", filename or "")[-1]
    base = re.sub(r"[\x00-\x1f\x7f]", "", base).strip()
    return (base or "upload")[:120]


def _clean_source(source: str | None, default: str = "text") -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", (source or "").strip())
    return cleaned[:128] or default


class ScanService:
    def __init__(self, settings: Settings, db: Database) -> None:
        self.settings = settings
        self.db = db
        self.scorer = ModelScorer(device=settings.device)
        self.model_loaded = False
        self.model_error: str | None = None
        self.model_version: str | None = None
        self.device = str(settings.device)
        self._model_lock = threading.Lock()
        self._csv = DecisionLogger(settings.log_dir, settings.enable_logging, settings.preview_chars)

    # ------------------------------------------------------------- lifecycle
    def _model_path(self) -> Path | None:
        if self.settings.model_dir:
            path = Path(self.settings.model_dir)
            return path if path.is_absolute() else (ROOT / path)
        return resolve_model_path()

    def load(self) -> str:
        try:
            path = self._model_path()
            if not path or not Path(path).exists():
                raise FileNotFoundError(
                    "No trained model found. Train a model or set WALLDICT_MODEL_DIR."
                )
            loaded = self.scorer.load(path)
            self.model_version = Path(loaded).name
            self.device = str(self.scorer.device)
            with self._model_lock:
                self.scorer.malicious_probability("warmup")
            self.model_loaded = True
            self.model_error = None
            return loaded
        except Exception as exc:
            self.model_loaded = False
            self.model_error = str(exc)
            raise

    # ---------------------------------------------------------------- scoring
    def _require_loaded(self) -> None:
        if not self.model_loaded:
            raise ModelUnavailable(f"Model not loaded: {self.model_error or 'unknown error'}")

    def scan_text(self, text: str, key_id: str, source: str = "text") -> dict[str, Any]:
        self._require_loaded()
        return self._score_and_record(text, key_id=key_id, source=_clean_source(source))

    def scan_file(
        self, filename: str | None, content_type: str | None, data: bytes, key_id: str
    ) -> dict[str, Any]:
        self._require_loaded()
        started = time.perf_counter()
        safe_name = _safe_filename(filename)
        extraction = extract_file(filename or "upload", content_type, data, self.settings)
        source = _clean_source(f"file:{safe_name[-60:]}", default="file:upload")
        file_info = {
            "name": safe_name,
            "content_type": content_type or "application/octet-stream",
            "bytes": len(data),
            "kind": extraction.kind,
            "ocr_used": extraction.ocr_used,
        }

        if not extraction.text.strip() and extraction.coverage == "none":
            # We could not read the file: never report it as clean.
            latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
            warnings = list(extraction.warnings) or ["No readable content could be extracted."]
            result = {
                "scan_id": uuid.uuid4().hex[:16],
                "source": source,
                "status": "review",
                "malicious": False,
                "risk_score": 0.0,
                "model_probability": 0.0,
                "rule_score": 0.0,
                "rule_hits": [],
                "thresholds": {
                    "pass": self.settings.pass_threshold,
                    "block": self.settings.block_threshold,
                },
                "extracted_text": "",
                "text_hash": text_hash(""),
                "latency_ms": latency_ms,
                "coverage": "none",
                "warnings": warnings,
                "model_version": self.model_version,
                "file": file_info,
                "message": "No readable content could be extracted; manual review required.",
            }
            self._persist(result, "", key_id)
            return result

        return self._score_and_record(
            extraction.text,
            key_id=key_id,
            source=source,
            started_at=started,
            coverage=extraction.coverage,
            warnings=extraction.warnings,
            file_info=file_info,
        )

    def _score_and_record(
        self,
        text: str,
        *,
        key_id: str,
        source: str,
        started_at: float | None = None,
        coverage: str = "full",
        warnings: list[str] | None = None,
        file_info: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        started = started_at if started_at is not None else time.perf_counter()
        rule_value, hits = rule_score(text)
        with self._model_lock:
            model_probability = float(self.scorer.malicious_probability(text))
        risk = min(1.0, (model_probability + rule_value) / 2 + 0.3 * max(model_probability, rule_value))
        risk = round(risk, 4)

        if risk >= self.settings.block_threshold:
            status = "blocked"
        elif risk >= self.settings.pass_threshold:
            status = "review"
        else:
            status = "allowed"

        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)
        result: dict[str, Any] = {
            "scan_id": uuid.uuid4().hex[:16],
            "source": source,
            "status": status,
            "malicious": status == "blocked",
            "risk_score": risk,
            "model_probability": round(model_probability, 4),
            "rule_score": round(float(rule_value), 4),
            "rule_hits": hits,
            "thresholds": {
                "pass": self.settings.pass_threshold,
                "block": self.settings.block_threshold,
            },
            "extracted_text": text[:PREVIEW_CHARS] + "..." if len(text) > PREVIEW_CHARS else text,
            "text_hash": text_hash(text),
            "latency_ms": latency_ms,
            "coverage": coverage,
            "warnings": list(warnings or []),
            "model_version": self.model_version,
        }
        if file_info is not None:
            result["file"] = file_info
        self._persist(result, text, key_id)
        return result

    def _persist(self, result: dict[str, Any], text: str, key_id: str) -> None:
        preview = " ".join(text.split())[: self.settings.preview_chars]
        self.db.add_audit_event(
            event_id=result["scan_id"],
            key_id=key_id,
            kind="scan",
            source=result.get("source"),
            status=result["status"],
            risk_score=result["risk_score"],
            model_probability=result.get("model_probability"),
            rule_hits=result.get("rule_hits", []),
            latency_ms=result.get("latency_ms", 0),
            request={"text_hash": result.get("text_hash"), "text_preview": preview, "source": result.get("source")},
            response=result,
        )
        self.db.increment_usage(key_id, current_month(), result["status"])
        self._csv.log_decision(
            source=result.get("source") or "text",
            text=text,
            risk=result["risk_score"],
            model_probability=result.get("model_probability") or 0.0,
            hits=result.get("rule_hits", []),
            status=result["status"],
            latency_ms=result.get("latency_ms", 0.0),
        )

    # -------------------------------------------------------------- reporting
    def feedback(self, key_id: str, text: str, label: int, reason: str = "manual") -> dict[str, Any]:
        cleaned = (text or "").strip()
        if label not in (0, 1):
            raise ValueError("label must be 0 or 1")
        if not cleaned:
            raise ValueError("text is empty")
        safe_reason = (reason or "manual")[:120]
        self.db.add_feedback(key_id, cleaned, int(label), safe_reason)
        self._csv.log_feedback(cleaned, int(label), safe_reason)
        return {"ok": True, "queued": True, "label": int(label)}

    def review_queue(self, key_id: str, limit: int = 100) -> dict[str, Any]:
        limit = max(1, min(int(limit), 500))
        samples = self.db.list_scan_reviews(key_id, limit=limit)
        return {"count": len(samples), "samples": samples}

    def stats(self, key_id: str) -> dict[str, Any]:
        groups = self.db.breakdown(key_id, kind="scan")
        by_status = {"blocked": 0, "review": 0, "allowed": 0}
        total = 0
        weighted_latency = 0.0
        for group in groups:
            status = group["status"]
            by_status[status] = by_status.get(status, 0) + group["count"]
            total += group["count"]
            weighted_latency += group["avg_latency_ms"] * group["count"]
        return {
            "total": total,
            "by_status": by_status,
            "block_rate": round(by_status.get("blocked", 0) / total, 4) if total else 0.0,
            "review_rate": round(by_status.get("review", 0) / total, 4) if total else 0.0,
            "avg_latency_ms": round(weighted_latency / total, 2) if total else 0.0,
            "thresholds": {"pass": self.settings.pass_threshold, "block": self.settings.block_threshold},
        }

    # Exposed for tests/ops
    def remaining_quota(self, plan: str, key_id: str) -> int | None:
        monthly = plan_limits(plan)["requests_per_month"]
        if monthly is None:
            return None
        used = self.db.get_usage(key_id, current_month())["requests"]
        return max(int(monthly) - used, 0)
