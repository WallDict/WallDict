"""Best-effort CSV mirror of scan decisions + explicit human feedback.

Kept compatible with the existing training flywheel (training/nightly_pipeline.py
reads logs/review_queue.csv and logs/decisions.csv). Can be disabled with
WALLDICT_ENABLE_LOGGING=0; SQLite audit remains the source of truth.
"""

from __future__ import annotations

import csv
import hashlib
import threading
from datetime import datetime, timezone
from pathlib import Path

DECISIONS_FIELDS = [
    "timestamp_utc", "source", "text_hash", "text_preview",
    "risk_score", "model_probability", "rule_hits_count", "rule_hits",
    "status", "latency_ms",
]
REVIEW_FIELDS = ["timestamp_utc", "text", "label", "reason"]


def text_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:16]


class DecisionLogger:
    def __init__(self, log_dir: Path, enabled: bool = True, preview_chars: int = 300) -> None:
        self.log_dir = Path(log_dir)
        self.enabled = enabled
        self.preview_chars = preview_chars
        self._lock = threading.Lock()
        self._decisions = self.log_dir / "decisions.csv"
        self._review = self.log_dir / "review_queue.csv"

    def _ensure(self) -> None:
        self.log_dir.mkdir(parents=True, exist_ok=True)
        if not self._decisions.exists():
            with open(self._decisions, "w", newline="", encoding="utf-8") as f:
                csv.DictWriter(f, fieldnames=DECISIONS_FIELDS).writeheader()
        if not self._review.exists():
            with open(self._review, "w", newline="", encoding="utf-8") as f:
                csv.DictWriter(f, fieldnames=REVIEW_FIELDS).writeheader()

    def log_decision(
        self, source: str, text: str, risk: float, model_probability: float,
        hits: list[str], status: str, latency_ms: float,
    ) -> None:
        if not self.enabled:
            return
        try:
            with self._lock:
                self._ensure()
                preview = " ".join(text.split())[: self.preview_chars]
                with open(self._decisions, "a", newline="", encoding="utf-8") as f:
                    csv.DictWriter(f, fieldnames=DECISIONS_FIELDS).writerow({
                        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                        "source": source,
                        "text_hash": text_hash(text),
                        "text_preview": preview,
                        "risk_score": round(float(risk), 4),
                        "model_probability": round(float(model_probability), 4),
                        "rule_hits_count": len(hits),
                        "rule_hits": "|".join(str(h)[:60] for h in hits)[:300],
                        "status": status,
                        "latency_ms": round(float(latency_ms), 2),
                    })
        except Exception as exc:  # pragma: no cover - logging must never break scans
            print(f"[!] decision log failed: {exc}")

    def log_feedback(self, text: str, label: int, reason: str) -> None:
        if not self.enabled:
            return
        try:
            with self._lock:
                self._ensure()
                with open(self._review, "a", newline="", encoding="utf-8") as f:
                    csv.DictWriter(f, fieldnames=REVIEW_FIELDS).writerow({
                        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                        "text": text,
                        "label": int(label),
                        "reason": (reason or "manual")[:120],
                    })
        except Exception as exc:  # pragma: no cover
            print(f"[!] feedback log failed: {exc}")
