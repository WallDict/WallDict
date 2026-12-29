"""Runtime configuration for the WallDict API (all values overridable via env vars)."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Plan limit profiles (quota tiers). Plans are assigned per API key with the
# CLI or admin API; the names are labels for these limits only.
PLANS: dict[str, dict] = {
    "free": {"requests_per_minute": 30, "requests_per_month": 1_000, "max_upload_mb": 5, "max_canaries": 3},
    "pro": {"requests_per_minute": 300, "requests_per_month": 50_000, "max_upload_mb": 20, "max_canaries": 25},
    "enterprise": {"requests_per_minute": 2_000, "requests_per_month": None, "max_upload_mb": 50, "max_canaries": 100},
}

DEFAULT_PASS_THRESHOLD = 0.30
DEFAULT_BLOCK_THRESHOLD = 0.70


def plan_limits(plan: str) -> dict:
    return PLANS.get(plan, PLANS["free"])


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_int(name: str, default: int, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return max(minimum, int(raw))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    try:
        return float(raw)
    except ValueError:
        return default


def _env_path(name: str, default: Path) -> Path:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    path = Path(raw.strip()).expanduser()
    return path if path.is_absolute() else (ROOT / path)


@dataclass
class Settings:
    root: Path = ROOT
    db_path: Path = ROOT / "data" / "walldict.db"
    log_dir: Path = ROOT / "logs"
    enable_logging: bool = True
    preview_chars: int = 300
    device: str = "cpu"
    model_dir: Path | None = None
    pass_threshold: float = DEFAULT_PASS_THRESHOLD
    block_threshold: float = DEFAULT_BLOCK_THRESHOLD
    admin_key: str | None = None
    cors_origins: tuple[str, ...] = ("*",)
    max_upload_mb_cap: int = 50
    max_text_chars: int = 200_000
    max_extracted_chars: int = 1_000_000
    max_pdf_pages: int = 200
    ocr_enabled: bool = True
    rate_limit_enabled: bool = True

    @classmethod
    def from_env(cls) -> "Settings":
        pass_threshold = _env_float("WALLDICT_PASS_THRESHOLD", DEFAULT_PASS_THRESHOLD)
        block_threshold = _env_float("WALLDICT_BLOCK_THRESHOLD", DEFAULT_BLOCK_THRESHOLD)
        if not (0.0 <= pass_threshold < block_threshold <= 1.0):
            pass_threshold, block_threshold = DEFAULT_PASS_THRESHOLD, DEFAULT_BLOCK_THRESHOLD

        raw_origins = os.getenv("WALLDICT_CORS_ORIGINS", "*")
        origins = tuple(o.strip() for o in raw_origins.split(",") if o.strip()) or ("*",)

        admin_key = (os.getenv("WALLDICT_ADMIN_KEY") or "").strip() or None
        model_dir_raw = (os.getenv("WALLDICT_MODEL_DIR") or "").strip()
        model_dir: Path | None = None
        if model_dir_raw:
            model_dir = Path(model_dir_raw).expanduser()
            if not model_dir.is_absolute():
                model_dir = ROOT / model_dir

        return cls(
            db_path=_env_path("WALLDICT_DB_PATH", ROOT / "data" / "walldict.db"),
            log_dir=_env_path("WALLDICT_LOG_DIR", ROOT / "logs"),
            enable_logging=_env_bool("WALLDICT_ENABLE_LOGGING", True),
            preview_chars=_env_int("WALLDICT_LOG_PREVIEW_CHARS", 300, minimum=32),
            device=(os.getenv("WALLDICT_DEVICE") or "cpu").strip() or "cpu",
            model_dir=model_dir,
            pass_threshold=pass_threshold,
            block_threshold=block_threshold,
            admin_key=admin_key,
            cors_origins=origins,
            max_upload_mb_cap=_env_int("WALLDICT_MAX_UPLOAD_MB", 50, minimum=1),
            max_text_chars=_env_int("WALLDICT_MAX_TEXT_CHARS", 200_000, minimum=1_000),
            max_extracted_chars=_env_int("WALLDICT_MAX_EXTRACTED_CHARS", 1_000_000, minimum=10_000),
            max_pdf_pages=_env_int("WALLDICT_MAX_PDF_PAGES", 200, minimum=1),
            ocr_enabled=_env_bool("WALLDICT_OCR_ENABLED", True),
            rate_limit_enabled=_env_bool("WALLDICT_RATE_LIMIT_ENABLED", True),
        )
