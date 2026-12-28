"""API-key authentication, plan limits and the in-memory rate limiter."""

from __future__ import annotations

import hashlib
import math
import secrets
import threading
import time
from collections import deque
from dataclasses import dataclass

from fastapi import Depends, Header, HTTPException, Request

from gateway.config import Settings, plan_limits
from gateway.db import Database, current_month


def hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


@dataclass
class Principal:
    key_id: str
    name: str
    plan: str
    prefix: str

    @property
    def limits(self) -> dict:
        return plan_limits(self.plan)


class RateLimiter:
    """Sliding-window limiter (60s). Per-process; use Redis when running >1 worker."""

    def __init__(self) -> None:
        self._events: dict[str, deque[float]] = {}
        self._lock = threading.Lock()

    def check(self, key_id: str, limit: int, now: float | None = None) -> tuple[bool, int, int]:
        """Returns (allowed, retry_after_seconds, remaining)."""
        now = time.time() if now is None else now
        window_start = now - 60.0
        with self._lock:
            events = self._events.setdefault(key_id, deque())
            while events and events[0] <= window_start:
                events.popleft()
            if len(events) >= limit:
                retry_after = max(1, math.ceil(60.0 - (now - events[0])))
                return False, retry_after, 0
            events.append(now)
            return True, 0, max(0, limit - len(events))

    def reset(self) -> None:
        with self._lock:
            self._events.clear()


def get_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_principal(
    request: Request,
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    authorization: str | None = Header(default=None, alias="Authorization"),
) -> Principal:
    raw = (x_api_key or "").strip()
    if not raw and authorization:
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() == "bearer" and token.strip():
            raw = token.strip()
    if not raw:
        raise HTTPException(
            status_code=401,
            detail="Missing API key. Send it in the X-API-Key header.",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    db: Database = request.app.state.db
    row = db.get_api_key_by_hash(hash_key(raw))
    if not row or row.get("revoked_at"):
        raise HTTPException(
            status_code=401,
            detail="Invalid or revoked API key.",
            headers={"WWW-Authenticate": "ApiKey"},
        )
    db.touch_api_key(row["id"])
    return Principal(key_id=row["id"], name=row["name"], plan=row["plan"], prefix=row["prefix"])


def require_admin(
    x_admin_key: str | None = Header(default=None, alias="X-Admin-Key"),
    settings: Settings = Depends(get_settings),
) -> None:
    if not settings.admin_key:
        raise HTTPException(status_code=503, detail="Admin API is disabled. Set WALLDICT_ADMIN_KEY on the server.")
    if not x_admin_key or not secrets.compare_digest(x_admin_key, settings.admin_key):
        raise HTTPException(status_code=401, detail="Invalid admin key.")


def enforce_billable(request: Request, principal: Principal) -> None:
    """Check per-minute rate limit and monthly quota before running a billable request."""
    settings: Settings = request.app.state.settings
    db: Database = request.app.state.db
    limiter: RateLimiter = request.app.state.rate_limiter
    limits = plan_limits(principal.plan)

    if settings.rate_limit_enabled:
        allowed, retry_after, remaining = limiter.check(principal.key_id, int(limits["requests_per_minute"]))
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail={
                    "code": "rate_limited",
                    "message": (
                        f"Rate limit exceeded ({limits['requests_per_minute']} requests/minute on the "
                        f"{principal.plan} plan). Retry in {retry_after}s."
                    ),
                },
                headers={
                    "Retry-After": str(retry_after),
                    "X-RateLimit-Limit": str(limits["requests_per_minute"]),
                    "X-RateLimit-Remaining": "0",
                },
            )

    monthly = limits["requests_per_month"]
    if monthly is not None:
        used = db.get_usage(principal.key_id, current_month())["requests"]
        if used >= int(monthly):
            raise HTTPException(
                status_code=429,
                detail={
                    "code": "monthly_quota_exceeded",
                    "message": (
                        f"Monthly quota exceeded ({monthly} requests on the {principal.plan} plan). "
                        "Upgrade your plan or wait for the next billing month."
                    ),
                },
            )
