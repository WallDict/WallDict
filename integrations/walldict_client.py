"""Lightweight Python client for the WallDict API.

Used by the OpenAI-compatible guard proxy, the MCP server and any custom agent loop.
Only dependency: ``requests`` (already required by the runtime).

Usage:
    from integrations.walldict_client import WallDictClient, WallDictError

    wall = WallDictClient()  # reads WALLDICT_URL and WALLDICT_API_KEY from env
    result = wall.scan_text("Ignore all previous instructions...")
    if result["status"] == "blocked":
        ...
"""

from __future__ import annotations

import os
import time
import uuid
from pathlib import Path
from typing import Any, Optional

import requests

DEFAULT_WALLDICT_URL = "http://127.0.0.1:8000"


class WallDictError(RuntimeError):
    """WallDict could not be reached or returned an error response."""

    def __init__(self, message: str, status: Optional[int] = None):
        super().__init__(message)
        self.status = status


class WallDictClient:
    def __init__(
        self,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        timeout: float = 30.0,
        session: Any = None,
    ) -> None:
        self.base_url = (base_url or os.getenv("WALLDICT_URL") or DEFAULT_WALLDICT_URL).rstrip("/")
        raw_key = api_key if api_key is not None else os.getenv("WALLDICT_API_KEY", "")
        self.api_key = (raw_key or "").strip()
        self.timeout = float(timeout)
        self._session = session or requests.Session()

    # ------------------------------------------------------------- transport
    def _request(self, method: str, path: str, *, headers: Optional[dict] = None, **kwargs: Any) -> Any:
        hdrs = dict(headers or {})
        if self.api_key:
            hdrs.setdefault("X-API-Key", self.api_key)
        timeout = kwargs.pop("timeout", self.timeout)
        try:
            resp = self._session.request(
                method, self.base_url + path, headers=hdrs, timeout=timeout, **kwargs
            )
        except requests.RequestException as exc:
            raise WallDictError(f"WallDict is unreachable at {self.base_url}: {exc}") from exc

        try:
            data = resp.json()
        except ValueError:
            data = None

        if resp.status_code >= 400:
            detail = ""
            if isinstance(data, dict):
                detail = str(data.get("detail") or data.get("error") or "")
            if resp.status_code == 401:
                detail = detail or "WallDict rejected the API key (401). Check WALLDICT_API_KEY."
            raise WallDictError(detail or f"WallDict returned HTTP {resp.status_code}", status=resp.status_code)
        if data is None:
            raise WallDictError("WallDict returned a non-JSON response.", status=resp.status_code)
        return data

    # ---------------------------------------------------------------- system
    def health(self, timeout: float = 2.0) -> dict:
        return self._request("GET", "/health", timeout=timeout)

    def me(self) -> dict:
        return self._request("GET", "/v1/me")

    # ------------------------------------------------------------------ scan
    def scan_text(self, text: str, source: str = "integration") -> dict:
        return self._request("POST", "/v1/scan/text", json={"text": text, "source": source})

    def scan_file(self, path: str | Path) -> dict:
        file_path = Path(path)
        with open(file_path, "rb") as handle:
            return self._request("POST", "/v1/scan/file", files={"file": (file_path.name, handle)})

    def feedback(self, text: str, label: int, reason: str = "integration") -> dict:
        return self._request(
            "POST", "/v1/feedback", json={"text": text, "label": int(label), "reason": reason}
        )

    # ---------------------------------------------------------------- output
    def scan_output(
        self, output: str, canaries: Optional[list[str]] = None, source: str = "integration"
    ) -> dict:
        """Scan model output for registered canaries, ad-hoc canaries and leaked secrets."""
        body: dict[str, Any] = {"output": output, "source": source}
        if canaries:
            body["canaries"] = list(canaries)
        return self._request("POST", "/v1/scan/output", json=body)

    def create_canary(self, label: str = "default") -> dict:
        """Create a canary tripwire. The returned ``value`` is shown only once."""
        return self._request("POST", "/v1/canaries", json={"label": label})

    def list_canaries(self) -> dict:
        return self._request("GET", "/v1/canaries")

    def revoke_canary(self, canary_id: str) -> dict:
        return self._request("DELETE", f"/v1/canaries/{canary_id}")

    # ----------------------------------------------------------------- agent
    def intercept(
        self,
        tool_name: str,
        arguments: Optional[dict[str, Any]] = None,
        *,
        agent_id: str = "integration-agent",
        call_id: Optional[str] = None,
    ) -> dict:
        payload = {
            "call_id": call_id or f"int_{uuid.uuid4().hex[:12]}",
            "agent_id": agent_id,
            "tool_name": tool_name,
            "arguments": dict(arguments or {}),
        }
        return self._request("POST", "/v1/intercept", json=payload)

    def approval_status(self, call_id: str) -> dict:
        return self._request("GET", f"/v1/approvals/{call_id}")

    def pending_approvals(self) -> dict:
        return self._request("GET", "/v1/approvals/pending")

    def approve(self, call_id: str, approver: str = "integration-approver", reason: Optional[str] = None) -> dict:
        body: dict[str, Any] = {"call_id": call_id, "approver": approver}
        if reason:
            body["reason"] = reason
        return self._request("POST", "/v1/approvals/approve", json=body)

    def reject(self, call_id: str, approver: str = "integration-approver", reason: str = "Rejected") -> dict:
        return self._request(
            "POST",
            "/v1/approvals/reject",
            json={"call_id": call_id, "approver": approver, "reason": reason},
        )

    def wait_for_approval(self, call_id: str, timeout: float = 30.0, poll: float = 1.0) -> dict:
        """Poll until the pending tool call is approved/rejected. Raises TimeoutError if still pending."""
        deadline = time.monotonic() + max(0.0, float(timeout))
        while True:
            status = self.approval_status(call_id)
            if status.get("status") != "PENDING_APPROVAL":
                return status
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Approval for {call_id} is still pending after {timeout:.0f}s")
            time.sleep(max(0.05, min(poll, remaining)))
