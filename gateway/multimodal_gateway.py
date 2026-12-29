"""WallDict production API gateway.

Unified AI firewall:
  * Input firewall  -> /v1/scan/text, /v1/scan/file   (rules + DistilBERT v3, OCR/PDF/DOCX)
  * Agent firewall  -> /v1/intercept + /v1/approvals  (tool-call policy + human-in-the-loop)
  * Output firewall -> /v1/scan/output + /v1/canaries (canary tripwires + secret-leak detection)
  * Platform        -> API keys, plans, quotas, usage, persistent audit trail, admin API
  * Legacy          -> /v3/* and /v2/* endpoints kept for existing scripts

Run:  uvicorn gateway.multimodal_gateway:app --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Annotated, Any, Optional

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool

from gateway.agent_firewall import InspectionResult, ToolCallFirewall, ToolCallRequest
from gateway.auth import RateLimiter, Principal, enforce_billable, get_principal, require_admin
from gateway.config import PLANS, Settings, plan_limits
from gateway.db import Database, current_month
from gateway.extraction import ExtractionError, UnsupportedFileType
from gateway.leak_detector import MAX_CUSTOM_CANARIES, MIN_CUSTOM_CANARY_LEN
from gateway.output_service import CanaryLimitReached, OutputFirewall
from gateway.scan_service import ModelUnavailable, ScanService

VERSION = "4.1.0"
logger = logging.getLogger("walldict")

TAGS_METADATA = [
    {"name": "scan", "description": "Input Firewall: prompt-injection scanning for text and uploaded files."},
    {"name": "agent", "description": "Agent Firewall: execution-layer policy for AI agent tool calls with human approvals."},
    {"name": "output", "description": "Output Firewall: canary tripwires and secret-leak scanning for model output."},
    {"name": "account", "description": "Key info, usage and aggregate stats."},
    {"name": "audit", "description": "Persistent per-key audit trail."},
    {"name": "admin", "description": "Key management (requires X-Admin-Key)."},
    {"name": "legacy", "description": "Backwards-compatible v2/v3 endpoints (same auth)."},
    {"name": "system", "description": "Health and readiness."},
]


class ScanTextRequest(BaseModel):
    text: str = Field(min_length=1, max_length=1_000_000)
    source: Optional[str] = Field(default=None, max_length=128)


class FeedbackRequest(BaseModel):
    text: str = Field(min_length=1, max_length=10_000)
    label: int = Field(ge=0, le=1)
    reason: str = Field(default="manual", max_length=120)


class CreateKeyRequest(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    plan: str = Field(default="free")


class UpdateKeyRequest(BaseModel):
    plan: str = Field(...)


class ApprovalAction(BaseModel):
    call_id: str = Field(min_length=1, max_length=64)
    approver: str = Field(default="security_ops_admin", max_length=80)
    reason: Optional[str] = Field(default=None, max_length=500)


class OutputScanRequest(BaseModel):
    output: str = Field(min_length=1, max_length=200_000)
    canaries: Optional[list[Annotated[str, Field(min_length=MIN_CUSTOM_CANARY_LEN, max_length=200)]]] = Field(
        default=None, max_length=MAX_CUSTOM_CANARIES
    )
    source: Optional[str] = Field(default=None, max_length=128)


class CanaryCreateRequest(BaseModel):
    label: str = Field(default="default", min_length=1, max_length=80)


def create_app(settings: Optional[Settings] = None) -> FastAPI:
    settings = settings or Settings.from_env()
    db = Database(settings.db_path)
    scans = ScanService(settings, db)
    tools = ToolCallFirewall(db)
    outputs = OutputFirewall(settings, db)
    limiter = RateLimiter()
    dashboard_path = settings.root / "dashboard" / "index.html"

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        try:
            await run_in_threadpool(scans.load)
            logger.info("WallDict model %s loaded on %s", scans.model_version, scans.device)
        except Exception as exc:  # keep server up; scans return 503 until fixed
            logger.error("WallDict model failed to load: %s", exc)
        yield

    app = FastAPI(
        title="WallDict API",
        description=(
            "Unified AI firewall for the whole agent loop: Input Firewall (prompt-injection scanning "
            "for text, documents, images and PDFs), Agent Firewall (execution-layer policy with human "
            "approvals for tool calls) and Output Firewall (canary tripwires and secret-leak detection "
            "for model responses)."
        ),
        version=VERSION,
        lifespan=lifespan,
        openapi_tags=TAGS_METADATA,
    )
    app.state.settings = settings
    app.state.db = db
    app.state.scans = scans
    app.state.tools = tools
    app.state.outputs = outputs
    app.state.rate_limiter = limiter

    origins = ["*"] if "*" in settings.cors_origins else list(settings.cors_origins)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=origins,
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    # ------------------------------------------------------------- helpers
    def _require_model() -> None:
        if not scans.model_loaded:
            raise HTTPException(status_code=503, detail=f"Model not loaded: {scans.model_error or 'unknown error'}")

    def _validate_plan(plan: str) -> None:
        if plan not in PLANS:
            raise HTTPException(status_code=400, detail=f"Unknown plan '{plan}'. Valid plans: {', '.join(PLANS)}")

    def _combined_stats(key_id: str) -> dict[str, Any]:
        by_status: dict[str, int] = {}
        total = 0
        weighted = 0.0
        for group in db.breakdown(key_id):
            count = group["count"]
            by_status[group["status"]] = by_status.get(group["status"], 0) + count
            total += count
            weighted += group["avg_latency_ms"] * count
        return {
            "total": total,
            "by_status": by_status,
            "avg_latency_ms": round(weighted / total, 2) if total else 0.0,
        }

    def _run_feedback(principal: Principal, text: str, label: int, reason: str) -> dict[str, Any]:
        try:
            return scans.feedback(principal.key_id, text, label, reason)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    def _run_text_scan(
        text: str, request: Request, principal: Principal, source: str = "text"
    ) -> dict[str, Any]:
        _require_model()
        enforce_billable(request, principal)
        if len(text) > settings.max_text_chars:
            raise HTTPException(
                status_code=413,
                detail=f"Text exceeds the {settings.max_text_chars:,} character limit.",
            )
        try:
            return scans.scan_text(text, key_id=principal.key_id, source=source)
        except ModelUnavailable as exc:
            raise HTTPException(status_code=503, detail=str(exc))

    async def _run_file_scan(file: UploadFile, request: Request, principal: Principal) -> dict[str, Any]:
        _require_model()
        enforce_billable(request, principal)
        limits = plan_limits(principal.plan)
        max_mb = min(int(limits["max_upload_mb"]), settings.max_upload_mb_cap)
        max_bytes = max_mb * 1024 * 1024
        data = await file.read(max_bytes + 1)
        if len(data) > max_bytes:
            raise HTTPException(
                status_code=413,
                detail=f"File exceeds the {max_mb} MB upload limit on the {principal.plan} plan.",
            )
        try:
            return await run_in_threadpool(
                scans.scan_file, file.filename or "upload", file.content_type, data, principal.key_id
            )
        except UnsupportedFileType as exc:
            raise HTTPException(status_code=415, detail=str(exc))
        except ExtractionError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        except ModelUnavailable as exc:
            raise HTTPException(status_code=503, detail=str(exc))

    # -------------------------------------------------------------- system
    @app.get("/health", tags=["system"])
    def health() -> dict[str, Any]:
        db_ok = db.ping()
        return {
            "status": "ok" if (db_ok and scans.model_loaded) else "degraded",
            "version": VERSION,
            "model_loaded": scans.model_loaded,
            "model_version": scans.model_version,
            "device": scans.device,
            "database": "ok" if db_ok else "error",
            "time": datetime.now(timezone.utc).isoformat(),
        }

    @app.get("/health/ready", tags=["system"])
    def health_ready() -> dict[str, str]:
        if not scans.model_loaded or not db.ping():
            raise HTTPException(status_code=503, detail="Service not ready")
        return {"status": "ready"}

    @app.get("/", include_in_schema=False)
    def dashboard() -> HTMLResponse:
        if dashboard_path.exists():
            return HTMLResponse(dashboard_path.read_text(encoding="utf-8"))
        return HTMLResponse("<h1>WallDict API</h1><p>See <a href='/docs'>/docs</a>.</p>")

    @app.get("/dashboard", include_in_schema=False)
    def dashboard_alias() -> HTMLResponse:
        return dashboard()

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon() -> Response:
        return Response(status_code=204)

    # ---------------------------------------------------------------- scan
    @app.post("/v1/scan/text", tags=["scan"])
    def scan_text(req: ScanTextRequest, request: Request, principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        """Scan a text prompt for prompt injection / jailbreak attempts."""
        return _run_text_scan(req.text, request, principal, source=req.source or "text")

    @app.post("/v1/scan/file", tags=["scan"])
    async def scan_file(
        request: Request,
        file: UploadFile = File(...),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        """Scan an uploaded text/doc/PDF/DOCX/image file (multipart field name: `file`)."""
        return await _run_file_scan(file, request, principal)

    @app.post("/v1/feedback", tags=["scan"])
    def feedback(req: FeedbackRequest, principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        """Submit a human label for a scanned prompt (feeds the retraining loop)."""
        return _run_feedback(principal, req.text, req.label, req.reason)

    # -------------------------------------------------------------- output
    @app.post("/v1/scan/output", tags=["output"])
    def scan_output(
        req: OutputScanRequest, request: Request, principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        """Scan model output (or agent tool arguments) for leaked canaries, secrets and prompt leaks."""
        enforce_billable(request, principal)
        if len(req.output) > settings.max_text_chars:
            raise HTTPException(
                status_code=413,
                detail=f"Output exceeds the {settings.max_text_chars:,} character limit.",
            )
        return outputs.scan(
            req.output, principal.key_id, source=req.source or "output", canaries=req.canaries
        )

    @app.post("/v1/canaries", status_code=201, tags=["output"])
    def create_canary(req: CanaryCreateRequest, principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        """Create a canary tripwire token. The value is returned once and stored only as a hash."""
        try:
            return outputs.create_canary(principal.key_id, req.label, principal.plan)
        except CanaryLimitReached as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    @app.get("/v1/canaries", tags=["output"])
    def list_canaries(principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        """List active canaries for this API key (masked prefixes only)."""
        return outputs.list_canaries(principal.key_id, principal.plan)

    @app.delete("/v1/canaries/{canary_id}", tags=["output"])
    def revoke_canary(canary_id: str, principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        """Revoke a canary tripwire so it is no longer matched."""
        if not outputs.revoke_canary(principal.key_id, canary_id):
            raise HTTPException(status_code=404, detail="Canary not found or already revoked")
        return {"status": "revoked", "id": canary_id}

    # --------------------------------------------------------------- agent
    @app.post("/v1/intercept", response_model=InspectionResult, tags=["agent"])
    def intercept(
        req: ToolCallRequest, request: Request, principal: Principal = Depends(get_principal)
    ) -> InspectionResult:
        """Evaluate an AI agent's tool call before execution."""
        enforce_billable(request, principal)
        return tools.evaluate(req, principal.key_id)

    @app.get("/v1/policies", tags=["agent"])
    def policies(principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        return {"rules": tools.policies()}

    @app.get("/v1/rules", tags=["agent"])
    def rules_alias(principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        return {"rules": tools.policies()}

    @app.get("/v1/approvals/pending", tags=["agent"])
    def pending_approvals(principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        return tools.list_pending(principal.key_id)

    @app.get("/v1/approvals/{call_id}", tags=["agent"])
    def approval_status(call_id: str, principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        """Poll the current decision for a tool call (pending, approved, rejected, allowed, blocked)."""
        result = tools.approval_status(call_id, principal.key_id)
        if result is None:
            raise HTTPException(status_code=404, detail="Call ID not found")
        return result

    @app.post("/v1/approvals/approve", tags=["agent"])
    def approve_tool_call(action: ApprovalAction, principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        result = tools.approve(action.call_id, principal.key_id, action.approver)
        if result is None:
            raise HTTPException(status_code=404, detail="Call ID not found or already processed")
        return {
            "status": "SUCCESS",
            "message": f"Tool call {action.call_id} approved.",
            "data": result,
        }

    @app.post("/v1/approvals/reject", tags=["agent"])
    def reject_tool_call(action: ApprovalAction, principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        result = tools.reject(
            action.call_id, principal.key_id, action.approver, action.reason or "Rejected by Security Ops"
        )
        if result is None:
            raise HTTPException(status_code=404, detail="Call ID not found or already processed")
        return {
            "status": "REJECTED",
            "message": f"Tool call {action.call_id} blocked by human operator.",
            "data": result,
        }

    # ------------------------------------------------------------- account
    @app.get("/v1/me", tags=["account"])
    def me(principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        return {
            "key_id": principal.key_id,
            "name": principal.name,
            "plan": principal.plan,
            "prefix": principal.prefix,
            "limits": plan_limits(principal.plan),
        }

    @app.get("/v1/usage", tags=["account"])
    def usage(principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        month = current_month()
        used = db.get_usage(principal.key_id, month)
        limits = plan_limits(principal.plan)
        monthly = limits["requests_per_month"]
        return {
            "month": month,
            "plan": principal.plan,
            "requests": used["requests"],
            "blocked": used["blocked"],
            "review": used["review"],
            "limits": limits,
            "remaining": None if monthly is None else max(int(monthly) - used["requests"], 0),
        }

    @app.get("/v1/stats", tags=["account"])
    def stats(principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        payload = _combined_stats(principal.key_id)
        payload["thresholds"] = {"pass": settings.pass_threshold, "block": settings.block_threshold}
        payload["model_version"] = scans.model_version
        return payload

    # --------------------------------------------------------------- audit
    @app.get("/v1/audit/logs", tags=["audit"])
    def audit_logs(
        limit: int = 50,
        offset: int = 0,
        status: Optional[str] = None,
        kind: Optional[str] = None,
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        items, total = db.list_audit_events(
            principal.key_id, limit=limit, offset=offset, status=status, kind=kind
        )
        return {"total": total, "limit": limit, "offset": offset, "logs": items}

    # --------------------------------------------------------------- admin
    @app.post("/v1/admin/keys", status_code=201, tags=["admin"], dependencies=[Depends(require_admin)])
    def admin_create_key(body: CreateKeyRequest) -> dict[str, Any]:
        _validate_plan(body.plan)
        record = db.create_api_key(body.name.strip() or "unnamed", body.plan)
        record["limits"] = plan_limits(record["plan"])
        return record

    @app.get("/v1/admin/keys", tags=["admin"], dependencies=[Depends(require_admin)])
    def admin_list_keys() -> dict[str, Any]:
        keys = db.list_api_keys()
        for key in keys:
            key["limits"] = plan_limits(key["plan"])
        return {"keys": keys}

    @app.patch("/v1/admin/keys/{key_id}", tags=["admin"], dependencies=[Depends(require_admin)])
    def admin_update_key(key_id: str, body: UpdateKeyRequest) -> dict[str, Any]:
        _validate_plan(body.plan)
        if not db.set_api_key_plan(key_id, body.plan):
            raise HTTPException(status_code=404, detail="Key not found")
        record = db.get_api_key(key_id)
        assert record is not None
        record["limits"] = plan_limits(record["plan"])
        return record

    @app.delete("/v1/admin/keys/{key_id}", tags=["admin"], dependencies=[Depends(require_admin)])
    def admin_revoke_key(key_id: str) -> dict[str, Any]:
        if not db.revoke_api_key(key_id):
            raise HTTPException(status_code=404, detail="Key not found or already revoked")
        return {"status": "revoked", "id": key_id}

    # -------------------------------------------------------------- legacy
    @app.post("/v3/scan/text", tags=["legacy"])
    def scan_text_v3(
        request: Request, prompt: str = Form(...), principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        return _run_text_scan(prompt, request, principal)

    @app.post("/v2/scan/text", tags=["legacy"])
    def scan_text_v2(
        request: Request, prompt: str = Form(...), principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        return _run_text_scan(prompt, request, principal)

    @app.post("/v3/scan/file", tags=["legacy"])
    async def scan_file_v3(
        request: Request, file: UploadFile = File(...), principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        return await _run_file_scan(file, request, principal)

    @app.post("/v2/scan/file", tags=["legacy"])
    async def scan_file_v2(
        request: Request, file: UploadFile = File(...), principal: Principal = Depends(get_principal)
    ) -> dict[str, Any]:
        return await _run_file_scan(file, request, principal)

    @app.get("/v3/stats", tags=["legacy"])
    def stats_v3(principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        return scans.stats(principal.key_id)

    @app.get("/v3/review-queue", tags=["legacy"])
    def review_queue_v3(limit: int = 100, principal: Principal = Depends(get_principal)) -> dict[str, Any]:
        return scans.review_queue(principal.key_id, limit)

    @app.post("/v3/feedback", tags=["legacy"])
    def feedback_v3(
        prompt: str = Form(...),
        label: int = Form(...),
        reason: str = Form("manual"),
        principal: Principal = Depends(get_principal),
    ) -> dict[str, Any]:
        if len(prompt) > 10_000:
            raise HTTPException(status_code=413, detail="Feedback text exceeds 10,000 characters.")
        return _run_feedback(principal, prompt, label, reason)

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host="127.0.0.1", port=8000)
