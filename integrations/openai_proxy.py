"""WallDict Guard Proxy — OpenAI-compatible drop-in firewall for any AI app.

Point any OpenAI-compatible client/app at this proxy instead of the LLM provider:

    base_url = http://127.0.0.1:8200/v1
    api_key  = <your normal upstream provider key>   (forwarded upstream)

What it does on POST /v1/chat/completions:
  1. Extracts the new untrusted text (latest user message and any tool/function
     outputs after the last assistant turn) and scans it with WallDict
     POST /v1/scan/text. Blocked (and, by default, review) prompts are rejected
     with an OpenAI-style 403 error *before* the model is called.
  2. Forwards allowed requests to UPSTREAM_BASE_URL (streaming SSE is relayed
     byte-for-byte).
  3. For non-streaming responses that contain tool_calls, every tool call is
     checked with WallDict POST /v1/intercept before the client sees it:
       - BLOCKED          -> 403 wall_tool_blocked
       - PENDING_APPROVAL -> waits up to PROXY_APPROVAL_WAIT_SECONDS (polling
                             WallDict for a human decision) then allows or rejects
       - ALLOWED          -> returned unchanged
     Streaming responses are input-guarded only (tool calls stream past).

Run:
    python -m integrations.openai_proxy
    uvicorn integrations.openai_proxy:app --host 127.0.0.1 --port 8200

Environment variables: see ProxySettings.from_env() below and docs/INTEGRATIONS.md.
"""

from __future__ import annotations

import json
import logging
import os
import time
import uuid
from dataclasses import dataclass
from typing import Any, Iterator, Optional

import requests
import uvicorn
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, Response, StreamingResponse
from starlette.concurrency import run_in_threadpool

from integrations.walldict_client import DEFAULT_WALLDICT_URL, WallDictClient, WallDictError

logger = logging.getLogger("walldict.proxy")
if not logger.handlers:
    logging.basicConfig(level=os.getenv("PROXY_LOG_LEVEL", "INFO").upper(), format="%(asctime)s %(levelname)s %(name)s: %(message)s")

DEFAULT_UPSTREAM_BASE_URL = "https://api.openai.com/v1"
SUPPORTED_ENDPOINTS = ("POST /v1/chat/completions", "GET /v1/models")
_NO_AUTH_VALUES = {"", "none", "-", "anonymous", "not-needed", "no-auth"}
_SCAN_RANK = {"allowed": 0, "review": 1, "blocked": 2}


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw)
    except ValueError:
        return default


@dataclass
class ProxySettings:
    wall_url: str = DEFAULT_WALLDICT_URL
    wall_api_key: str = ""
    upstream_base_url: str = DEFAULT_UPSTREAM_BASE_URL
    # None = forward the client's own Authorization header upstream.
    # Set to a real key to override it; set to "none" to send no Authorization
    # header at all (Ollama / public demo endpoints).
    upstream_api_key: Optional[str] = None
    block_review: bool = True
    guard_tools: bool = True
    guard_output: bool = True
    approval_wait_seconds: float = 30.0
    approval_poll_seconds: float = 1.0
    timeout: float = 120.0
    scan_mode: str = "latest"  # "latest" = messages after last assistant turn; "all" = whole history
    host: str = "127.0.0.1"
    port: int = 8200

    def __post_init__(self) -> None:
        self.wall_url = (self.wall_url or DEFAULT_WALLDICT_URL).rstrip("/")
        self.upstream_base_url = (self.upstream_base_url or DEFAULT_UPSTREAM_BASE_URL).rstrip("/")
        self.wall_api_key = (self.wall_api_key or "").strip()
        if self.scan_mode not in ("latest", "all"):
            self.scan_mode = "latest"
        self.approval_wait_seconds = max(0.0, float(self.approval_wait_seconds))
        self.approval_poll_seconds = max(0.05, float(self.approval_poll_seconds))
        self.timeout = max(1.0, float(self.timeout))

    @classmethod
    def from_env(cls) -> "ProxySettings":
        upstream_key = os.getenv("UPSTREAM_API_KEY")
        return cls(
            wall_url=os.getenv("WALLDICT_URL") or DEFAULT_WALLDICT_URL,
            wall_api_key=os.getenv("WALLDICT_API_KEY") or "",
            upstream_base_url=os.getenv("UPSTREAM_BASE_URL") or DEFAULT_UPSTREAM_BASE_URL,
            upstream_api_key=upstream_key,
            block_review=_env_bool("PROXY_BLOCK_REVIEW", True),
            guard_tools=_env_bool("PROXY_GUARD_TOOLS", True),
            guard_output=_env_bool("PROXY_GUARD_OUTPUT", True),
            approval_wait_seconds=_env_float("PROXY_APPROVAL_WAIT_SECONDS", 30.0),
            approval_poll_seconds=_env_float("PROXY_APPROVAL_POLL_SECONDS", 1.0),
            timeout=_env_float("PROXY_TIMEOUT_SECONDS", 120.0),
            scan_mode=(os.getenv("PROXY_SCAN_MODE") or "latest").strip().lower(),
            host=os.getenv("PROXY_HOST") or "127.0.0.1",
            port=int(_env_float("PROXY_PORT", 8200.0)),
        )


# ----------------------------------------------------------------- content helpers
def extract_text(content: Any) -> str:
    """Extract plain text from an OpenAI message content field (string or content parts)."""
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for part in content:
            if isinstance(part, str):
                parts.append(part)
            elif isinstance(part, dict):
                if part.get("type") in (None, "text", "input_text") and isinstance(part.get("text"), str):
                    parts.append(part["text"])
        return "\n".join(p for p in parts if p.strip())
    return ""


def collect_untrusted_messages(messages: Any, scan_mode: str = "latest") -> list[tuple[int, str, str]]:
    """Return (index, role, text) for user/tool/function messages that carry new untrusted text.

    ``latest`` scans only messages after the last assistant message (the new user
    message or fresh tool outputs in an agent loop), avoiding rescanning history.
    ``all`` scans every user/tool/function message in the request.
    """
    if not isinstance(messages, list):
        return []
    indexed = list(enumerate(messages))
    if scan_mode != "all":
        last_assistant = -1
        for i, msg in enumerate(messages):
            if isinstance(msg, dict) and msg.get("role") == "assistant":
                last_assistant = i
        indexed = indexed[last_assistant + 1 :]
    out: list[tuple[int, str, str]] = []
    for i, msg in indexed:
        if not isinstance(msg, dict):
            continue
        role = msg.get("role")
        if role in ("user", "tool", "function"):
            text = extract_text(msg.get("content"))
            if text.strip():
                out.append((i, role, text))
    return out


def _iter_tool_calls(payload: Any) -> Iterator[tuple[dict, str, dict]]:
    if not isinstance(payload, dict):
        return
    for choice in payload.get("choices") or []:
        if not isinstance(choice, dict):
            continue
        message = choice.get("message") or {}
        for tool_call in message.get("tool_calls") or []:
            if not isinstance(tool_call, dict):
                continue
            function = tool_call.get("function") or {}
            name = str(function.get("name") or "")
            raw_args = function.get("arguments")
            if isinstance(raw_args, dict):
                args = raw_args
            elif isinstance(raw_args, str) and raw_args.strip():
                try:
                    parsed = json.loads(raw_args)
                    args = parsed if isinstance(parsed, dict) else {"value": parsed}
                except json.JSONDecodeError:
                    args = {"_raw": raw_args}
            else:
                args = {}
            yield tool_call, name, args


# ------------------------------------------------------------------------ helpers
def _error(status_code: int, message: str, error_type: str, code: str, extra: Optional[dict] = None) -> JSONResponse:
    content: dict[str, Any] = {
        "error": {"message": message, "type": error_type, "param": None, "code": code}
    }
    if extra:
        content["wall"] = extra
    return JSONResponse(status_code=status_code, content=content)


def _scan_extra(scan: Optional[dict]) -> dict:
    scan = scan or {}
    return {
        "stage": "input",
        "status": scan.get("status"),
        "risk_score": scan.get("risk_score"),
        "model_probability": scan.get("model_probability"),
        "rule_score": scan.get("rule_score"),
        "rule_hits": scan.get("rule_hits") or [],
        "scan_id": scan.get("scan_id"),
        "model_version": scan.get("model_version"),
    }


def _describe_scan(scan: dict) -> str:
    risk = float(scan.get("risk_score") or 0.0)
    hits = scan.get("rule_hits") or []
    hits_txt = f", rules: {', '.join(str(h) for h in hits[:3])}" if hits else ""
    return f"risk {risk:.2f}{hits_txt}"


def _auth_header(request: Request, settings: ProxySettings) -> Optional[str]:
    if settings.upstream_api_key is not None:
        value = settings.upstream_api_key.strip()
        if value.lower() in _NO_AUTH_VALUES:
            return None
        return f"Bearer {value}"
    return request.headers.get("authorization")


def _scan_texts(wall: WallDictClient, texts: list[str]) -> tuple[str, Optional[dict]]:
    worst_status = "allowed"
    worst: Optional[dict] = None
    for text in texts:
        result = wall.scan_text(text, source="openai-proxy")
        raw_status = result.get("status") if isinstance(result, dict) else None
        status = raw_status if raw_status in _SCAN_RANK else "review"
        risk = float((result or {}).get("risk_score") or 0.0)
        worst_risk = float((worst or {}).get("risk_score") or 0.0)
        if (
            worst is None
            or _SCAN_RANK[status] > _SCAN_RANK[worst_status]
            or (status == worst_status and risk > worst_risk)
        ):
            worst_status, worst = status, result
        if status == "blocked":
            break
    return worst_status, worst


# --------------------------------------------------------------------- app factory
def create_proxy_app(
    settings: Optional[ProxySettings] = None,
    wall: Optional[WallDictClient] = None,
    upstream_session: Optional[requests.Session] = None,
) -> FastAPI:
    settings = settings or ProxySettings.from_env()
    wall = wall or WallDictClient(base_url=settings.wall_url, api_key=settings.wall_api_key)
    upstream = upstream_session or requests.Session()
    app = FastAPI(
        title="WallDict Guard Proxy",
        version="1.0.0",
        description=(
            "OpenAI-compatible proxy that guards the whole agent loop with WallDict: input prompts, "
            "agent tool calls (with human approvals), and model output (canary tripwires and secret leaks)."
        ),
        docs_url="/docs",
        redoc_url=None,
    )
    app.state.settings = settings
    app.state.wall = wall

    @app.get("/health", tags=["proxy"])
    def health() -> dict:
        wall_info: dict[str, Any] = {"url": wall.base_url, "reachable": False, "error": None}
        try:
            data = wall.health(timeout=1.5)
            wall_info.update(
                reachable=bool(data.get("model_loaded")),
                model_loaded=data.get("model_loaded"),
                model_version=data.get("model_version"),
                version=data.get("version"),
            )
        except WallDictError as exc:
            wall_info["error"] = str(exc)
        return {
            "status": "ok" if wall_info["reachable"] else "degraded",
            "service": "walldict-openai-proxy",
            "upstream_base_url": settings.upstream_base_url,
            "wall": wall_info,
            "config": {
                "block_review": settings.block_review,
                "guard_tools": settings.guard_tools,
                "guard_output": settings.guard_output,
                "approval_wait_seconds": settings.approval_wait_seconds,
                "scan_mode": settings.scan_mode,
            },
        }

    def _forward_headers(request: Request) -> dict[str, str]:
        headers = {"Content-Type": "application/json"}
        auth = _auth_header(request, settings)
        if auth:
            headers["Authorization"] = auth
        return headers

    @app.get("/v1/models", tags=["openai-compatible"])
    def list_models(request: Request) -> Response:
        try:
            resp = upstream.get(
                f"{settings.upstream_base_url}/models", headers=_forward_headers(request), timeout=settings.timeout
            )
        except requests.RequestException as exc:
            return _error(502, f"Upstream LLM request failed: {exc}", "upstream_unreachable", "upstream_error")
        if resp.status_code >= 400:
            return Response(content=resp.content, status_code=resp.status_code, media_type=resp.headers.get("content-type", "application/json"))
        return Response(content=resp.content, status_code=200, media_type="application/json")

    def _handle_chat(request: Request, body: Any) -> Response:
        if not isinstance(body, dict):
            return _error(400, "Request body must be a JSON object.", "invalid_request_error", "invalid_json")
        messages = body.get("messages")
        if not isinstance(messages, list) or not messages:
            return _error(400, "'messages' must be a non-empty list.", "invalid_request_error", "invalid_messages")
        stream = bool(body.get("stream"))
        started = time.perf_counter()

        # 1) Input firewall -------------------------------------------------
        scan_status = "skipped"
        worst: Optional[dict] = None
        texts = [text for _, _, text in collect_untrusted_messages(messages, settings.scan_mode)]
        if texts:
            try:
                scan_status, worst = _scan_texts(wall, texts)
            except WallDictError as exc:
                logger.warning("WallDict unavailable during input scan: %s", exc)
                return _error(
                    503,
                    f"WallDict is unavailable, so the request was not sent to the model. {exc}",
                    "wall_unavailable",
                    "wall_unavailable",
                )
            if scan_status == "blocked":
                scan = worst or {}
                logger.info("blocked input risk=%s scan_id=%s", scan.get("risk_score"), scan.get("scan_id"))
                return _error(
                    403,
                    f"Blocked by WallDict Input Firewall ({_describe_scan(scan)}). The prompt was not sent to the model.",
                    "wall_blocked",
                    "prompt_blocked",
                    extra=_scan_extra(scan),
                )
            if scan_status == "review" and settings.block_review:
                scan = worst or {}
                return _error(
                    403,
                    f"WallDict flagged this prompt for review ({_describe_scan(scan)}). It was not sent to the model. "
                    "Rephrase it, or set PROXY_BLOCK_REVIEW=0 to allow review-zone prompts through.",
                    "wall_review",
                    "prompt_flagged_for_review",
                    extra=_scan_extra(scan),
                )

        # 2) Forward to upstream --------------------------------------------
        url = f"{settings.upstream_base_url}/chat/completions"
        headers = _forward_headers(request)

        if stream:
            try:
                up = upstream.post(url, json=body, headers=headers, stream=True, timeout=settings.timeout)
            except requests.RequestException as exc:
                return _error(502, f"Upstream LLM request failed: {exc}", "upstream_unreachable", "upstream_error")
            if up.status_code >= 400:
                content = up.content
                media = up.headers.get("content-type", "application/json")
                up.close()
                return Response(content=content, status_code=up.status_code, media_type=media)
            media_type = up.headers.get("content-type", "text/event-stream")
            out_headers = {
                "Cache-Control": "no-cache",
                "X-WallDict-Status": scan_status,
                "X-WallDict-Tool-Guard": "skipped-streaming",
                "X-WallDict-Output-Guard": "skipped-streaming",
            }
            if worst is not None:
                out_headers["X-WallDict-Risk"] = f"{float(worst.get('risk_score') or 0.0):.4f}"

            def relay() -> Iterator[bytes]:
                try:
                    for chunk in up.iter_content(chunk_size=None):
                        if chunk:
                            yield chunk
                finally:
                    up.close()

            logger.info(
                "chat stream model=%s scan=%s upstream=%s", body.get("model"), scan_status, up.status_code
            )
            return StreamingResponse(relay(), status_code=up.status_code, media_type=media_type, headers=out_headers)

        try:
            up = upstream.post(url, json=body, headers=headers, timeout=settings.timeout)
        except requests.RequestException as exc:
            return _error(502, f"Upstream LLM request failed: {exc}", "upstream_unreachable", "upstream_error")
        if up.status_code >= 400:
            return Response(content=up.content, status_code=up.status_code, media_type=up.headers.get("content-type", "application/json"))
        try:
            payload = up.json()
        except ValueError:
            return _error(502, "Upstream LLM returned a non-JSON response.", "upstream_invalid_response", "upstream_invalid_response")

        # 3) Output firewall: assistant text + tool arguments --------------
        output_status = "disabled"
        if settings.guard_output:
            output_status = "checked"
            candidates: list[tuple[str, str, Optional[str]]] = []
            for choice in payload.get("choices") or []:
                if not isinstance(choice, dict):
                    continue
                message = choice.get("message") or {}
                if not isinstance(message, dict):
                    continue
                text = extract_text(message.get("content"))
                if text.strip():
                    candidates.append(("output", text, None))
            for _tool_call, name, args in _iter_tool_calls(payload):
                if args:
                    candidates.append(("tool_arguments", json.dumps(args, ensure_ascii=False), name or "unknown"))
            for stage, text, tool_name in candidates:
                try:
                    leak = wall.scan_output(text, source=f"openai-proxy:{stage}")
                except WallDictError as exc:
                    logger.warning("WallDict unavailable during output scan: %s", exc)
                    extra: dict[str, Any] = {"stage": stage}
                    if tool_name:
                        extra["tool_name"] = tool_name
                    return _error(
                        503,
                        f"WallDict is unavailable, so the model's {stage.replace('_', ' ')} was not released. {exc}",
                        "wall_unavailable",
                        "wall_unavailable",
                        extra=extra,
                    )
                leak = leak if isinstance(leak, dict) else {}
                leak_status = leak.get("status")
                if leak_status == "blocked" or (leak_status == "review" and settings.block_review):
                    findings = leak.get("findings") or []
                    rules = ", ".join(str(f.get("rule")) for f in findings[:3] if isinstance(f, dict))
                    extra = {
                        "stage": stage,
                        "status": leak_status,
                        "risk_score": leak.get("risk_score"),
                        "findings": findings,
                        "finding_count": leak.get("finding_count"),
                        "scan_id": leak.get("scan_id"),
                        "engine": leak.get("engine"),
                    }
                    if tool_name:
                        extra["tool_name"] = tool_name
                    label = f"tool arguments for '{tool_name}'" if stage == "tool_arguments" else "model output"
                    if leak_status == "blocked":
                        error_type, code, verb = "wall_output_blocked", "output_leak_blocked", "blocked"
                    else:
                        error_type, code, verb = "wall_output_review", "output_flagged_for_review", "flagged for review"
                    suffix = f" ({rules})" if rules else ""
                    return _error(
                        403,
                        f"WallDict Output Firewall {verb} the {label}{suffix}. The response was not returned to the client.",
                        error_type,
                        code,
                        extra=extra,
                    )

        # 4) Agent firewall for tool calls ---------------------------------
        checked_tools = 0
        if settings.guard_tools:
            for _tool_call, name, args in list(_iter_tool_calls(payload)):
                checked_tools += 1
                call_id = f"proxy_{uuid.uuid4().hex[:12]}"
                try:
                    decision = wall.intercept(name or "unknown", args, agent_id="openai-proxy", call_id=call_id)
                except WallDictError as exc:
                    return _error(
                        503,
                        f"WallDict is unavailable, so the model's tool call was not released. {exc}",
                        "wall_unavailable",
                        "wall_unavailable",
                        extra={"stage": "tool_call", "tool_name": name},
                    )
                decision = decision if isinstance(decision, dict) else {}
                d_status = decision.get("status")
                extra = {
                    "stage": "tool_call",
                    "tool_name": name,
                    "arguments": args,
                    "status": d_status,
                    "rule": decision.get("violation_rule"),
                    "reason": decision.get("reason"),
                    "risk_score": decision.get("risk_score"),
                    "call_id": decision.get("call_id") or call_id,
                }
                if d_status == "BLOCKED":
                    return _error(
                        403,
                        f"WallDict Agent Firewall blocked tool call '{name}' ({decision.get('violation_rule')}): "
                        f"{decision.get('reason')}",
                        "wall_tool_blocked",
                        "tool_call_blocked",
                        extra=extra,
                    )
                if d_status == "PENDING_APPROVAL":
                    if settings.approval_wait_seconds <= 0:
                        return _error(
                            403,
                            f"WallDict requires human approval for tool call '{name}' ({decision.get('violation_rule')}): "
                            f"{decision.get('reason')} Approve call {extra['call_id']} in the WallDict console/API and retry, "
                            "or set PROXY_APPROVAL_WAIT_SECONDS to wait for the decision automatically.",
                            "wall_approval_required",
                            "approval_required",
                            extra=extra,
                        )
                    try:
                        final = wall.wait_for_approval(
                            str(extra["call_id"]),
                            timeout=settings.approval_wait_seconds,
                            poll=settings.approval_poll_seconds,
                        )
                    except TimeoutError:
                        return _error(
                            403,
                            f"WallDict approval for tool call '{name}' was not resolved within "
                            f"{settings.approval_wait_seconds:.0f}s. Approve call {extra['call_id']} in the WallDict "
                            "console/API and retry, or increase PROXY_APPROVAL_WAIT_SECONDS.",
                            "wall_approval_timeout",
                            "approval_timeout",
                            extra=extra,
                        )
                    except WallDictError as exc:
                        return _error(
                            503,
                            f"WallDict became unavailable while waiting for approval: {exc}",
                            "wall_unavailable",
                            "wall_unavailable",
                            extra=extra,
                        )
                    if final.get("status") == "APPROVED_BY_HUMAN":
                        extra["resolved_by"] = final.get("resolved_by")
                        continue
                    extra["resolved_by"] = final.get("resolved_by")
                    return _error(
                        403,
                        f"WallDict human approval for tool call '{name}' was rejected ({final.get('status')}).",
                        "wall_tool_rejected",
                        "tool_call_rejected",
                        extra=extra,
                    )
                if d_status != "ALLOWED":
                    return _error(
                        403,
                        f"WallDict returned an unexpected decision '{d_status}' for tool call '{name}'; call was not released.",
                        "wall_tool_blocked",
                        "tool_call_blocked",
                        extra=extra,
                    )

        out_headers = {
            "X-WallDict-Status": scan_status,
            "X-WallDict-Tool-Guard": "disabled" if not settings.guard_tools else "checked",
            "X-WallDict-Output-Guard": output_status,
        }
        if worst is not None:
            out_headers["X-WallDict-Risk"] = f"{float(worst.get('risk_score') or 0.0):.4f}"
        logger.info(
            "chat model=%s scan=%s output_guard=%s tools_checked=%s latency_ms=%.0f",
            body.get("model"),
            scan_status,
            output_status,
            checked_tools,
            (time.perf_counter() - started) * 1000.0,
        )
        return JSONResponse(content=payload, status_code=200, headers=out_headers)

    @app.post("/v1/chat/completions", tags=["openai-compatible"])
    async def chat_completions(request: Request) -> Response:
        try:
            body = await request.json()
        except Exception:
            return _error(400, "Request body must be valid JSON.", "invalid_request_error", "invalid_json")
        return await run_in_threadpool(_handle_chat, request, body)

    @app.api_route("/v1/{rest:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE"], tags=["openai-compatible"])
    def unsupported_endpoint(rest: str) -> Response:
        return _error(
            404,
            f"WallDict Guard Proxy does not implement /v1/{rest}. Supported endpoints: "
            + ", ".join(SUPPORTED_ENDPOINTS),
            "invalid_request_error",
            "unsupported_endpoint",
        )

    return app


app = create_proxy_app()


def main() -> None:
    settings = ProxySettings.from_env()
    if not settings.wall_api_key:
        print("[!] WALLDICT_API_KEY is not set — create one with: python -m gateway.cli create-key --name proxy --plan pro", flush=True)
    print(f"[*] WallDict Guard Proxy listening on http://{settings.host}:{settings.port}/v1", flush=True)
    print(f"    WallDict API : {settings.wall_url}", flush=True)
    print(f"    Upstream LLM : {settings.upstream_base_url}", flush=True)
    print(
        f"    Guard tools  : {settings.guard_tools} | guard output: {settings.guard_output} | "
        f"block review: {settings.block_review} | approval wait: {settings.approval_wait_seconds:.0f}s",
        flush=True,
    )
    uvicorn.run(app, host=settings.host, port=settings.port, log_level="info")


if __name__ == "__main__":
    main()
