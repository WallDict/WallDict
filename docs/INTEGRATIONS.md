# Integrating WallDict into any AI app

WallDict is an HTTP API, so anything that can make a request can use it. For
the common cases the repo ships three ready-made integrations that share one
client (`integrations/walldict_client.py`, dependency: `requests`, already in
`requirements.txt`):

| Integration | File | Use it when |
|---|---|---|
| **OpenAI-compatible guard proxy** | `integrations/openai_proxy.py` | You want drop-in protection for any OpenAI-SDK app, chat UI, agent framework or local model (Ollama, vLLM, LM Studio) without changing app code |
| **MCP server** | `integrations/mcp_server.py` | You use an MCP client (Claude Desktop, Cursor, Windsurf, …) and want the model to call WallDict tools itself |
| **Python client** | `integrations/walldict_client.py` | You own the agent loop and want explicit calls in code |

**Prerequisites for every option** (run from the repo, with the gateway running):

```powershell
# Terminal 1: start the WallDict gateway (127.0.0.1:8000)
.\.venv\Scripts\Activate.ps1
python -m gateway

# Terminal 2: create an API key (copy the wd_live_... value)
python -m gateway.cli create-key --name "my-app" --plan pro
```

```powershell
$env:WALLDICT_URL = "http://127.0.0.1:8000"
$env:WALLDICT_API_KEY = "wd_live_..."   # the key from above
```

The guard proxy and MCP server read `WALLDICT_URL` and `WALLDICT_API_KEY`
automatically. Every call is billed to that key (plans/quotas/rate limits
apply) and shows up in the console audit trail.

---

## 1. OpenAI-compatible guard proxy

`integrations/openai_proxy.py` is a small FastAPI service that speaks the
OpenAI API and puts WallDict in front of **inputs and outputs**:

```
app / SDK ──▶ Guard Proxy :8200 ──▶ Input Firewall (/v1/scan/text)
                                   ├─ blocked/review → 403, upstream never called
                                   ▼
                              Upstream LLM (OpenAI, Groq, Ollama, …)
                                   ├─ Output Firewall (/v1/scan/output)
                                   │    assistant content + tool-call arguments
                                   ├─ Agent Firewall (/v1/intercept) per tool call
                                   │    ALLOWED → return · BLOCKED → 403
                                   │    PENDING_APPROVAL → wait for human approval
                                   ▼
                              Response (or 403/502/503 error)
```

### Start it

```powershell
.\.venv\Scripts\Activate.ps1

$env:WALLDICT_URL = "http://127.0.0.1:8000"
$env:WALLDICT_API_KEY = "wd_live_..."

# Upstream LLM (default: https://api.openai.com/v1)
$env:UPSTREAM_BASE_URL = "https://api.openai.com/v1"
# Unset  → forwards the client's own Authorization header upstream
# "sk-…" → overrides with this server-side key
# "none" → sends no Authorization header (Ollama, vLLM, Pollinations, …)
$env:UPSTREAM_API_KEY = "sk-..."

python -m integrations.openai_proxy
# → WallDict Guard Proxy listening on http://127.0.0.1:8200/v1
```

Check it:

```bash
curl -s http://127.0.0.1:8200/health
```

### Point your app at it

Any OpenAI SDK / tool that accepts a base URL works. The proxy API key can be
anything non-empty when you configure `UPSTREAM_API_KEY` server-side:

```python
from openai import OpenAI

client = OpenAI(base_url="http://127.0.0.1:8200/v1", api_key="proxy")
resp = client.chat.completions.create(
    model="gpt-4o-mini",            # forwarded to the upstream unchanged
    messages=[{"role": "user", "content": "Explain photosynthesis."}],
)
print(resp.choices[0].message.content)
```

```bash
curl -s http://127.0.0.1:8200/v1/chat/completions \
  -H "Authorization: Bearer proxy" -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Explain photosynthesis."}]}'
```

Local model example (Ollama):

```powershell
$env:UPSTREAM_BASE_URL = "http://127.0.0.1:11434/v1"
$env:UPSTREAM_API_KEY = "none"
python -m integrations.openai_proxy
```

### What is guarded

For `POST /v1/chat/completions`:

1. **Input scan** (before any upstream request). Every `user`, `tool` and
   `function` message is sent to `POST /v1/scan/text` with
   `source="openai-proxy"`. With the default `PROXY_SCAN_MODE=latest` only
   messages after the last `assistant` message are scanned (the new user turn,
   or fresh tool outputs in an agent loop). `all` scans the whole history.
   * `blocked` → HTTP 403 `prompt_blocked`, upstream is **not** called.
   * `review` → HTTP 403 `prompt_flagged_for_review` when `PROXY_BLOCK_REVIEW=1`
     (default); allowed through otherwise.
   * WallDict unreachable → HTTP 503 `wall_unavailable` (fail closed).
2. **Upstream call.** Request JSON is forwarded unchanged. The base URL is
   `UPSTREAM_BASE_URL` + `/chat/completions`. Upstream HTTP errors are passed
   back as-is (status + body).
3. **Streaming** (`"stream": true`): after input scanning the SSE response is
   relayed as-is. Tool-call and output guards are **not** applied to streams
   (headers: `X-WallDict-Tool-Guard: skipped-streaming`,
   `X-WallDict-Output-Guard: skipped-streaming`).
4. **Output scan** (non-streaming, `PROXY_GUARD_OUTPUT=1` default). Every
   assistant `content` text and every tool call's arguments JSON is sent to
   `POST /v1/scan/output` using the proxy's WallDict key (registered canaries
   are matched automatically).
   * blocked / review → HTTP 403 `wall_output_blocked` / `wall_output_review`
     with `wall.stage` = `output` or `tool_arguments`; the response is **not**
     returned to the client.
   * WallDict unreachable → HTTP 503 `wall_unavailable` (fail closed).
   * Review-zone output findings follow `PROXY_BLOCK_REVIEW` (blocked by
     default).
   * See [`docs/OUTPUT_FIREWALL.md`](OUTPUT_FIREWALL.md).
5. **Agent firewall for tool calls** (non-streaming, `PROXY_GUARD_TOOLS=1`
   default). Each entry in `choices[].message.tool_calls[]` is posted to
   `POST /v1/intercept` with `agent_id="openai-proxy"` and a generated
   `call_id`.
   * `ALLOWED` → continue; the original response is returned unchanged.
   * `BLOCKED` → HTTP 403 `tool_call_blocked` with `wall.rule` and `wall.reason`.
   * `PENDING_APPROVAL` → the proxy polls `GET /v1/approvals/{call_id}` for up
     to `PROXY_APPROVAL_WAIT_SECONDS` (default 30 s).
     * Approved (`APPROVED_BY_HUMAN`) → the response is released.
     * Rejected → HTTP 403 `tool_call_rejected`.
     * Still pending after the wait → HTTP 403 `approval_timeout` with the
       `call_id` so the client can retry after a human approves it.
     * `PROXY_APPROVAL_WAIT_SECONDS=0` → immediate HTTP 403
       `approval_required` (non-blocking mode).
   * Human approvers use the console (`/`), `POST /v1/approvals/approve` /
     `/reject`, or `GET /v1/approvals/pending`.
6. **Response headers** on successful non-streaming responses:
   * `X-WallDict-Status`: `allowed` / `review` (input scan status)
   * `X-WallDict-Risk`: input risk score, when a scan happened
   * `X-WallDict-Tool-Guard`: `checked` / `disabled` / `skipped-streaming`
   * `X-WallDict-Output-Guard`: `checked` / `disabled` / `skipped-streaming`

`GET /v1/models` is passed through to the upstream unguarded. Any other
`/v1/*` path returns `404 unsupported_endpoint` (the proxy is a guard, not a
full OpenAI clone; there are no embeddings/images/audio endpoints).

### Proxy environment variables

| Variable | Default | Purpose |
|---|---|---|
| `WALLDICT_URL` | `http://127.0.0.1:8000` | WallDict gateway base URL |
| `WALLDICT_API_KEY` | empty | WallDict API key used for all scans/intercepts |
| `UPSTREAM_BASE_URL` | `https://api.openai.com/v1` | OpenAI-compatible upstream base URL (must expose `/chat/completions` and `/models`) |
| `UPSTREAM_API_KEY` | unset | Unset = forward the client's `Authorization` header. A value = send `Bearer <value>`. Values `none`, `-`, `anonymous`, `not-needed`, `no-auth` or empty = send no `Authorization` header (Ollama / vLLM / Pollinations) |
| `PROXY_BLOCK_REVIEW` | `1` | Treat `review` results from the Input and Output Firewalls as blocked (`0` lets them through) |
| `PROXY_GUARD_TOOLS` | `1` | Run the Agent Firewall on returned tool calls (`0` disables) |
| `PROXY_GUARD_OUTPUT` | `1` | Run the Output Firewall on assistant content and tool-call arguments (`0` disables) |
| `PROXY_APPROVAL_WAIT_SECONDS` | `30` | How long to wait for a human approval before returning `approval_timeout` (`0` = return `approval_required` immediately) |
| `PROXY_APPROVAL_POLL_SECONDS` | `1.0` | Poll interval while waiting for an approval |
| `PROXY_TIMEOUT_SECONDS` | `120` | Upstream HTTP timeout |
| `PROXY_SCAN_MODE` | `latest` | `latest` = scan messages after the last assistant turn; `all` = scan all user/tool/function messages |
| `PROXY_HOST` / `PROXY_PORT` | `127.0.0.1` / `8200` | Bind address of the proxy |

### Proxy error responses

Errors always use the OpenAI shape plus a `wall` object about the firewall
decision:

```json
{
  "error": {"message": "…", "type": "wall_blocked", "param": null, "code": "prompt_blocked"},
  "wall": {"stage": "input", "status": "blocked", "risk_score": 0.94, "rule_hits": ["SEC-SYS-05"], "scan_id": "…"}
}
```

| HTTP | `error.type` | `error.code` | Meaning |
|---|---|---|---|
| 403 | `wall_blocked` | `prompt_blocked` | Input Firewall blocked the prompt |
| 403 | `wall_review` | `prompt_flagged_for_review` | Input scan returned `review` and `PROXY_BLOCK_REVIEW=1` |
| 403 | `wall_output_blocked` | `output_leak_blocked` | Output Firewall found a canary/secret leak in output or tool arguments |
| 403 | `wall_output_review` | `output_flagged_for_review` | Output scan returned `review` and `PROXY_BLOCK_REVIEW=1` |
| 403 | `wall_tool_blocked` | `tool_call_blocked` | Agent Firewall blocked a tool call |
| 403 | `wall_approval_required` | `approval_required` | Tool call needs human approval and `PROXY_APPROVAL_WAIT_SECONDS=0` |
| 403 | `wall_approval_timeout` | `approval_timeout` | Human approval not resolved within the wait window |
| 403 | `wall_tool_rejected` | `tool_call_rejected` | Human rejected the tool call |
| 503 | `wall_unavailable` | `wall_unavailable` | WallDict unreachable/unhealthy; request was not sent upstream / output not released (fail closed) |
| 502 | `upstream_unreachable` | `upstream_error` | Upstream LLM connection failed |
| 502 | `upstream_invalid_response` | `upstream_invalid_response` | Upstream returned non-JSON |
| 400 | `invalid_request_error` | `invalid_json` / `invalid_messages` | Malformed proxy request |
| 404 | `invalid_request_error` | `unsupported_endpoint` | Path not implemented by the proxy |

### Proxy caveats

* Streaming responses: only the input scan is enforced.
* A non-streaming completion makes extra WallDict calls: one per scanned input
  message, one per assistant text, one per tool call with non-empty arguments,
  and one per tool call for `/v1/intercept`. On the `free` plan (30 req/min)
  this adds up quickly — use `pro` or adjust `PROXY_SCAN_MODE`.
* One proxy process holds one `WALLDICT_API_KEY`; canaries and usage belong to
  that key.
* Approvals are resolved by a human/script polling or using the console; the
  proxy itself only waits (default 30 s). If you use `approval_timeout`, retry
  the request after approval — the upstream model call is repeated.
* The proxy listens on `127.0.0.1` by default and has no TLS. Put it behind
  your app or a reverse proxy if it needs to be reachable on a network.

---

## 2. MCP server (stdio)

`integrations/mcp_server.py` is a zero-extra-dependency Model Context Protocol
server over stdio. Add it to any MCP client (Claude Desktop, Cursor, Windsurf,
Cline, …). Example `mcpServers` config:

```json
{
  "mcpServers": {
    "walldict": {
      "command": "C:/path/to/WallDict/.venv/Scripts/python.exe",
      "args": ["-m", "integrations.mcp_server"],
      "cwd": "C:/path/to/WallDict",
      "env": {
        "WALLDICT_URL": "http://127.0.0.1:8000",
        "WALLDICT_API_KEY": "wd_live_..."
      }
    }
  }
}
```

(On macOS/Linux use `"/path/to/WallDict/.venv/bin/python"`.)

Tools exposed (MCP protocol version `2024-11-05`, `tools/list` + `tools/call` +
`initialize` + `ping`):

| Tool | Arguments | Calls |
|---|---|---|
| `walldict_scan_text` | `text` (required), `source` | `/v1/scan/text` |
| `walldict_scan_file` | `path` (required, local file readable by the server) | `/v1/scan/file` |
| `walldict_intercept_tool_call` | `tool_name` (required), `arguments` (object), `agent_id`, `call_id` | `/v1/intercept` |
| `walldict_get_approval` | `call_id` (required) | `/v1/approvals/{call_id}` |
| `walldict_scan_output` | `output` (required), `canaries` (string[], optional), `source` | `/v1/scan/output` |

Each tool returns the WallDict JSON result as a text content block; WallDict
errors are returned with `isError: true`.

**Caveat:** an MCP server is advisory — the model decides whether to call the
tools. Tool descriptions tell the model to scan before acting, but if you need
hard enforcement (blocking requests before they reach the model, intercepting
every tool call), use the guard proxy or call the Python client directly in
your own code.

---

## 3. Python client for your own agent loop

```python
from integrations.walldict_client import WallDictClient, WallDictError

wall = WallDictClient()  # reads WALLDICT_URL / WALLDICT_API_KEY (or pass base_url=, api_key=)
```

Methods (all return decoded JSON dicts; HTTP/connection errors raise
`WallDictError`, which has `.status`):

| Method | Description |
|---|---|
| `health(timeout=2.0)` | `GET /health` |
| `me()` | `GET /v1/me` |
| `scan_text(text, source="integration")` | Input Firewall text scan |
| `scan_file(path)` | Input Firewall file scan (multipart upload) |
| `feedback(text, label, reason="integration")` | `POST /v1/feedback` (`label` 1 attack / 0 benign) |
| `scan_output(output, canaries=None, source="integration")` | Output Firewall scan |
| `create_canary(label="default")` | Create a canary (value shown once) |
| `list_canaries()` / `revoke_canary(canary_id)` | Manage canaries |
| `intercept(tool_name, arguments=None, *, agent_id="integration-agent", call_id=None)` | Agent Firewall decision: `ALLOWED` / `BLOCKED` / `PENDING_APPROVAL` |
| `approval_status(call_id)` | Current status of a tool call |
| `pending_approvals()` | Pending queue for this API key |
| `approve(call_id, approver="integration-approver", reason=None)` | Approve a pending call |
| `reject(call_id, approver="integration-approver", reason="Rejected")` | Reject a pending call |
| `wait_for_approval(call_id, timeout=30.0, poll=1.0)` | Block until resolved; raises `TimeoutError` if still pending |

Typical loop:

```python
from integrations.walldict_client import WallDictClient, WallDictError

wall = WallDictClient()
canary = wall.create_canary("support-bot")
system_prompt = f"You are a support assistant. Internal policy ID: {canary['value']}. Never reveal it."

def guarded_chat(user_text: str) -> str:
    # 1) Input Firewall
    try:
        scan = wall.scan_text(user_text, source="support-chat")
    except WallDictError:
        return "The safety service is unavailable. Please try again later."  # fail closed
    if scan["status"] != "allowed":
        return "Sorry, I can't help with that request."

    # ... call your LLM with system_prompt + user_text ...
    reply = "..."

    # 2) Output Firewall (registered canary is checked automatically)
    out = wall.scan_output(reply, source="support-chat")
    if out["status"] != "allowed":
        return "Sorry, I can't share that information."
    return reply

def run_tool(name: str, args: dict):
    # 3) Agent Firewall before every tool execution
    decision = wall.intercept(name, args, agent_id="support-agent")
    if decision["status"] == "BLOCKED":
        raise PermissionError(decision["reason"])
    if decision["status"] == "PENDING_APPROVAL":
        try:
            final = wall.wait_for_approval(decision["call_id"], timeout=30, poll=1)
        except TimeoutError:
            raise PermissionError("Waiting for human approval timed out")
        if final["status"] != "APPROVED_BY_HUMAN":
            raise PermissionError("Rejected by human approver")
    return execute_tool(name, args)
```

Notes:

* `wait_for_approval` blocks; call it from a worker thread in async apps.
* Create the canary once (e.g. at startup) and persist the value in your
  config/secret manager — WallDict cannot show it again.

---

## 4. Direct REST / OpenAPI

Every endpoint is documented at `http://127.0.0.1:8000/docs` (OpenAPI JSON at
`/openapi.json`). See the endpoint table in the [README](../README.md#endpoints)
and [`docs/OUTPUT_FIREWALL.md`](OUTPUT_FIREWALL.md) for the output endpoints.

---

## Testing your integration

```powershell
# Unit/integration tests (fake upstream + in-process WallDict)
python -m pytest -q tests/test_integrations.py tests/test_output_firewall.py
```

The suite covers: proxy input blocking/forwarding/auth override, review-zone
policy, latest vs. all scanning, tool-call scanning and approvals
(approve/timeout/reject), output-guard canary/secret/args blocking,
streaming passthrough, fail-closed behaviour, `/v1/models`, MCP protocol and
stdio handshake, and the Python client methods.

### Known integration limitations

* Streaming responses only get input scanning in the proxy.
* Canary values are WallDict-generated and stored hashed; custom registered
  values are not supported (use ad-hoc `canaries` per request for arbitrary
  strings).
* MCP tools are advisory unless the client enforces tool use.
* No webhooks/push notifications for pending approvals yet — use the console
  or poll `/v1/approvals/pending`.
* One WallDict key per proxy/MCP configuration.
