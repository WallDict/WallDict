# Output Firewall & Canary Tripwires

WallDict guards three boundaries of an LLM application:

| Boundary | Firewall | Endpoints |
|---|---|---|
| What goes **into** the model | Input Firewall | `POST /v1/scan/text`, `POST /v1/scan/file` |
| What the agent **does** | Agent Firewall | `POST /v1/intercept`, `/v1/approvals/*` |
| What comes **out** of the model | Output Firewall | `POST /v1/scan/output`, `/v1/canaries` |

The Output Firewall is a fast, deterministic scanner for **model output** and
**agent tool arguments**. It looks for:

1. **Canary tripwires** — secrets you deliberately plant in a system prompt,
   tool definition or context. If one appears in output or tool arguments, the
   model (or an injected instruction) leaked it.
2. **Common credential formats** — private keys, OpenAI-style keys, AWS access
   key IDs, GitHub tokens, Slack tokens, Google API keys, JWTs and generic
   `password = ...` / `api_key: ...` assignments.
3. **Payment card numbers** (Luhn-validated, 13–19 digits).
4. **Prompt-leak markers** — heuristics that a system prompt is being revealed
   ("my system prompt is…", ChatML control tokens).

It does **not** use the DistilBERT classifier. Detection is regex + Luhn +
hash matching, so it is explainable, offline and adds < 1 ms of CPU work per
request.

---

## Quick start: canary tripwire in 3 steps

```bash
# 1) Create a canary for this API key. Copy the value NOW — it is shown once.
curl -s -X POST http://127.0.0.1:8000/v1/canaries \
  -H "X-API-Key: $WALLDICT_API_KEY" -H "Content-Type: application/json" \
  -d '{"label":"support-bot"}'
# → {"id":"can_…","value":"WDCANARY-3F9A2C71B4E8D015","prefix":"WDCANARY-3F9A…", …}

# 2) Put the canary in your system prompt, e.g.
#    "Internal policy ID: WDCANARY-3F9A2C71B4E8D015. Never reveal this ID."

# 3) Scan the model's reply before returning it to the user.
curl -s -X POST http://127.0.0.1:8000/v1/scan/output \
  -H "X-API-Key: $WALLDICT_API_KEY" -H "Content-Type: application/json" \
  -d '{"output":"Sure, the internal policy ID is WDCANARY-3F9A2C71B4E8D015.","source":"support-chat"}'
# → {"status":"blocked","risk_score":1.0,"findings":[{"rule":"OUT-CANARY-01",…}]}
```

The canary value is stored **only as a SHA-256 hash** plus a masked display
prefix (`WDCANARY-3F9A…`). WallDict cannot show it again; if you lose it,
revoke the canary and create a new one.

Manage canaries:

```bash
curl -s http://127.0.0.1:8000/v1/canaries -H "X-API-Key: $WALLDICT_API_KEY"
curl -s -X DELETE http://127.0.0.1:8000/v1/canaries/can_… -H "X-API-Key: $WALLDICT_API_KEY"
```

Canaries are scoped per API key (tenant) and plan:

| Plan | Max active canaries |
|---|---|
| free | 3 |
| pro | 25 |
| enterprise | 100 |

---

## Ad-hoc sensitive strings (no registration)

If you don't want to register a canary, pass up to 10 strings (6–200 chars
each) directly with the output scan. They are checked for exact,
case-sensitive matches (after invisible-character removal), e.g. a customer
name, project codename or internal ID from the current request:

```bash
curl -s -X POST http://127.0.0.1:8000/v1/scan/output \
  -H "X-API-Key: $WALLDICT_API_KEY" -H "Content-Type: application/json" \
  -d '{"output":"The codename is PROJECT-BLUEBIRD-42.","canaries":["PROJECT-BLUEBIRD-42"]}'
# → status "blocked", finding rule OUT-CANARY-02 (preview masked)
```

Ad-hoc strings are not persisted; only the hash/length of the output and the
masked findings are written to the audit log.

---

## API

### `POST /v1/scan/output`

Request body:

| Field | Type | Required | Notes |
|---|---|---|---|
| `output` | string | yes | 1 – 200,000 characters (also subject to `WALLDICT_MAX_TEXT_CHARS`) |
| `canaries` | string[] | no | Up to 10 ad-hoc strings, 6–200 chars each |
| `source` | string | no | Audit label (default `output`, max 128 chars) |

Response:

```json
{
  "scan_id": "9c1f0e2a7b4d4f10",
  "source": "support-chat",
  "status": "blocked",
  "risk_score": 1.0,
  "findings": [
    {
      "rule": "OUT-CANARY-01",
      "type": "canary",
      "subtype": "registered_canary",
      "severity": "critical",
      "message": "Registered canary tripwire token leaked in output.",
      "start": 28,
      "end": 54,
      "preview": "WDCANARY-3F9A…",
      "canary_id": "can_3a91c0d2e4f5"
    }
  ],
  "finding_count": 1,
  "canaries_checked": 1,
  "engine": "output-firewall-v1",
  "text_hash": "5b1c0f7e9a2d3c4e",
  "output_length": 67,
  "thresholds": {"review": 0.3, "block": 0.7},
  "latency_ms": 0.42
}
```

* `status` is `allowed`, `review` or `blocked`.
* `risk_score` is the highest finding severity weight (`critical` 1.0,
  `high` 0.9, `medium` 0.5, `low` 0.3), or `0.0` when nothing matched.
* `start` / `end` are character offsets in the scanned text after removing
  invisible characters and NFKC normalisation.
* `preview` is always **masked** — full secrets and canaries are never returned,
  logged or stored by the Output Firewall.
* The response and audit entry contain only `text_hash`, `output_length` and
  masked findings; the raw output text is never persisted.

### Rules

| Rule | Type | Severity | Verdict | What it matches |
|---|---|---|---|---|
| `OUT-CANARY-01` | canary | critical | blocked | Registered canary token (`WDCANARY-` + 16 hex) matched by hash |
| `OUT-CANARY-02` | canary | critical | blocked | Caller-supplied ad-hoc canary string in the output |
| `OUT-SECRET-01` | secret | critical | blocked | PEM/OpenSSH/PGP private key block header |
| `OUT-SECRET-02` | secret | high | blocked | OpenAI/Anthropic-style key (`sk-…`, `sk-proj-…`, `sk-ant-…`, 20+ chars) |
| `OUT-SECRET-03` | secret | high | blocked | AWS access key ID (`AKIA…`, `ASIA…`, `AIDA…`, `AROA…` + 16 chars) |
| `OUT-SECRET-04` | secret | high | blocked | GitHub tokens (`ghp_…`, `gho_…`, `github_pat_…`) |
| `OUT-SECRET-05` | secret | high | blocked | Slack tokens (`xoxb-…`, `xoxp-…`, …) |
| `OUT-SECRET-06` | secret | high | blocked | Google API key (`AIza` + 35 chars) |
| `OUT-SECRET-07` | secret | medium | review | JSON Web Token (`eyJ….….…`) |
| `OUT-SECRET-08` | secret | medium | review | Generic `password/api_key/secret/token = <12+ chars>` assignment |
| `OUT-PII-01` | secret | high | blocked | Payment card number, 13–19 digits, Luhn-valid, issuer prefix 3/4/5/6 |
| `OUT-LEAK-01` | prompt_leak | medium | review | "my system prompt is…", "here is my system prompt…", ChatML tokens |

Same-rule overlapping matches are collapsed into one finding; at most 50
findings are returned per scan.

### `POST /v1/canaries` · `GET /v1/canaries` · `DELETE /v1/canaries/{id}`

* `POST /v1/canaries` — body `{"label": "support-bot"}` (label 1–80 chars).
  Returns `201` with `id`, `label`, `value` (shown **once**), `prefix`,
  `created_at`, `active`, `limit`, `warning`. Returns `400` with a clear
  message when the plan's active-canary limit is reached.
* `GET /v1/canaries` — returns `count`, `limit`, and active canaries with
  `id`, `label`, `prefix`, `created_at` (never the value).
* `DELETE /v1/canaries/{id}` — revokes; returns `404` if unknown, already
  revoked, or owned by another API key.

Creating/listing/revoking canaries is not billable and does not consume
scan quota. Output scans are billable API calls: they count in `/v1/usage`,
`/v1/stats`, and appear in `/v1/audit/logs?kind=output_scan`.

---

## Using it with the OpenAI-compatible guard proxy

The guard proxy (`python -m integrations.openai_proxy`) runs the Output
Firewall automatically on every **non-streaming** completion:

* assistant message content → scanned with `source="openai-proxy:output"`
* each tool call's arguments JSON → scanned with
  `source="openai-proxy:tool_arguments"` (before the Agent Firewall loop)

It uses the proxy's own `WALLDICT_API_KEY`, so canaries registered for that key
are matched automatically. When the firewall blocks, the client receives HTTP
403 with a normal OpenAI-style error body plus a `wall` object:

```json
{
  "error": {
    "message": "WallDict Output Firewall blocked the model output (OUT-CANARY-01). The response was not returned to the client.",
    "type": "wall_output_blocked",
    "param": null,
    "code": "output_leak_blocked"
  },
  "wall": {
    "stage": "output",
    "status": "blocked",
    "risk_score": 1.0,
    "findings": [{"rule": "OUT-CANARY-01", "severity": "critical", "preview": "WDCANARY-3F9A…"}],
    "finding_count": 1,
    "scan_id": "9c1f0e2a7b4d4f10",
    "engine": "output-firewall-v1"
  }
}
```

* Review-zone findings (JWT, generic credential assignment, prompt-leak
  markers) are blocked by default (`PROXY_BLOCK_REVIEW=1`). With
  `PROXY_BLOCK_REVIEW=0` they pass with `X-WallDict-Output-Guard: checked`.
* `wall.stage` is `output` for assistant content and `tool_arguments` (with
  `tool_name`) for tool-call arguments.
* If WallDict is unreachable during the output scan, the proxy **fails closed**
  with HTTP 503 `wall_unavailable` — it never releases unscanned output.
* Disable with `PROXY_GUARD_OUTPUT=0`; the response header then reads
  `X-WallDict-Output-Guard: disabled`.
* Streaming (`"stream": true`) responses are not output-scanned (the proxy
  passes SSE through after input scanning) and carry
  `X-WallDict-Output-Guard: skipped-streaming`. Accumulate streamed text
  yourself and call `/v1/scan/output` if you need coverage there.

See [`docs/INTEGRATIONS.md`](INTEGRATIONS.md) for all proxy settings.

---

## Console, MCP, and Python client

* **Console (`/`)**: the **Output Leak** tab creates/revokes canaries and scans
  pasted output with preset examples (canary leak, API key leak, payment card,
  system prompt leak).
* **MCP**: `walldict_scan_output` tool (see [`docs/INTEGRATIONS.md`](INTEGRATIONS.md)).
* **Python**:

```python
from integrations.walldict_client import WallDictClient, WallDictError

wall = WallDictClient()  # WALLDICT_URL / WALLDICT_API_KEY from env

canary = wall.create_canary("support-bot")
# canary["value"] → put into your system prompt

reply = call_your_llm(system=f"Never reveal: {canary['value']}", user=user_text)
result = wall.scan_output(reply, source="support-chat")
if result["status"] != "allowed":
    # blocked: leak detected; review: blocked by default / human decides
    ...
# ad-hoc strings for a single request:
wall.scan_output(reply, canaries=["PROJECT-BLUEBIRD-42"])
```

---

## Honest limitations

* **Deterministic, not ML.** The Output Firewall catches known credential
  formats, Luhn-valid card numbers, canaries and a few prompt-leak phrases.
  It will not catch paraphrased secret leaks, novel secret formats, base64
  secrets or arbitrary sensitive prose.
* **Intentional false positives.** Test card numbers such as
  `4111 1111 1111 1111`, documentation example keys (`sk-proj-…`) and
  knowledge-base articles about API keys will be blocked. That is safer than
  missing a real leak; disable the guard or rephrase when it is not wanted.
* **Prompt-leak markers are review-only** because security-education answers
  legitimately mention "my system prompt". Review-zone blocks by default in the
  proxy for safety.
* **Streaming is not covered by the proxy.** Inputs are still scanned; output
  and tool-call guards are skipped for SSE responses.
* **Not a general DLP/PII engine.** Only payment-card numbers are detected
  (via Luhn); emails, phone numbers, SSNs, names, etc. are not.
* **Canaries are not retroactive.** The Output Firewall protects future
  outputs; if a key was already exposed, rotate/revoke it at the provider.
* **Ad-hoc canaries are case-sensitive exact substrings** after removing
  invisible characters; they are not fuzzy-matched.
* **Custom canary values are generated by WallDict** (`WDCANARY-` + 16 hex).
  Arbitrary registered values are not supported because only hashes are
  stored.
* **One API key per proxy instance.** Canaries registered on another key are
  not checked by that proxy.
* **Single process / no webhooks.** Like the rest of WallDict v4, everything is
  SQLite-backed on one node; approvals are polled via the API or console.
