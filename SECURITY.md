# Security Policy

WallDict is a security product, so we take reports about WallDict itself
seriously.

## Reporting a vulnerability

**Do not open a public issue for vulnerabilities.**

Use GitHub's private vulnerability reporting:

1. Go to the repository's **Security** tab (or the **Report a vulnerability**
   link on the repository page).
2. Click **Report a vulnerability** and fill in the advisory form.

If private reporting is not enabled on the copy of the repository you are
looking at, contact the repository owner privately (e.g. via their GitHub
profile) and ask for a secure channel before sharing details. Please do not
paste exploit details into a public issue/discussion.

Include:

* affected version (`GET /health` → `version`, `model_version`) or commit,
* deployment mode (direct API, OpenAI guard proxy, MCP server, Python client),
* step-by-step reproduction or proof-of-concept,
* impact (what an attacker gains / what protection is bypassed),
* any suggested fix or mitigation.

Please use fake keys/tokens in your PoC and avoid touching data that is not
yours.

## Scope

We are especially interested in:

* **Firewall bypasses**: prompt-injection / jailbreak / secret-leak inputs
  or outputs that are clearly malicious and clearly missed by the documented
  layers, with the request that produced them.
* **Output Firewall bypasses**: leaking a registered canary, secret format or
  Luhn-valid card while evading `/v1/scan/output` (e.g. via masking that
  survives zero-width/NFKC normalisation).
* **Agent Firewall bypasses**: dangerous tool calls that are allowed or not
  escalated despite the documented policies; approval-queue cross-tenant
  access; approving/rejecting calls that belong to another API key.
* **Auth / tenancy**: API-key bypass, using a revoked key, reading another
  key's audit logs, approvals, usage or canaries, admin API exposure.
* **Extraction / parser issues**: crashes, zip bombs, decompression bombs,
  XXE/SSRF, path traversal, denial of service via uploads or oversized input.
* **Canary handling**: recovering canary values from the database or API
  responses, or leaking raw scanned output/secrets into audit logs.
* **Integrations**: guard proxy bypass (e.g. reaching upstream without
  scanning, releasing blocked output/tool calls, leaking upstream keys),
  MCP server command injection, Python client credential leakage.

Out of scope / not vulnerabilities (please open a normal issue instead):

* Misclassification of a benign prompt as malicious (false positive) or a
  known weak detection category without a concrete bypass.
* Missing features listed in the README "Known limitations" (no self-serve
  signup, no webhooks, SQLite single-node, streaming responses not covered by
  the proxy's tool/output guards, etc.).
* Vulnerabilities in third-party dependencies with no exploit path in
  WallDict (report those upstream).
* Denial of service from simply sending huge volumes of traffic without a
  specific code-level flaw.
* The intentionally exposed demo console page; it holds no API keys
  server-side and stores yours only in your browser's `localStorage`.

## Supported versions

| Version | Supported |
|---|---|
| 4.x (current `main`) | ✅ |
| < 4.0.0 | ❌ |

## Response process (best effort)

This is a small open-source project without a 24/7 security team, so these
are goals, not contractual SLAs:

* **Acknowledge** the report within ~72 hours (ideally sooner).
* **Assess & reproduce**, then agree on severity and a fix timeline with you.
* **Fix in private** (GitHub security advisory draft / private fork when
  appropriate) and release a patched version.
* **Credit** you in the advisory/release notes unless you prefer to stay
  anonymous.

Please give us a reasonable window to ship a fix before public disclosure.

## Security design notes (for reviewers)

* API keys (`wd_live_…`) are stored only as SHA-256 hashes; raw keys are
  shown once at creation.
* Admin API (`/v1/admin/*`) is disabled unless `WALLDICT_ADMIN_KEY` is set,
  and requires `X-Admin-Key`.
* Default bind address is `127.0.0.1`; there is no built-in TLS — terminate
  HTTPS at a reverse proxy when exposing the gateway or guard proxy.
* Canary values (`WDCANARY-…`) are returned once on creation and stored only
  as SHA-256 hashes plus a masked prefix. Output scans never persist raw
  output text or raw secrets; findings contain masked previews only.
* The guard proxy fails closed: if WallDict is unreachable, requests are not
  forwarded (HTTP 503) and upstream responses/tool calls are not released.
* Model weights are public artifacts, not secrets. The `.env` file, SQLite
  databases, runtime logs and generated `*.safetensors` are git-ignored.
* Reports about model *quality* (false positives/negatives) are handled as
  normal bugs with sample text — see [`CONTRIBUTING.md`](CONTRIBUTING.md).
