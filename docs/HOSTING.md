# Self-hosting & operations guide

WallDict is self-hostable software. Running it locally, deploying it for a team,
or not hosting it at all is your choice — the repository ships no hosted
service, sign-up flow, or account system. The plan names in
`gateway/config.py` (`free`, `pro`, `enterprise`) are **quota profiles** assigned
per API key with the CLI or admin API.

Status checked 29 Dec 2026. This is the gap list between the working v4.1.0
gateway in this repo and a production deployment.

**Already built and tested locally:**
- Unified API: Input Firewall (`/v1/scan/text`, `/v1/scan/file`) + Agent Firewall
  (`/v1/intercept`, `/v1/approvals/*`, `/v1/policies`) + Output Firewall
  (`/v1/scan/output`, `/v1/canaries`) + legacy `/v2`/`/v3` routes.
- Integrations: OpenAI-compatible guard proxy, stdio MCP server, Python client
  (see `docs/INTEGRATIONS.md`).
- API keys (hashed at rest, shown once, revoke, change plan), quota tiers
  (per-minute rate limit + monthly request quota + upload size caps + canary
  caps), usage counters, persistent audit log, approval queue, feedback loop,
  CSV mirrors.
- Console dashboard at `/` (Input/Agent/Output tabs), OpenAPI docs at `/docs`,
  admin API + CLI.
- Tests (64 passing with model weights present; 50 run + 14 skipped when the
  weights are absent) and a live-process smoke test with a real LLM through the
  guard proxy.
- Dockerfile + docker-compose.yml + `.env.example` + requirements files.

**Not yet done (cannot be verified from this machine):**
- Docker image has **not been built** here (Docker is not installed on this
  Windows machine). Build it first on the target host.
- No hosting, domain or TLS is configured yet. Quota tiers are changed manually
  via `PATCH /v1/admin/keys/{id}` or
  `python -m gateway.cli set-plan <key_id> <plan>`.

---

## 1. Hosting the API (single-container MVP)

Cheapest sensible first deployment: one small CPU VM with Docker.

- **Hardware:** 2 vCPU / 2–4 GB RAM is enough for one worker (model ~260 MB +
  PyTorch CPU overhead ~600 MB–1 GB; file extraction memory depends on upload
  limits). Add 1 GB swap if you use 50 MB uploads heavily.
- **Small CPU hosts:** Hetzner Cloud CX22/CPX21, Fly.io / Railway / Render small
  instances, or a DigitalOcean droplet. Pick a region near your users.
- **Build & run:**
  ```bash
  cp .env.example .env
  # Edit .env: set WALLDICT_ADMIN_KEY to a long random secret
  docker compose up -d --build
  curl http://127.0.0.1:8000/health
  docker compose exec walldict python -m gateway.cli create-key --name "first-key" --plan pro
  ```
  The `Dockerfile` installs CPU-only PyTorch, Tesseract OCR, the v3 model and the
  app; health checks hit `/health/ready`; volumes persist `/app/data` (SQLite DB)
  and `/app/logs` (CSV mirrors). Only `models/v3` is copied into the image
  (run `python scripts/fetch_model.py` before building if the weights are not
  already present).
- **TLS + domain:** put Caddy (automatic HTTPS) or nginx in front:
  ```
  api.yourdomain.com {
      reverse_proxy 127.0.0.1:8000
  }
  ```
  Point the DNS A/AAAA record at the VM, open only 80/443 in the firewall, keep
  port 8000 bound to localhost.
- **CORS:** in `.env` replace `*` with your dashboard/website origins.
- **Backups:** snapshot the VM or copy `data/walldict.db` daily to object
  storage. SQLite is a single file in WAL mode — use `sqlite3 .backup` or stop
  the container briefly for a consistent copy.

### Scaling beyond one process (when you get real traffic)

SQLite + in-process rate limiting are deliberate single-node MVP choices. Before
running multiple workers or nodes:
1. Move API keys/audit/approvals/usage to **Postgres** (`gateway/db.py` is the
   only module that touches storage).
2. Move the per-minute rate limiter to **Redis** (`gateway/auth.py`).
3. Run 2+ containers behind the load balancer; each holds its own model copy.
4. Consider ONNX/int8 export for latency and memory; see
   `docs/MODEL_ROADMAP.md`.

---

## 2. Security, privacy & legal checklist

- [ ] **Secrets:** strong `WALLDICT_ADMIN_KEY`; never commit `.env`; restrict admin API by network/IP at the proxy if possible.
- [ ] **Key handling:** keys are SHA-256 hashed in DB and shown once; HTTPS only; add rotation/runbook.
- [ ] **Logging minimisation:** audit requests store a text preview (300 chars) + SHA-256 hash, responses store extracted preview (150 chars). Full text is stored only in feedback (`/v1/feedback` / review queue) and in `review_queue.csv` / `decisions.csv`. Decide retention (e.g., delete audit > 90 days, feedback after merged into training or 180 days) and document it.
- [ ] **Privacy policy + Terms of Service:** if you deploy for others, state what you store (prompt previews/hashes, file metadata, usage counters, feedback), why, retention, and sub-processors (hosting, email if you add notifications). Don't claim SOC 2 / HIPAA / GDPR certification you don't have; say “GDPR-conscious data minimisation” only if true.
- [ ] **Data-processing agreement** template if users send personal data.
- [ ] **Observability:** structured logs for errors/latency, uptime check on `/health/ready`, alert on 5xx/429 spikes; Sentry or similar optional.
- [ ] **Dependencies:** pin and scan regularly (`pip-audit`), subscribe to FastAPI/PyTorch/transformers security advisories. PyMuPDF/Pillow parse untrusted files — keep them updated and keep upload size/page caps.
- [ ] **Abuse:** rate limits already apply; consider edge-level IP rate limiting in front of the API.
- [ ] **Backups & restore drill:** test restoring `walldict.db`.

---

## 3. Honest accuracy & public wording

Use measured numbers, no “100% secure” or “guaranteed protection”:

- ✅ “Layered defense: deterministic rules + a fine-tuned DistilBERT classifier (v3), with a review zone for uncertain cases.”
- ✅ “On our 68-case open red-team exam, the gateway blocks or flags for review 90% of attacks (32 blocked, 4 review); 3 of 28 hard benign prompts were wrongly blocked.”
- ✅ “Held-out accuracy 99.3% on a same-distribution split; adversarial performance is lower — we publish both.”
- ❌ “99% accurate in production.” ❌ “Prevents all prompt injection.” ❌ “SOC 2 compliant” (until actually audited).

Known limitations to state publicly:
- Image OCR needs Tesseract; without it only metadata/embedded strings are
  scanned and coverage is reported as `partial`/`none`.
- Image-only PDFs without selectable text return `review` (not `allowed`); no
  OCR is applied to PDFs currently.
- Encrypted PDFs and legacy `.doc` are rejected with clear errors.
- English-focused model (translation attacks are a known weak spot).
- Agent firewall rules are starter regex/numeric policies; approvals are via
  API/dashboard only (no Slack/email notifications yet).
- Rate limiter and SQLite are single-node.

---

## 4. Deployment order of operations

1. Build the Docker image on a Linux VM; run tests there (`pytest`) if desired;
   start with Compose.
2. Point domain, enable HTTPS, restrict CORS, set the admin key, create first
   keys.
3. Smoke test live: `/health`, dashboard, scan text + PDF, intercept + approve.
4. If you are deploying for others: write a privacy policy/ToS, set up a support
   contact, and schedule backups.
5. Invite a few users, collect feedback via `/v1/feedback`, and review
   `logs/review_queue.csv`.
6. Iterate the model with real feedback data via the cloud training kit; keep
   `docs/MODEL_ROADMAP.md` numbers current.
