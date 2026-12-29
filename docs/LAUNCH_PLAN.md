# WallDict launch plan — from working API to paying customers

Status checked 29 Dec 2026. This is the gap list between the working v4.1.0
gateway in this repo and a production SaaS that can take money.

**Already built and tested locally:**
- Unified API: Input Firewall (`/v1/scan/text`, `/v1/scan/file`) + Agent Firewall
  (`/v1/intercept`, `/v1/approvals/*`, `/v1/policies`) + Output Firewall
  (`/v1/scan/output`, `/v1/canaries`) + legacy `/v2`/`/v3` routes.
- Integrations: OpenAI-compatible guard proxy, stdio MCP server, Python client
  (see `docs/INTEGRATIONS.md`).
- API keys (hashed at rest, shown once, revoke, change plan), plans + quotas
  (per-minute rate limit + monthly request quota + upload size caps + canary
  caps), usage counters, persistent audit log, approval queue, feedback loop,
  CSV mirrors.
- Console dashboard at `/` (Input/Agent/Output tabs), OpenAPI docs at `/docs`,
  admin API + CLI.
- Tests (64 passing) and a live-process smoke test with a real LLM through the
  guard proxy.
- Dockerfile + docker-compose.yml + `.env.example` + requirements files.

**Not yet done (cannot be verified from this machine):**
- Docker image has **not been built** here (Docker is not installed on this
  Windows machine). Build it first on the target host.
- No hosting, domain, TLS, or Stripe account is set up. Billing is **not wired**:
  plans are changed manually via `PATCH /v1/admin/keys/{id}` or
  `python -m gateway.cli set-plan <key_id> <plan>`.

---

## 1. Suggested pricing (validate with early users)

Plan limits are enforced in `gateway/config.py`; prices are a recommendation:

| Plan | Price (suggested) | Requests/min | Requests/month | Upload | Notes |
|---|---|---|---|---|---|
| Free | $0 | 30 | 1,000 | 5 MB | Developer trial, audit limited to recent entries if you want |
| Pro | **$49/month** | 300 | 50,000 | 20 MB | Email support, 30–90 day audit retention |
| Enterprise | **from $499/month** or custom | 2,000 | Unlimited | 50 MB | SLA, SSO/team roles (to build), self-host license option |

Positioning: one API for both **incoming prompt/document scanning** and
**agent tool-call guardrails with human approvals**. The old aegis README's
“$199/mo” line was aspirational; keep the public site consistent with whatever
you actually charge. Early design partners can get Pro free for 30 days in
exchange for feedback and a logo/testimonial.

---

## 2. Hosting the API (single-container MVP)

Cheapest sensible first deployment: one small CPU VM with Docker.

- **Hardware:** 2 vCPU / 2–4 GB RAM is enough for one worker (model ~260 MB +
  PyTorch CPU overhead ~600 MB–1 GB; file extraction memory depends on upload
  limits). Add 1 GB swap if you use 50 MB uploads heavily.
- **Good cheap hosts:** Hetzner Cloud CX22/CPX21 (~€4–8/mo), Fly.io / Railway /
  Render small instance (~$5–10/mo), DigitalOcean droplet ($6–12/mo). Pick a
  region near your users.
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
  and `/app/logs` (CSV mirrors). Only `models/v3` is copied into the image.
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

## 3. Billing with Stripe (not yet wired)

Steps to implement when ready (test in Stripe test mode first):

1. **Products/prices:** Free (no Stripe object), Pro recurring $49/mo, Enterprise
   invoiced. Create prices in Stripe Dashboard.
2. **Key ↔ customer mapping:** add `stripe_customer_id`, `stripe_subscription_id`,
   `plan_status` columns to `api_keys` (or a `customers` table).
3. **Checkout:** small backend endpoint `/v1/billing/checkout` creates a Stripe
   Checkout Session for the logged-in user/workspace, returns URL.
4. **Webhooks:** `/v1/billing/webhook` (verify signature) handles
   `checkout.session.completed`, `customer.subscription.updated/deleted`,
   `invoice.payment_failed` → update the key's plan/status. Downgrade to Free or
   suspend on non-payment after a grace period.
5. **Customer portal:** `/v1/billing/portal` → Stripe Billing Portal for card
   updates and cancellation.
6. **Usage reporting (optional):** either keep hard monthly quotas (simpler;
   already enforced) or report overage via Stripe metered billing. Recommended
   at launch: hard quotas + “upgrade” prompt on 429 `monthly_quota_exceeded`.
7. **Until then:** invoice early customers manually (Stripe Payment Links) and
   set their plan with `set-plan`. Add a rate-limit/usage alert email if needed.

Do not promise self-serve signup until steps 1–5 work end-to-end in test mode.

---

## 4. Security, privacy, legal checklist

- [ ] **Secrets:** strong `WALLDICT_ADMIN_KEY`; never commit `.env`; restrict admin API by network/IP at the proxy if possible.
- [ ] **Key handling:** keys are SHA-256 hashed in DB and shown once; HTTPS only; add rotation/runbook.
- [ ] **Logging minimisation:** audit requests store a text preview (300 chars) + SHA-256 hash, responses store extracted preview (150 chars). Full text is stored only in feedback (`/v1/feedback` / review queue) and in `review_queue.csv` / `decisions.csv`. Decide retention (e.g., delete audit > 90 days, feedback after merged into training or 180 days) and document it.
- [ ] **Privacy policy + Terms of Service:** state what you store (prompt previews/hashes, file metadata, usage counters, feedback), why, retention, sub-processors (hosting, Stripe, email). Don't claim SOC 2 / HIPAA / GDPR certification you don't have; say “GDPR-conscious data minimisation” only if true.
- [ ] **DPA** template for business customers if they send personal data.
- [ ] **Observability:** structured logs for errors/latency, uptime check on `/health/ready`, alert on 5xx/429 spikes; Sentry or similar optional.
- [ ] **Dependencies:** pin and scan regularly (`pip-audit`), subscribe to FastAPI/PyTorch/transformers security advisories. PyMuPDF/Pillow parse untrusted files — keep them updated and keep upload size/page caps.
- [ ] **Abuse:** rate limits already apply; consider edge-level IP rate limiting to stop signup abuse once self-serve exists.
- [ ] **Backups & restore drill:** test restoring `walldict.db`.

---

## 5. Honest accuracy & marketing language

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

## 6. Go-to-market (lean)

1. **Landing page:** one page + pricing + link to `/docs` and a “Get API key”
   form (manual approval at first). Demo video/GIF of the console: scan an
   invoice PDF with hidden injection → blocked; a $1,250 refund → pending →
   approved.
2. **Design partners (first 5–10):** AI agent builders, support automation
   agencies, fintech/ops teams using tool-calling agents. Offer 30 days free
   Pro in exchange for weekly feedback and a testimonial.
3. **Open-source wedge:** keep the core gateway + v3 model visible on GitHub,
   MIT licensed, with clear “hosted version handles keys/billing/scaling” story.
4. **Content/launch:** show the red-team harness and failure cases openly (it
   builds trust), post on r/LocalLLaMA, Hacker News “Show HN”, AI security
   newsletters; submit to directories.
5. **Sales motion:** self-serve Free → Pro later; at launch, manual onboarding
   + Stripe payment link. Track activation (first key created, first scan,
   first intercepted tool call) with simple counters — no analytics bloat.
6. **Metrics to watch:** weekly scans, blocked/review rate, false-positive
   feedback count, approval response time, 429 upgrade hits, retention after
   14 days.

---

## 7. Launch order of operations

1. Build Docker image on a Linux VM; run tests there (`pytest`) if desired; start with compose.
2. Point domain, enable HTTPS, restrict CORS, set admin key, create first keys.
3. Smoke test live: `/health`, dashboard, scan text + PDF, intercept + approve.
4. Write privacy policy/ToS, set up support email, backup cron.
5. Onboard 3–5 friendly users manually (free Pro), collect feedback via
   `/v1/feedback` and conversations.
6. Wire Stripe Checkout + webhook + portal in test mode, test downgrade/upgrade,
   then switch to live keys and turn on self-serve.
7. Iterate model with real feedback data via the cloud training kit; keep
   `docs/MODEL_ROADMAP.md` numbers current.
