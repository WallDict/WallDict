# Changelog

All notable changes to WallDict are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

* `docs/MODEL_CARD.md` (v3 intended use, metrics, failure modes, weights
  license), `CITATION.cff` and `docs/HOSTING.md` (optional self-hosting guide,
  replacing the old `docs/LAUNCH_PLAN.md`).
* `.github/dependabot.yml` for monthly GitHub Actions updates (Python
  dependencies are upgraded manually as a tested set).
* `scripts/fetch_model.py` now downloads v3 weights from this repository's
  `model-v3` GitHub release by default (Hugging Face via `--repo` /
  `WALLDICT_HF_REPO`, or any `--base-url`); CI fetches them and runs all 64
  tests when the release is public.

### Changed

* Repository published at https://github.com/WallDict/WallDict; MIT copyright
  holder set to `WallDict`, CI badge and issue-template links updated.
* Plans are documented as quota profiles only: removed pricing, billing,
  payment and monetization wording from README, docs and the cloud-training
  guide (training pages keep free vs. on-demand options and time estimates);
  quota error messages now say "raise this key's plan" instead of mentioning
  billing or upgrades.

### Notes

* The `model-v3` release is currently a **draft** with `config.json`,
  `tokenizer.json` and `tokenizer_config.json`; the 268 MB
  `models/v3/model.safetensors` still needs to be uploaded and the release
  published (`docs/OPEN_SOURCE.md` §3). Until then CI prints a warning and runs
  the 50 non-model tests (14 skipped).

## [4.1.0] - 2026-12-29

### Added

* **Output Firewall + canary tripwires** (third firewall pillar):
  * `POST /v1/scan/output` scans model output or agent tool arguments for
    registered canary tokens (`OUT-CANARY-01`), caller-supplied ad-hoc strings
    (`OUT-CANARY-02`), private keys, provider API keys (OpenAI/Anthropic-style,
    AWS, GitHub, Slack, Google), JWTs, generic credential assignments,
    Luhn-valid payment card numbers (`OUT-PII-01`) and prompt-leak markers
    (`OUT-LEAK-01`). Returns `allowed` / `review` / `blocked`, risk score,
    masked findings with offsets, `text_hash` and latency; never stores or
    echoes raw output or raw secrets.
  * Canary management: `POST /v1/canaries` (value shown once),
    `GET /v1/canaries`, `DELETE /v1/canaries/{id}`. Values use generated
    `WDCANARY-` + 16-hex tokens stored only as SHA-256 hashes plus a masked
    prefix. Per-key isolation and plan limits (free 3 / pro 25 /
    enterprise 100 canaries).
  * Console: new **Output Leak** tab with canary create/revoke controls, preset
    leak examples, finding list and audit cards for `output_scan` events.
  * Guard proxy: scans assistant content and tool-call arguments through the
    Output Firewall (`PROXY_GUARD_OUTPUT=1`), fails closed on outages, returns
    `wall_output_blocked` / `wall_output_review` with `wall.stage`
    (`output` / `tool_arguments`), and adds `X-WallDict-Output-Guard` response
    headers (`checked` / `disabled` / `skipped-streaming`).
  * Docs: [`docs/OUTPUT_FIREWALL.md`](docs/OUTPUT_FIREWALL.md).
* **Integrations** for using WallDict in any AI app:
  * `integrations/openai_proxy.py` — OpenAI-compatible guard proxy
    (`/v1/chat/completions`, `/v1/models`) covering Input, Output and Agent
    firewalls, upstream auth forwarding/override/no-auth modes, latest vs. all
    scan modes, human-approval wait loop, fail-closed behaviour and OpenAI-style
    error bodies with a `wall` object.
  * `integrations/mcp_server.py` — zero-dependency stdio Model Context Protocol
    server exposing `walldict_scan_text`, `walldict_scan_file`,
    `walldict_intercept_tool_call`, `walldict_get_approval` and
    `walldict_scan_output`.
  * `integrations/walldict_client.py` — shared Python client (scan text/file/
    output, canaries, intercept, approvals, feedback, health).
  * Docs: [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md).
* **Open-source project kit**:
  * `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, this changelog,
    `docs/OPEN_SOURCE.md` (publishing guide), `data/README.md` (data provenance
    and licenses).
  * GitHub Actions CI (`.github/workflows/ci.yml`), issue templates and PR
    template.
  * `scripts/fetch_model.py` to download model weights from Hugging Face.
  * Generated third-party training CSVs and runtime logs are no longer tracked
    in git; they are rebuilt locally with `training/download_datasets.py`,
    `training/augment_attacks.py` and `training/prepare_data.py`.
* Tests: 14 new tests (Output Firewall API/detector/canary lifecycle/audit and
  guard-proxy output guards) — 64 total.

### Changed

* `PLANS` now include `max_canaries` (3 / 25 / 100).
* Gateway version bumped to `4.1.0`; OpenAPI description and tags cover the
  Output Firewall; MCP server version `1.1.0` with `walldict_scan_output`.
* Test suite skips model-dependent tests in checkouts without weights when
  `WALLDICT_ALLOW_MISSING_MODEL=1` (used by CI when no model repo is configured).

## [4.0.0] - 2026-12-28

### Added

* Unified production API gateway: Input Firewall (`/v1/scan/text`,
  `/v1/scan/file` with TXT/MD/CSV/HTML/JSON/DOCX/PDF/image extraction),
  Agent Firewall (`/v1/intercept`, `/v1/policies`, `/v1/approvals/*` with
  five starter policy rules and human-in-the-loop approvals).
* Platform layer: hashed API keys, plans + quotas, per-key rate limiting,
  persistent SQLite audit log, usage/stats endpoints, feedback capture, admin
  API + CLI, web console, OpenAPI docs.
* Legacy `/v2` and `/v3` routes kept for the nightly pipeline.
* Dockerfile, docker-compose, `.env.example`, self-hosting guide, model roadmap
  and cloud training kit (Kaggle/Colab/RunPod notebook + upload zip builder).
* 33 tests.

### Changed

* v3 DistilBERT classifier is the newest model in `models/manifest.json` with
  the documented rules + model fusion scoring.

## [3.0.0] and earlier

* Early research pipeline: v1/v2 DistilBERT fine-tunes, rule engine,
  preprocessing with base64/hex/ROT13/Morse decoding, red-team agent,
  nightly retraining pipeline and evaluation reports. See `legacy/`,
  `logs/eval_report.json` and `docs/MODEL_ROADMAP.md`.

[Unreleased]: https://github.com/WallDict/WallDict/compare/v4.1.0...HEAD
[4.1.0]: https://github.com/WallDict/WallDict/releases/tag/v4.1.0
[4.0.0]: https://github.com/WallDict/WallDict/releases/tag/v4.0.0
