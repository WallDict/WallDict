# Contributing to WallDict

Thanks for your interest! WallDict is an open-source AI firewall covering
inputs (`/v1/scan/text`, `/v1/scan/file`), agent actions (`/v1/intercept`,
`/v1/approvals/*`) and model output (`/v1/scan/output`, `/v1/canaries`).
Contributions of all sizes are welcome — bug reports, false-positive/negative
samples, new rules, integrations, docs and tests.

## Ground rules

* Be respectful — see [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md).
* **Never post real secrets, API keys, customer data, canary values or
  personal information** in issues, PRs, logs or test fixtures. Use obviously
  fake values (and note that some fake keys/cards are *meant* to be caught by
  the Output Firewall).
* **Security vulnerabilities** go through [`SECURITY.md`](SECURITY.md), not
  public issues.
* Keep claims honest. If something is a heuristic, regex or not yet built, say
  so in code comments and docs.

## Development setup

Requires Python 3.12.

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt -r requirements-dev.txt

# Model weights are not committed to git (268 MB). Fetch v3 from the
# "model-v3" GitHub release once published (or pass --repo <hf-user>/walldict-v3
# for Hugging Face, or --base-url URL for any HTTP host):
python scripts/fetch_model.py
# ...or train your own (see docs/TRAINING_OPTIONS.md)
```

Run the gateway: `python -m gateway` (http://127.0.0.1:8000, console at `/`,
OpenAPI at `/docs`).

Without model weights the model-dependent tests are skipped when you set
`WALLDICT_ALLOW_MISSING_MODEL=1`; the rest still run.

```powershell
$env:WALLDICT_ALLOW_MISSING_MODEL = "1"
python -m pytest -q
```

With weights present, run the full suite:

```powershell
python -m pytest -q
```

### Useful manual checks

```powershell
# Run only integration/proxy/MCP/client tests
python -m pytest -q tests/test_integrations.py

# Run only Output Firewall tests
python -m pytest -q tests/test_output_firewall.py

# Syntax-check the console JS (needs Node.js; optional)
# extract the <script> block and run: node --check <file>
```

## Where to contribute

### False positives / false negatives (no ML required)

The fastest way to improve detection quality is real misclassified text:

1. Open a **bug report** with the exact prompt/output (sanitized) and what you
   expected (`allowed` vs `review` vs `blocked`). Or call `POST /v1/feedback`
   against your own instance.
2. For data PRs, add paraphrasings — **never copy examples from
   `data/redteam_test.csv`** (it is the fixed exam) — to:
   * `data/prompts.csv` (authored labeled rows, `text,label`)
   * `data/v4_seed_examples.csv` (fresh examples targeting weak spots)
   * `data/external_seed_hard_benign.csv` / `external_seed_multilingual.csv`
     (hard benign and multilingual seeds)
3. Keep rows free of PII, real credentials and third-party copyrighted text
   you cannot license. See [`data/README.md`](data/README.md).
4. Check for duplicates before adding: `python -c` one-liner or your editor;
   the data pipeline deduplicates exact text, but near-duplicates hurt eval.

### Input Firewall rules

* Regex/heuristic rules live in `detection/rules.py` (`rule_score` returns
  hits + score). Add focused patterns, avoid catastrophic backtracking, and
  add both attack and benign tests in `tests/test_preprocess.py` or
  `tests/test_api.py`.
* Keep rule weights calibrated so single weak signals do not block alone.

### Agent Firewall policies

* Built-in rules live in `gateway/agent_firewall.py` (`DEFAULT_RULES`). Each
  rule returns `ALLOWED` / `BLOCKED` / `PENDING_APPROVAL` with rule ID,
  severity, reason and risk score.
* Add tests for allowed, blocked and approval paths in `tests/test_api.py`.

### Output Firewall (canaries & secret leaks)

* Detection lives in `gateway/leak_detector.py`, persistence/API in
  `gateway/output_service.py`, routes in `gateway/multimodal_gateway.py`.
* New secret formats need a clear rule ID, severity, masked preview and
  tests in `tests/test_output_firewall.py` (include a clean look-alike that
  must **not** trigger).
* Previews must never leak the full secret; canary values are only stored as
  SHA-256 hashes.

### Integrations

* `integrations/openai_proxy.py` (OpenAI-compatible guard proxy),
  `integrations/mcp_server.py` (stdio MCP server),
  `integrations/walldict_client.py` (shared client).
* New integrations (LangChain, LlamaIndex, n8n, LiteLLM callback, async
  client, webhook notifications, …) are very welcome — reuse
  `WallDictClient` where possible and add tests in
  `tests/test_integrations.py`.
* Update [`docs/INTEGRATIONS.md`](docs/INTEGRATIONS.md) for any new
  env var, error code or tool.

### Docs & deployment

Deployment recipes, Docker/Kubernetes examples, Postgres/Redis swaps and
training improvements are all welcome.

## Pull request process

1. Fork, create a branch (`feat/…`, `fix/…`, `docs/…`).
2. Keep changes focused. Run `python -m pytest -q` with model weights
   available if you can.
3. Fill in the PR template: what changed, tests run, docs updated, data
   license confirmation if data changed.
4. CI runs the suite on Python 3.12. It downloads the model weights from
   Hugging Face when the repository variable `WALLDICT_HF_REPO` is set;
   otherwise model-dependent tests are skipped.
5. By contributing you agree your contribution is licensed under the
   repository's MIT License.

## Commit & code style

* Plain Python 3.12 with type hints where practical, small focused modules.
* No new runtime dependencies unless necessary; the HTTP client uses
  `requests`, the MCP server uses only the standard library.
* Never log raw scanned secrets or canary values; keep audit entries to
  hashes, lengths and masked previews.
* Don't change model thresholds silently; explain calibration changes in the
  PR and update `docs/MODEL_ROADMAP.md` if the model changes.

## Reporting model evaluation numbers

If you retrain or change the model, report:
held-out metrics (accuracy/precision/recall/F1/FPR), the fixed 68-case
red-team exam result, and what changed in the data. Put raw reports in
`logs/eval_report.json` (tracked) rather than screenshots.

## Release checklist (maintainers)

1. Update [`CHANGELOG.md`](CHANGELOG.md) and `VERSION` in
   `gateway/multimodal_gateway.py` / `integrations/openai_proxy.py` as needed.
2. Ensure `python -m pytest -q` passes with model weights.
3. Tag `vX.Y.Z` and create a GitHub Release with notes.
4. If model weights changed, upload the new `models/vN` folder to Hugging
   Face and update `models/manifest.json`.
