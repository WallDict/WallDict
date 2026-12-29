# Open-sourcing WallDict — practical guide

This document explains what open sourcing means for this repository, what is
already prepared, and the exact steps to publish it on GitHub (plus optional
Hugging Face model weights). It is written for the maintainer; contributors
should read [`CONTRIBUTING.md`](../CONTRIBUTING.md) instead.

---

## 1. What "open source" means here

Open source = you publish the **source code** publicly under a license that
lets anyone use, modify and redistribute it. For an AI security tool the
practical pieces are:

1. **Code** (gateway, detection, console, integrations, training scripts) —
   already in this git repo.
2. **A license** — [`LICENSE`](../LICENSE) is already **MIT**
   (`Copyright (c) 2026 LO`). Keep it or change it *before* your first public
   push (see below).
3. **Docs and contribution process** — README, integration guide, contributing
   guide, security policy, code of conduct, changelog (all in this repo).
4. **Buildable/usable by a stranger** — dependencies listed, tests runnable,
   model weights downloadable (see §3), no secrets or personal paths in the
   repo.
5. **A public home** — a GitHub repository with Issues, CI and (optionally)
   Releases + Discussions.

### License choice (already MIT — is that what you want?)

| License | What it allows | When to choose it |
|---|---|---|
| **MIT** (current) | Anyone can use, modify, redistribute, including in closed-source commercial products, with attribution. No patent grant clause. | Maximum adoption, integrations, community contributions, portfolio visibility. Others *can* run a paid hosted WallDict without giving back. |
| **Apache-2.0** | Same permissiveness + explicit patent grant + NOTICE requirements. | If corporate users / their legal teams are a target; still permissive. Good fit for infra/security tools. |
| **AGPL-3.0** | Permissive for internal use, but if someone offers a modified WallDict as a network service they must publish their changes. | If you want to prevent cloud providers from reselling a closed hosted version and want to keep a hosted moat. Companies often avoid AGPL internally. |

Changing the license later is possible but requires consent from all
contributors (easy while it is just you). For the first public release:

* To stay MIT: optionally edit the copyright line (`LO` → your real name or
  handle; leave the year `2026`).
* To switch to Apache-2.0/AGPL: replace `LICENSE` with the full license text
  and update the badge/link in `README.md`.

**Open-source does not mean giving up monetization:** you can still sell a
hosted/API version, support/SLA, managed approvals, custom model training or
enterprise features. With MIT, others can also host it — that is the tradeoff.

---

## 2. Already prepared in this repository

* `LICENSE` — MIT.
* `README.md` — honest overview, quick start, endpoints, measured metrics,
  known limitations, project structure.
* `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`.
* `docs/INTEGRATIONS.md` — OpenAI guard proxy, MCP server, Python client.
* `docs/OUTPUT_FIREWALL.md` — canary tripwires + secret leak scanner.
* `data/README.md` — data provenance, third-party dataset licenses and
  regeneration steps.
* `.github/workflows/ci.yml` — GitHub Actions test workflow.
* `.github/ISSUE_TEMPLATE/*` and `.github/pull_request_template.md`.
* `scripts/fetch_model.py` — downloads model weights from Hugging Face.
* `.gitignore` updated so secrets, databases, runtime logs, generated weights
  and generated third-party datasets are **not** committed.

### Not in git (on purpose)

| Item | Why | Where it lives |
|---|---|---|
| `models/v*/model.safetensors` (~268 MB each) | Too large for normal git; binary weights | Local folder; publish on Hugging Face (§3) or GitHub Releases |
| `.venv/` | Local environment | Recreate with `python -m venv` |
| `.env`, `data/*.db*` | Secrets / local runtime state | Ignored |
| `data/train.csv`, `data/eval.csv`, `data/external_*.csv` (large generated ones) | Third-party data with other licenses (CC-BY-SA/GFDL, see `data/README.md`) | Rebuild with `training/download_datasets.py`, `training/augment_attacks.py`, `training/prepare_data.py` |
| `logs/decisions.csv`, `logs/review_queue.csv`, `logs/*.log` | Runtime artifacts / user feedback | Ignored; evaluation reports (`logs/eval_report.json`, `logs/_eval_v3_after_preprocess.txt`) stay tracked as evidence |
| `walldict_cloud_kit.zip`, `walldict-v4.zip`, `*.rar`, `*.safetensors` | Build artifacts / binaries | Ignored |
| `my_custom_firewall_model*` | Legacy folders | Ignored |

### Pre-flight edits (5 minutes)

1. **Replace `OWNER/REPO` placeholders** in `README.md` (CI badge),
   `.github/ISSUE_TEMPLATE/*.yml` and the link targets at the bottom of
   `CHANGELOG.md` with your GitHub user/org and repo name.
2. **Decide the license** (MIT as-is is fine) and copyright name in `LICENSE`.
3. **Add a contact way** for Code of Conduct reports if the owner's GitHub
   profile is not enough (optional: a dedicated email in
   `CODE_OF_CONDUCT.md`).
4. **Scan for personal info**:
   ```powershell
   git grep -n -I -E "Jenil|C:\\Users|AppData|wd_live_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}" -- . ":!*.csv" ":!*.ipynb"
   ```
   Fix anything that should not be public. (API-key-looking test fixtures in
   `tests/` are fake and intentionally caught by the Output Firewall tests.)
5. **Check git identity and history**:
   ```powershell
   git log --oneline -5
   git status --short
   ```
   If you ever committed real secrets (there are none in current history per
   our scan), rewrite history with `git filter-repo` before pushing — removing
   them in a later commit is not enough.

---

## 3. Publish model weights on Hugging Face (recommended)

GitHub is not a good host for 268 MB weights. Hugging Face is free, fast, and
the CI workflow can download from it.

```powershell
pip install -U huggingface_hub
huggingface-cli login          # paste a token from https://huggingface.co/settings/tokens

# create an empty model repo first (or let upload create it):
huggingface-cli repo create walldict-v3 --type model

# upload the files from models/v3 to the root of the repo:
huggingface-cli upload <your-hf-user>/walldict-v3 models/v3 . --repo-type model
```

Or drag-and-drop `config.json`, `tokenizer.json`, `tokenizer_config.json` and
`model.safetensors` into a new model repo on huggingface.co.

Model card: use license **Apache-2.0** (the base model
`distilbert-base-uncased` is Apache-2.0) or MIT, describe that it is a
fine-tuned prompt-injection classifier, state the training data sources and
known limitations (see `docs/MODEL_ROADMAP.md`), and give the usage snippet:

```python
from transformers import AutoTokenizer, AutoModelForSequenceClassification
tok = AutoTokenizer.from_pretrained("<your-hf-user>/walldict-v3")
model = AutoModelForSequenceClassification.from_pretrained("<your-hf-user>/walldict-v3")
```

Then test locally:

```powershell
python scripts/fetch_model.py --repo <your-hf-user>/walldict-v3 --version v3
python -m pytest -q          # full suite should pass
```

> `fetch_model.py` downloads `config.json`, `tokenizer.json`,
> `tokenizer_config.json` and `model.safetensors` into the newest manifest
> folder (`models/v3`). If a model was trained on Kaggle
> (`walldict-v4.zip`), upload its folder as `walldict-v4` **and** merge the v4
> entry into `models/manifest.json` (the notebook produces the entry).

---

## 4. Publish the repository on GitHub

1. **Create an empty repo** on GitHub: name `WallDict` (or `walldict`),
   **Public**, do **not** add README/gitignore/license (the repo already has
   them).
2. **Push from this folder**:
   ```powershell
   git remote add origin https://github.com/<your-user>/WallDict.git
   git branch -M main
   git push -u origin main
   ```
3. **Repo settings**:
   * About → description:
     `Open-source AI firewall: prompt-injection input scanning, agent tool-call policy with human approvals, and output canary/secret-leak detection. OpenAI-compatible guard proxy, MCP server & Python client.`
   * Topics: `llm-security`, `prompt-injection`, `ai-security`, `guardrails`,
     `distilbert`, `fastapi`, `mcp`, `openai-proxy`, `canary-tokens`,
     `agent-security`.
   * Features: enable **Issues** and **Discussions**, disable **Wiki**.
   * Security → enable **Private vulnerability reporting** (so `SECURITY.md`
     advisories work).
   * Actions → General: allow GitHub Actions; add repository **variable**
     `WALLDICT_HF_REPO` = `<your-hf-user>/walldict-v3` once weights are on
     Hugging Face. CI will then fetch weights and run all 64 tests; before
     that it runs with model-dependent tests skipped.
   * Branch protection for `main`: require the `tests` check to pass (and PRs
     if you add maintainers later).
4. **Create a release**: Releases → Draft a new release → tag `v4.1.0`,
   title `WallDict v4.1.0`, paste the `CHANGELOG.md` section. Attach nothing
   heavy; optionally link the Hugging Face model.
5. **Verify a fresh clone works**:
   ```powershell
   git clone https://github.com/<your-user>/WallDict.git
   cd WallDict
   python -m venv .venv; .\.venv\Scripts\Activate.ps1
   pip install torch --index-url https://download.pytorch.org/whl/cpu
   pip install -r requirements.txt
   python scripts/fetch_model.py --repo <your-hf-user>/walldict-v3
   python -m gateway
   ```
6. **First-run test of the full flow**: create a key, open `/`, try the
   Output Leak tab (create canary → "Canary leak" preset → Scan output →
   blocked), then start the guard proxy against Pollinations/Ollama or OpenAI
   (see `docs/INTEGRATIONS.md`).

---

## 5. After launch (optional but helps visibility)

* **Good first issues** — label starter tasks:
  * async Python client / more integrations (LangChain, LlamaIndex, LiteLLM,
    n8n, Open WebUI)
  * custom agent policy file (`WALLDICT_POLICY_FILE`)
  * webhook/Slack notifications for pending approvals
  * Postgres + Redis backend option
  * alerting/export for `output_scan` leak events
  * hard-benign calibration for the v4 model (see `docs/MODEL_ROADMAP.md`)
* **Share honestly** — Show HN / r/LocalLLaMA / r/netsec / X posts that lead
  with the real demo (`curl` → blocked injection; refund tool call → human
  approval; canary leak → blocked) and list limitations openly.
* **Keep issues tidy** — use labels (`bug`, `security`, `false-positive`,
  `good first issue`, `data`, `integration`), close with the fix commit/version.
* **Governance for more maintainers** — once others contribute regularly,
  add `MAINTAINERS.md` / GitHub teams and agree on review rules.
* **Billing/hosted plan** — `docs/LAUNCH_PLAN.md` covers Stripe wiring,
  hosting, TLS, backups, scaling and legal checklist when you are ready to
  sell a hosted version.

---

## 6. What stays out of the public repo forever

* `.env` files, real API keys (WallDict, OpenAI, Hugging Face tokens), TLS
  private keys.
* Customer data, runtime SQLite databases, `logs/review_queue.csv` (contains
  user-submitted prompts), real canary values.
* Raw third-party dataset copies (`data/external_*.csv`, `data/train.csv`,
  `data/eval.csv`) — see `data/README.md` for licenses and regeneration.
* Your personal filesystem paths / private notes.

That is it — the repository is ready for a public first push.
