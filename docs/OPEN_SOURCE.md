# Open-sourcing WallDict — practical guide

This document explains what open sourcing means for this repository, what is
already prepared, and the exact steps to publish it on GitHub (plus optional
Hugging Face model weights). It is written for the maintainer; contributors
should read [`CONTRIBUTING.md`](../CONTRIBUTING.md) instead.

> **Publication status (29 Dec 2026):** published at
> **https://github.com/WallDict/WallDict** under the MIT License
> (`Copyright (c) 2026 WallDict`), with release **v4.1.0**, CI, branch
> protection (`tests` check), private vulnerability reporting, Discussions and
> topics configured.
>
> **Model weights are not uploaded yet.** The `model-v3` release is prepared as
> a **draft** (title, notes and the three small files: `config.json`,
> `tokenizer.json`, `tokenizer_config.json`), but the 268 MB
> `model.safetensors` has not been attached — the connection used for publishing
> only uploads to GitHub at ~50 KB/s (~90 minutes for the file). Until the draft
> is published, `python scripts/fetch_model.py` returns 404 and CI runs the 50
> non-model tests while skipping the 14 model-dependent tests with a warning.
> To finish, see the two commands in §3 Option A. Optional follow-ups:
> Hugging Face mirror (set repository variable `WALLDICT_HF_REPO`) and Kaggle
> v4 training. The steps below are kept as the reference runbook (including
> for forks).

---

## 1. What "open source" means here

Open source = you publish the **source code** publicly under a license that
lets anyone use, modify and redistribute it. For an AI security tool the
practical pieces are:

1. **Code** (gateway, detection, console, integrations, training scripts) —
   already in this git repo.
2. **A license** — [`LICENSE`](../LICENSE) is **MIT**
   (`Copyright (c) 2026 WallDict`). Keep it or change it *before* your first
   public push (see below).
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
| **MIT** (current) | Anyone can use, modify, redistribute, including in closed-source products, with attribution. No patent grant clause. | Maximum adoption, integrations, community contributions, portfolio visibility. |
| **Apache-2.0** | Same permissiveness + explicit patent grant + NOTICE requirements. | If corporate users or their legal teams want an explicit patent grant; still permissive. Good fit for infra/security tools. |
| **AGPL-3.0** | Permissive for internal use, but if someone offers a modified WallDict as a network service they must publish their changes. | If you want modifications of a network-deployed version to be published back. Some companies avoid AGPL internally. |

Changing the license later is possible but requires consent from all
contributors (easy while it is just you). For the first public release:

* To stay MIT: optionally edit the copyright line (`WallDict` → your legal
  name or organization; leave the year `2026`).
* To switch to Apache-2.0/AGPL: replace `LICENSE` with the full license text
  and update the badge/link in `README.md`.

---

## 2. Already prepared in this repository

* `LICENSE` — MIT.
* `README.md` — honest overview, quick start, endpoints, measured metrics,
  known limitations, project structure.
* `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `CHANGELOG.md`.
* `docs/INTEGRATIONS.md` — OpenAI guard proxy, MCP server, Python client.
* `docs/OUTPUT_FIREWALL.md` — canary tripwires + secret leak scanner.
* `docs/MODEL_CARD.md` — model v3 details, evaluation, known failure modes,
  weights license.
* `data/README.md` — data provenance, third-party dataset licenses and
  regeneration steps.
* `.github/workflows/ci.yml` — GitHub Actions test workflow (fetches model
  weights when the release is public and runs all 64 tests; otherwise skips
  the 14 model-dependent tests with a warning and runs the other 50).
* `.github/ISSUE_TEMPLATE/*`, `.github/pull_request_template.md`,
  `.github/dependabot.yml` (GitHub Actions updates only; Python dependencies
  are upgraded manually as a tested set).
* `scripts/fetch_model.py` — downloads model weights from the `model-v3`
  GitHub release by default (Hugging Face via `--repo` / `WALLDICT_HF_REPO`).
* `CITATION.cff` — lets GitHub show a "Cite this repository" button.
* `.gitignore` updated so secrets, databases, runtime logs, generated weights
  and generated third-party datasets are **not** committed.

### Not in git (on purpose)

| Item | Why | Where it lives |
|---|---|---|
| `models/v*/model.safetensors` (~268 MB each) | Too large for normal git; binary weights | `model-v3` GitHub release (§3) — draft prepared, `model.safetensors` upload pending; optional Hugging Face mirror |
| `.venv/` | Local environment | Recreate with `python -m venv` |
| `.env`, `data/*.db*` | Secrets / local runtime state | Ignored |
| `data/train.csv`, `data/eval.csv`, `data/external_*.csv` (large generated ones) | Third-party data with other licenses (CC-BY-SA/GFDL, see `data/README.md`) | Rebuild with `training/download_datasets.py`, `training/augment_attacks.py`, `training/prepare_data.py` |
| `logs/decisions.csv`, `logs/review_queue.csv`, `logs/*.log` | Runtime artifacts / user feedback | Ignored; evaluation reports (`logs/eval_report.json`, `logs/_eval_v3_after_preprocess.txt`) stay tracked as evidence |
| `walldict_cloud_kit.zip`, `walldict-v4.zip`, `*.rar`, `*.safetensors` | Build artifacts / binaries | Ignored |
| `my_custom_firewall_model*` | Legacy folders | Ignored |

### Pre-flight edits (5 minutes)

1. **`OWNER/REPO` placeholders** — done for this repository: links point to
   `WallDict/WallDict`. Forks should replace them with their own owner/repo.
2. **License & copyright holder** — done: MIT, `Copyright (c) 2026 WallDict`
   (matches the license GitHub generated when the repository was created).
3. **Code of Conduct contact** — reports go through the repository owner's
   GitHub profile; add a dedicated email in `CODE_OF_CONDUCT.md` if you want
   one (optional).
4. **Personal info scan** — done; the tree and history contain no personal
   paths. Re-run before each release:
   ```powershell
   git grep -n -I -E "C:\\\\Users|AppData|wd_live_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9]{20,}" -- . ":!*.csv" ":!*.ipynb"
   ```
   (API-key-looking test fixtures in `tests/` are fake and intentionally caught
   by the Output Firewall tests.)
5. **Check git identity and history**:
   ```powershell
   git log --oneline -5
   git status --short
   ```
   If you ever committed real secrets (there are none in current history per
   our scan), rewrite history with `git filter-repo` before pushing — removing
   them in a later commit is not enough.

---

## 3. Model weights: GitHub release assets + optional Hugging Face mirror

Model weights are **not committed to git**. The designated home is a dedicated
GitHub release tag **`model-v3`** (4 files: `config.json`, `tokenizer.json`,
`tokenizer_config.json`, `model.safetensors`, ~268 MB). GitHub release assets
allow files up to 2 GB, while git history does not. `python
scripts/fetch_model.py` and CI download from that release by default, so once
the release is public a fresh clone needs no extra configuration.

**Current state:** tag `model-v3` and a **draft release** exist on GitHub with
the three small files; `model.safetensors` is still only local
(`models/v3/model.safetensors`). Until the two commands below are run, the
default download URL returns 404 and CI skips model-dependent tests.

### Option A — GitHub release assets

```powershell
# Finish the prepared draft (maintainers, from the repo root, with gh logged in):
gh release upload model-v3 models/v3/model.safetensors     # ~268 MB; no resume — re-run if interrupted
gh release edit model-v3 --draft=false --latest=false      # publish it (keeps v4.1.0 as Latest)
```

Verify and refresh CI:

```powershell
python scripts/fetch_model.py        # now downloads all four files into models/v3/
gh run list --workflow ci.yml --branch main --limit 1
gh run rerun <run-id>                # re-runs the latest CI run with the weights available (all 64 tests)
```

To replace assets later: `gh release upload model-v3 <file> --clobber`.
Forks/re-creates can make the release from scratch:
`gh release create model-v3 models/v3/config.json models/v3/tokenizer.json models/v3/tokenizer_config.json models/v3/model.safetensors --title "WallDict model weights v3 (DistilBERT)" --notes-file <notes> --latest=false`.
When a new model (e.g. v4 trained on Kaggle) is promoted to
`models/manifest.json`, create a release `model-v4`, update
`DEFAULT_RELEASE_TAG` in `scripts/fetch_model.py` and `docs/MODEL_CARD.md`, then
fetch with `python scripts/fetch_model.py --version v4`.

### Option B — Hugging Face mirror (optional, better discoverability)

```powershell
pip install -U huggingface_hub
huggingface-cli login          # paste a token from https://huggingface.co/settings/tokens

# create an empty model repo first (or let upload create it):
huggingface-cli repo create walldict-v3 --type model

# upload the files from models/v3 to the root of the repo:
huggingface-cli upload WallDict/walldict-v3 models/v3 . --repo-type model
```

Or drag-and-drop `config.json`, `tokenizer.json`, `tokenizer_config.json` and
`model.safetensors` into a new model repo on huggingface.co. Use license
**Apache-2.0** (the base model `distilbert-base-uncased` is Apache-2.0), copy
the relevant parts of `docs/MODEL_CARD.md`, and give the usage snippet:

```python
from transformers import AutoTokenizer, AutoModelForSequenceClassification
tok = AutoTokenizer.from_pretrained("WallDict/walldict-v3")
model = AutoModelForSequenceClassification.from_pretrained("WallDict/walldict-v3")
```

Then set the repository variable `WALLDICT_HF_REPO=WallDict/walldict-v3` so CI
prefers Hugging Face, and test locally:

```powershell
python scripts/fetch_model.py --repo WallDict/walldict-v3 --version v3
python -m pytest -q          # full suite should pass
```

> `fetch_model.py` downloads `config.json`, `tokenizer.json`,
> `tokenizer_config.json` and `model.safetensors` into the newest manifest
> folder (`models/v3`). Sources: default = `model-v3` GitHub release;
> `--repo` / `WALLDICT_HF_REPO` = Hugging Face; `--base-url` = any HTTP
> directory. If a model was trained on Kaggle (`walldict-v4.zip`), merge its v4
> entry into `models/manifest.json` (the notebook produces the entry).

---

## 4. Publish the repository on GitHub

> **Done for this repository:** `https://github.com/WallDict/WallDict` is
> public. Its only pre-existing commit was an auto-generated `LICENSE`
> (MIT, `Copyright (c) 2026 WallDict`), which is identical to what the project
> now ships; the full history was pushed over it. The steps below are the
> runbook for forks / re-publishing.

1. **Create or reuse a public repo** named `WallDict`. If the repo already
   exists with only a generated `LICENSE`, that commit can be replaced by this
   history (our `LICENSE` is the same MIT text).
2. **Push from this folder** (for this repo `origin` is already set):
   ```powershell
   git remote add origin https://github.com/WallDict/WallDict.git   # once
   git branch -M main
   git push -u origin main
   # If the remote only has a GitHub-generated LICENSE/README placeholder commit:
   # git push --force-with-lease origin main
   ```
3. **Repo settings** (applied for `WallDict/WallDict`):
   * About → description:
     `Open-source AI firewall for the whole LLM/agent loop: prompt-injection input scanning, tool-call policy with human approvals, and output canary/secret-leak detection. OpenAI-compatible guard proxy, MCP server & Python client.`
   * Topics: `llm-security`, `prompt-injection`, `ai-security`, `guardrails`,
     `agent-security`, `distilbert`, `fastapi`, `mcp`,
     `model-context-protocol`, `openai-proxy`, `canary-tokens`, `python`.
   * Features: **Issues** on, **Discussions** on, **Wiki** off.
   * Security → **Private vulnerability reporting** on (so `SECURITY.md`
     advisories work) and Dependabot alerts on.
   * Actions → allowed (default). CI tries to download the `model-v3` release
     assets and runs all 64 tests when the release is public; until then it
     prints a warning and runs the 50 non-model tests (14 skipped).
     Optionally add repository **variable** `WALLDICT_HF_REPO` =
     `WallDict/walldict-v3` to prefer a Hugging Face mirror instead.
   * Branch protection for `main`: `tests` status check required (strict),
     force pushes and deletions blocked, conversation resolution required,
     admins not enforced.
   * Dependabot: monthly GitHub Actions updates (pip is excluded so
     requirements stay at their tested versions).
4. **Releases**: `v4.1.0` (published, Latest, with `CHANGELOG.md` notes) and
   `model-v3` (draft model weights, marked non-latest once published). Create
   the next release with
   `gh release create vX.Y.Z --title "WallDict vX.Y.Z" --notes-file ...`.
5. **Verify a fresh clone works** (after the model weights release is public):
   ```powershell
   git clone https://github.com/WallDict/WallDict.git
   cd WallDict
   python -m venv .venv; .\.venv\Scripts\Activate.ps1
   pip install torch --index-url https://download.pytorch.org/whl/cpu
   pip install -r requirements.txt
   python scripts/fetch_model.py        # downloads v3 weights from the model-v3 release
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
* **Optional self-hosting** — if you decide to deploy it somewhere,
  `docs/HOSTING.md` covers a single-container deployment, TLS, backups,
  scaling and a security/privacy checklist. Hosting is optional; the project
  works locally and has no hosted service or account system.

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
