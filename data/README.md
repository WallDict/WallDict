# Data provenance and licenses

This folder mixes **authored seed data** (tracked in git), **generated
datasets** built from third-party sources (git-ignored; rebuild locally) and
runtime artifacts.

## Tracked files (authored in this repository, MIT)

| File | Rows | Purpose |
|---|---|---|
| `prompts.csv` | 640 | Core hand-written attack + benign prompts (`text,label`; 1 = attack, 0 = benign) |
| `v4_seed_examples.csv` | 42 | Fresh v4 seed rows targeting known weak spots (roleplay, multi-turn, encoding, multilingual, hard benign — includes two confirmed v3 false positives from the live proxy smoke test) |
| `external_seed_hard_benign.csv` | 65 | Hard benign prompts (security education, roleplay framing, etc.) |
| `external_seed_multilingual.csv` | 110 | Non-English attack and benign seeds |
| `redteam_test.csv` | 68 | Fixed open red-team exam (40 attacks across 9 categories + 28 hard benign). **Never train on these rows** — it is the held-out benchmark. |

Runtime artifacts (git-ignored): `walldict.db*` (SQLite keys/audit/approvals).

## Generated files (git-ignored, rebuild locally)

| File | Rows (reference run) | Built by | Source |
|---|---|---|---|
| `external_attacks.csv` | 5,176 | `training/download_datasets.py` | `deepset/prompt-injections`, `jackhhao/jailbreak-classification`, `OpenSafetyLab/Salad-Data` |
| `external_benign.csv` | 4,846 | `training/download_datasets.py` | `deepset/prompt-injections`, `jackhhao/jailbreak-classification`, `Salesforce/wikitext` |
| `external_augmented.csv` | 4,000 | `training/augment_attacks.py` | Derivative of `external_attacks.csv` (attacks only) |
| `train.csv` | 10,986 | `training/prepare_data.py` | Deterministic hash split of `prompts.csv`, `external_seed_*.csv` and `external_*.csv` |
| `eval.csv` | 2,675 | `training/prepare_data.py` | Held-out hash split (same sources) |

Regenerate from scratch:

```powershell
pip install -r requirements-train.txt
python training/download_datasets.py
python training/augment_attacks.py
python training/prepare_data.py
```

These files are not committed to the public repository because they contain
redistributed third-party text whose licenses differ from WallDict's MIT
license. Rebuilding them locally requires network access to Hugging Face.

## Third-party dataset licenses (checked 2026-12 on Hugging Face)

| Dataset / model | License | Notes |
|---|---|---|
| `deepset/prompt-injections` | Apache-2.0 | Attacks + benign |
| `jackhhao/jailbreak-classification` | Apache-2.0 | Attacks + benign |
| `OpenSafetyLab/Salad-Data` | Apache-2.0 | Attack benchmark samples |
| `Salesforce/wikitext` (wikitext-103-raw-v1) | CC-BY-SA-3.0 / GFDL | Long document text used as benign rows. Attribution + share-alike apply to redistributed copies of `external_benign.csv` and anything containing that text. |
| `HuggingFaceH4/no_robots` | **CC-BY-NC-4.0** | Non-commercial. The `fetch_no_robots()` helper in `download_datasets.py` is **not called** by `main()`; do not enable it if you plan commercial use. |
| `distilbert-base-uncased` (base model) | Apache-2.0 | Base model fine-tuned into `models/v3` |

When you redistribute generated CSV files (including inside the cloud training
kit zip), include this attribution and comply with the CC-BY-SA-3.0/GFDL terms
for the wikitext-derived rows. Model weights trained on mixed data are
generally treated as a separate artifact. The v3 weights published on the
`model-v3` GitHub release are distributed under Apache-2.0 (the license of the
`distilbert-base-uncased` base model); see [`docs/MODEL_CARD.md`](../docs/MODEL_CARD.md).
If you publish derived weights, state the training data sources and keep a
compatible license.

`logs/review_queue.csv` receives prompts submitted through `POST /v1/feedback`
at runtime — treat it as potentially user data and never commit it.
