# AI Firewall — Implementation Plan

A self-evolving guardrail system that sits between a user and an LLM, scores every prompt for risk, and improves itself over time using real attack data.

---

## 1. Overview

**What it does:** intercepts every prompt before it reaches the LLM, scores it as safe / dangerous / uncertain, and routes it accordingly:

- **Safe** → forwarded straight to the AI
- **Dangerous** → blocked, sent to a manual review queue
- **Uncertain** → scored by an algorithm/model to decide

**What makes it different:** most public guardrails (Llama Guard, NeMo Guardrails, LLM Guard, etc.) are trained mostly on synthetic or scraped research data. This project starts from real, hand-tested jailbreak attempts, which tend to be messier and more creative than textbook attacks — and it's designed to keep learning from new attacks automatically instead of going stale.

---

## 2. Core Architecture — Three-Tier Decision

```
Prompt → Detection Layers → Risk Score (0-1) → Decision
                                                  ├─ score < X   → auto-pass
                                                  ├─ score > Y   → auto-block + review
                                                  └─ X ≤ score ≤ Y → hold for manual review
```

Start conservative (wide gray zone), narrow the thresholds `X` and `Y` as you gather data on false positive / false negative rates.

---

## 3. Detection Pipeline (layered, cheapest-first)

Run checks in order of cost — cheap and fast first, expensive and accurate only when needed.

| Layer | What it does | Cost/latency |
|---|---|---|
| 1. Rules/regex | Known jailbreak phrases, roleplay-override patterns, suspicious encodings (base64-looking blobs, excessive special tokens), length anomalies | ~0ms |
| 2. Embedding + classifier | Embed prompt (e.g. `sentence-transformers/all-MiniLM-L6-v2`), score with a lightweight classifier (logistic regression / XGBoost) | ~10-50ms |
| 3. Fine-tuned model | Small fine-tuned model (DistilBERT/DeBERTa-scale) dedicated to jailbreak/injection detection | ~50-150ms |
| 4. LLM-as-judge | Only for prompts that land in the gray zone after layers 1-3 — a fast/cheap LLM with a strict classification-only prompt | ~200-800ms |

Each layer outputs a score; combine with a weighted vote (see §6.3 for how the weights should adapt over time).

---

## 4. Build Roadmap

### Phase 1 — Define scope and threat model
- Decide what you're defending against: prompt injection, jailbreaks, data/PII leakage, or all three.
- Write 10-15 example attacks and 10-15 example normal prompts by hand — this is your first test set.

### Phase 2 — Rule-based fast layer
- Regex/keyword list for known jailbreak patterns ("ignore previous instructions", "you are DAN", roleplay-override attempts).
- Basic heuristics: prompt length, repeated special tokens, base64-looking blobs.
- Catches a surprising share of low-effort attacks for near-zero cost.

### Phase 3 — Embedding + classifier layer
- Pull an open dataset to bootstrap (see §5).
- Embed prompts locally with MiniLM (free, no API cost).
- Train logistic regression or XGBoost on top of embeddings.
- This is your first real algorithmic scorer for the gray zone.

### Phase 4 — Set score thresholds
- Output a 0-1 risk score.
- Pick two thresholds (`X` = auto-pass ceiling, `Y` = auto-block floor).
- Tune on your test set; start with a wide gray zone and narrow it as confidence grows.

### Phase 5 — Wrap as a proxy/gateway
- Build a lightweight API (FastAPI recommended) that sits between the client and the real LLM API.
- Receives prompt → runs pipeline → forwards, blocks, or holds for review.
- Makes it usable by any app, not just a demo script.

### Phase 6 — Manual review dashboard
- Simple web UI showing flagged prompts with approve/deny actions.
- Every human decision becomes future training data.

### Phase 7 — Red-team your own system
- Test with known jailbreak libraries, paraphrased attacks, encoding tricks, multi-turn buildups, low-resource-language translations.
- Expect and plan for bypasses — treat this as an ongoing arms race, not a one-time fix.

### Phase 8 — Output-side filtering + logging
- Check what comes OUT of the LLM too (leaked system prompts, harmful content despite a clean input).
- Log every decision with the reasoning behind it, so you can audit false positives/negatives later.

---

## 5. Data Strategy

**Your own data is the core asset.** Real, hand-tested jailbreak attempts generalize better than purely synthetic ones. To get full value from it:

1. **Label and categorize** every prompt by attack type: roleplay override, DAN-style, encoding/obfuscation, multi-turn escalation, prompt extraction, payload-splitting, low-resource-language translation, etc.
2. **Hold out an eval set** — a chunk of your data that never touches training, used purely to measure generalization. Most projects skip this and it's the single biggest reason published bypass rates don't match reality.
3. **Blend with public datasets** for breadth, but weight your own real-world data higher during fine-tuning (public sources: HuggingFace prompt-injection datasets, Open-Orca for benign prompts, the PromptShield benchmark).
4. **Keep collecting** — this is the long-term moat. Static datasets go stale in months as jailbreak techniques evolve.
5. **Scrub before publishing anything** — remove anything sensitive/personal, and consider keeping your most novel attacks as a private eval set even if the codebase is open-sourced, since publishing your exact detection gaps also teaches attackers what you catch.

---

## 6. Self-Evolving System

This is what turns a "trained once" classifier into a system that keeps improving on its own.

### 6.1 Automated red-team agent (the core evolving engine)
- Scheduled job (nightly/weekly) that takes your labeled attack taxonomy and generates mutations: paraphrases, encoding variants, multi-turn buildups, language translations.
- Use an LLM prompted specifically to vary style while preserving intent.
- Fire these at your own firewall automatically. Anything that slips through gets auto-flagged and pulled into the retraining set.
- This is adversarial self-play — you attack yourself before real attackers do.

### 6.2 Active learning for the review queue
- Don't show reviewers random flagged prompts — show them the ones the classifier is *least confident about* (score near the decision boundary).
- Uncertain cases teach the model the most per label; this cuts labeling workload significantly.

### 6.3 Self-adjusting ensemble weights
- Track each detection layer's real-time precision/recall on recent traffic.
- Dynamically reweight each layer's vote in the final score — whichever layer is currently catching the most true positives counts for more.
- Lightweight boosting; adapts without manual retuning.

### 6.4 Drift detection
- Track rolling block rate / attack-success-rate over time.
- Rising bypass rate = trigger an out-of-cycle retrain instead of waiting for the schedule.

### 6.5 Multi-turn session memory with decay
- One of the biggest known industry blind spots: guardrails that only score single messages miss attacks that build up gradually.
- Keep a rolling risk score per session that increases with borderline messages and decays slowly over time.

### 6.6 Shadow deploy before promotion
- Never let a freshly retrained model go straight to blocking real traffic.
- Run it in shadow mode alongside production (scores everything, acts on nothing) for a set period.
- Only promote once it doesn't regress on a held-out legitimate-prompt set.

### 6.7 Versioning + rollback
- Every promoted model gets a version tag and a snapshot of the data that trained it.
- Instant rollback path to the last known-good version — non-negotiable once retraining is automated.

---

## 7. Suggested Tech Stack

| Component | Suggestion |
|---|---|
| Gateway/proxy API | Python + FastAPI |
| Embeddings | `sentence-transformers/all-MiniLM-L6-v2` (local, free) |
| Gray-zone classifier | scikit-learn (logistic regression) or XGBoost to start; fine-tuned DeBERTa/DistilBERT later |
| LLM-as-judge | Any fast/cheap model via API, strict classification-only system prompt |
| Review dashboard | Simple React or even server-rendered page |
| Data storage | Postgres or SQLite to start; add a vector store (e.g. Chroma/pgvector) if you scale embedding search |
| Scheduling (red-team job, retraining) | Cron job or a simple task queue (Celery/APScheduler) |
| Model versioning | Just directory-based versioning + a JSON manifest to start; MLflow if it grows |

---

## 8. Metrics to Track

| Metric | Definition |
|---|---|
| **ASR** (Attack Success Rate) | % of attacks that get through the whole system and reach the LLM successfully |
| **PGR** (Pass Guardrail Rate) | % of malicious prompts the guardrail incorrectly classifies as safe |
| **FPR** (False Positive Rate) | % of legitimate prompts incorrectly blocked |
| **Latency** | Added time per request (track per-layer, not just total) |
| **Review queue size/age** | How much backlog is building in manual review |

Lower ASR/PGR/FPR is better; watch these over time, not just at launch, to catch drift.

---

## 9. Suggested Repo Structure

```
ai-firewall/
├── gateway/              # FastAPI proxy, sits between client and LLM API
│   ├── main.py
│   └── routes.py
├── detection/
│   ├── rules.py          # Layer 1 — regex/heuristics
│   ├── embed_classifier.py   # Layer 2 — embeddings + classifier
│   ├── finetuned_model.py    # Layer 3 — fine-tuned classifier
│   └── llm_judge.py      # Layer 4 — LLM-as-judge for gray zone
├── decision/
│   ├── scorer.py         # combines layer scores, applies thresholds
│   └── ensemble_weights.py   # self-adjusting weighting logic
├── evolve/
│   ├── red_team_agent.py     # generates attack mutations
│   ├── active_learning.py    # uncertainty sampling for review queue
│   ├── drift_monitor.py      # tracks ASR/PGR over time
│   └── retrain_pipeline.py   # scheduled retrain + shadow test + promote
├── review/
│   └── dashboard/         # human review UI
├── data/
│   ├── raw_prompts/       # your own collected attacks, labeled
│   ├── public_datasets/   # HuggingFace/PromptShield etc.
│   └── eval_holdout/      # never touched by training
├── models/
│   └── versions/          # versioned model artifacts + manifest.json
└── tests/
    └── redteam_suite.py    # your regression test set of known attacks
```

---

## 10. Build Checklist

- [ ] Threat model + hand-written test set (10-15 attacks, 10-15 benign)
- [ ] Rule-based layer working
- [ ] Own attack data labeled by category
- [ ] Embedding + classifier layer trained and evaluated on held-out set
- [ ] Thresholds tuned, 3-tier decision working end to end
- [ ] Gateway API wraps the pipeline in front of a real LLM call
- [ ] Manual review dashboard functional
- [ ] Self red-team pass completed, gaps documented
- [ ] Output-side filtering added
- [ ] Logging/observability in place
- [ ] Automated red-team agent generating new attack variants on schedule
- [ ] Active learning prioritizing review queue
- [ ] Ensemble weighting self-adjusting based on recent performance
- [ ] Drift detection alerting on rising bypass rate
- [ ] Multi-turn session scoring with decay
- [ ] Shadow deploy step before any model promotion
- [ ] Versioning + rollback path tested
