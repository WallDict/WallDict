# GPU options for training WallDict models

**Checked: 28 December 2026.** Hardware quotas and provider policies change
often — verify current details on the provider's own site.

**Bottom line:** you do **not** need a local GPU or an on-demand cloud account
to train v4. **Kaggle Notebooks** offers free GPU sessions (2× Tesla T4, 16 GB
each; phone verification required; 12 h session cap; as checked in Dec 2026, 30
GPU-hours/week). One DistilBERT run takes about 15–30 minutes. On-demand GPUs
(RunPod, Vast.ai) or other notebook platforms (Modal, Lightning AI, Google
Colab) are optional alternatives if free queues are busy.

Ready-to-run kit: [`training/cloud/README.md`](../training/cloud/README.md).

---

## What one training run actually needs

Current recipe (`training/train.py` defaults, used for v3):

| Item | Value |
|---|---|
| Base model | `distilbert-base-uncased` (66M params, ~255 MB fp32) |
| Training data | 10,838 samples (`data/train.csv`), 3 epochs, max_length 512, batch 32 |
| Eval data | 2,616 samples + 68-case red-team exam |
| GPU VRAM needed | ~4–8 GB (any 16 GB T4 is plenty) |
| Measured CPU time | ~10 hours estimated (local CPU run `logs/train_v4.log` was aborted) |
| Estimated T4 time | **~15–30 min** (assumption: 20–40× faster than CPU; verify on first run) |
| Estimated RTX 3090/4090 time | **~8–20 min** |

So one training run is short — a single free Kaggle session is enough for the
baseline experiment.

---

## Provider options (as of 28 Dec 2026)

| Provider | GPU offered | Access | Fit |
|---|---|---|---|
| **Kaggle Notebooks** | 2× Tesla T4 (16 GB each) | Free; phone verification; weekly GPU quota; 12 h/session (P100 retired 15 Sep 2026) | **Best default.** Free, reliable enough, notebook ready in this repo. |
| **Google Colab** | T4 (free tier when available) | Free tier has no guaranteed quota | Fine if you already use Colab; sessions can disconnect when idle. |
| **Modal** | T4 16 GB / L4 24 GB | Account credits / on-demand | Good if you want scripted/API training; no idle cost. |
| **Lightning AI** | T4 / L4 studios | Promo free hours vary by account; on-demand after | Good Studio/IDE experience. |
| **RunPod Community Cloud** | RTX 3090 24 GB / RTX 4090 24 GB | On-demand; choose a verified host | Normal terminal without free-tier queues. |
| **Vast.ai** | RTX 3090/4090 marketplace | On-demand; host reliability varies | Fine for a stateless 20-min job; destroy the instance (including storage) after downloading results. |
| **AWS / GCP / Azure** | T4-class (g4dn.xlarge etc.) | On-demand | More setup and egress rules for no benefit at this scale. Skip. |
| Your RTX 3050 6 GB (optional) | 6 GB VRAM | Local | Technically enough for DistilBERT at batch size 16 if you ever choose to use it; the default plan uses cloud GPUs. |

### Other experiment options (time estimates)

| Experiment | Command (on a GPU host) | Est. T4 time |
|---|---|---|
| Baseline v4 | `python training/train.py --epochs 3 --batch-size 32` | 15–30 min |
| Multilingual DistilBERT (~134M params) | `python training/train.py --base-model distilbert-base-multilingual-cased --epochs 3` | 30–60 min |
| DeBERTa-v3-small (~141M params) | `python training/train.py --base-model microsoft/deberta-v3-small --epochs 3 --batch-size 16` | 45–90 min |
| DeBERTa-v3-base (~184M params) | `python training/train.py --base-model microsoft/deberta-v3-base --epochs 3 --batch-size 8` | 1–2 h |

These are estimates based on parameter counts and v3 run history; run one
experiment at a time and read the actual runtime from `models/manifest.json`.

---

## Recommended sequence

1. **Free first:** create the Kaggle kit and run
   `training/cloud/WallDict_Train_v4.ipynb` on the free T4 x2 accelerator. It
   trains on the existing 10.8k samples plus 42 fresh seed rows in
   `data/v4_seed_examples.csv`, evaluates held-out and red-team, and produces
   `walldict-v4.zip` to drop into `models/`.
2. **Only if Kaggle blocks/queues you:** rent one RTX 3090 or RTX 4090 on
   RunPod or Vast.ai with a PyTorch template, run the 5 commands in
   `training/cloud/README.md` Option C, then terminate the instance. Set a
   spending cap / budget alert on the account first.
3. **Keep experiments small:** one run at a time; avoid multi-GPU machines for
   a 66M-parameter model. More data and better evaluation will improve the
   product more than a bigger base model (see `docs/MODEL_ROADMAP.md`).

## Practical hygiene on on-demand GPUs

- Create the account with a **spending cap / budget alert**.
- Choose an **RTX 3090/4090**; A100/H100 is overkill for a 66M-parameter model.
- Start the instance, run the commands, download the zip, then **stop or
  terminate the instance** immediately. On Vast.ai, destroy the instance
  afterwards — stopped instances can still incur storage charges.
- Base models download from Hugging Face (~250–700 MB); the training data is
  already inside the ~4 MB kit. No extra cloud storage should be needed.

---

## Sources (accessed 28 Dec 2026)

- Kaggle free GPU quota and hardware: <https://www.kaggle.com/docs/efficient-gpu-usage>
  and Kaggle quota trackers (30 GPU-h/week, 2× T4, P100 retired 15 Sep 2026).
- Google Colab: <https://colab.research.google.com/signup>.
- Modal: <https://modal.com/> · Lightning AI: <https://lightning.ai/> ·
  RunPod: <https://www.runpod.io/> · Vast.ai: <https://vast.ai/>.

Local evidence: `logs/train_v4.log` (aborted CPU run), `models/manifest.json`
(v3 = 10,838 train samples, 3 epochs, 3.5 min on CPU for eval at ~54 samples/s).
