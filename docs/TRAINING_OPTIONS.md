# Cheap GPU options for training WallDict models

**Checked: 28 December 2026.** Cloud prices change often — verify on the
provider's pricing page before paying. All prices in USD.

**Bottom line:** you do **not** need to spend money to train v4. **Kaggle
Notebooks** gives 30 free GPU hours per week (2× Tesla T4, 16 GB each, phone
verification, 12 h session cap). One DistilBERT run takes about 15–30 minutes.
If you want a real terminal without free-tier queues, **RunPod Community Cloud**
(RTX 3090 ~$0.22/h or RTX 4090 ~$0.34/h) or **Vast.ai** (~$0.33–$0.45/h median
for an RTX 4090) costs roughly **$0.05–$0.15 per training run**. Avoid paying
for Colab Pro, A100s, or AWS/GCP on-demand for a 66M-parameter model.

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

So the entire training budget is “a fraction of one GPU-hour”. Anything marketed
as a monthly subscription is overkill unless you will run dozens of experiments.

---

## Option comparison (as of 28 Dec 2026)

| Provider | GPU offered | Price | Free allowance | Est. cost for one v4 run | Verdict |
|---|---|---|---|---|---|
| **Kaggle Notebooks** | 2× Tesla T4 (16 GB each) | $0 | **30 GPU-h/week** (resets weekly; phone verification; 12 h/session; P100 retired 15 Sep 2026) | **$0** | **Best default.** Free, reliable enough, notebook ready in this repo. |
| **Modal (Starter)** | T4 16 GB / L4 24 GB | T4 **$0.54/h** ($0.000150/s), L4 **$0.74/h** ($0.000206/s) | **$30/month free credits** on Starter (reported for 2026) | **$0** (covered by credits ~55 T4-hours) | Best if you want scripted/API training and per-second billing. No idle cost. |
| **Lightning AI** | T4 / L4 studios | T4 **$0.55/h**, L4 **$0.79/h** (pay-as-you-go) | New accounts get **up to ~50–80 free GPU hours** (promo varies) | likely **$0** with credits | Good Studio/IDE experience; free allowance is promo-dependent. |
| **RunPod Community Cloud** | RTX 3090 24 GB / RTX 4090 24 GB | RTX 3090 **~$0.22/h**, RTX 4090 **~$0.34/h** (Secure Cloud ~$0.50 / ~$0.89) | None | **~$0.03–$0.12** | Cheapest reliable paid option. Per-second billing, pick a verified host, set a spending limit. |
| **Vast.ai** | RTX 3090/4090 marketplace | RTX 4090 **~$0.33–$0.45/h median**; cheapest listings $0.07–$0.31/h; interruptible cheaper | None | **~$0.05–$0.15** (on a median host) | Cheapest on paper, variable host reliability. Fine for a stateless 20-min job. Watch storage billing while stopped. |
| **Google Colab** | T4 (free), L4/A100 (paid) | Free T4 when available; PAYG **$9.99 per 100 compute units** (T4 ≈ 1.1–1.2 CU/h ≈ $0.11–$0.12/h) | Free T4, no guaranteed quota | **$0** free, or ~$0.03 with PAYG | Fine if you already use Colab; don't subscribe just for this. |
| **AWS / GCP / Azure** | T4-class (g4dn.xlarge etc.) | ~$0.35–$0.53/h on-demand (spot lower) | Free-tier credits sometimes | ~$0.15–$0.30 + setup | More setup and egress rules for no benefit at this scale. Skip. |
| Your RTX 3050 6 GB (optional, not used) | RTX 3050 6 GB | $0 | — | ~15–30 min with batch size 16 | You asked not to use your GPU; it is technically enough for DistilBERT if you ever change your mind. |

### Other upgrade experiments (estimates)

| Experiment | Command (on cloud GPU) | Est. T4 time | Est. paid cost |
|---|---|---|---|
| Baseline v4 | `python training/train.py --epochs 3 --batch-size 32` | 15–30 min | $0 (Kaggle) / $0.03–$0.15 paid |
| Multilingual DistilBERT (~134M params) | `python training/train.py --base-model distilbert-base-multilingual-cased --epochs 3` | 30–60 min | ~$0.27–$0.54 at T4 rates; ~$0.11–$0.34 on RunPod 3090/4090 |
| DeBERTa-v3-small (~141M params) | `python training/train.py --base-model microsoft/deberta-v3-small --epochs 3 --batch-size 16` | 45–90 min | ~$0.40–$0.80 at T4 rates |
| DeBERTa-v3-base (~184M params) | `python training/train.py --base-model microsoft/deberta-v3-base --epochs 3 --batch-size 8` | 1–2 h | ~$0.54–$1.10 at T4 rates |

These are estimates based on parameter counts and v3 run history; run one
experiment at a time and read the actual runtime from `models/manifest.json`.

---

## Recommended plan for you

1. **Today, $0:** create the Kaggle kit and run `training/cloud/WallDict_Train_v4.ipynb`
   on the free T4 x2 accelerator. It trains on the existing 10.8k samples plus
   42 fresh seed rows in `data/v4_seed_examples.csv`, evaluates held-out and
   red-team, and gives you `walldict-v4.zip` to drop into `models/`.
2. **Only if Kaggle blocks/queues you:** put **$5** on RunPod (or Vast.ai), rent
   one RTX 3090 or RTX 4090 with a PyTorch template, run the 5 commands in
   `training/cloud/README.md` Option C, then terminate the pod. Expect $0.10–$0.30
   total including a few minutes of setup. Set a provider spending limit first.
3. **Don't** rent monthly GPU subscriptions or multi-GPU machines until the data
   flywheel is producing hundreds of new labeled examples per week. More data and
   better evaluation will improve the product more than a bigger base model
   (see `docs/MODEL_ROADMAP.md`).

## Cost hygiene when renting by the hour

- Create the account with a **spending limit / budget alert** (RunPod and Vast
  both support balance-based billing — never leave a large balance if unsure).
- Choose an **RTX 3090/4090**; an A100/H100 is 5–10× the price for no benefit
  on a 66M-parameter model.
- Start the pod, run the commands, download the zip, **stop/terminate the pod**
  immediately. Set a reminder if you get distracted — idle GPUs bill.
- On Vast.ai remember **storage on stopped instances is still billed**; destroy
  the instance after downloading results.
- Base models download for free from Hugging Face (~250–700 MB); the training
  data is already inside the ~4 MB kit. No cloud storage or egress fees needed
  beyond that.

---

## Sources (accessed 28 Dec 2026)

- Kaggle free GPU quota and hardware: <https://www.kaggle.com/docs/efficient-gpu-usage>
  and Kaggle quota trackers (30 GPU-h/week, 2× T4, P100 retired 15 Sep 2026).
- Modal pricing (per-second rates, $30 Starter credits): <https://modal.com/pricing>
  (T4 $0.000150/s, L4 $0.000206/s).
- RunPod pricing (Community vs Secure Cloud): <https://www.runpod.io/pricing>
  (RTX 4090 Community ~$0.34/h, Secure ~$0.89/h; RTX 3090 Community ~$0.22/h, Secure ~$0.50/h).
- Vast.ai live GPU pricing: <https://vast.ai/pricing> (RTX 4090 median ~$0.33–$0.45/h in Dec 2026 listings roundups).
- Lightning AI pricing: <https://lightning.ai/pricing> and <https://code.lightning.ai/pricing>
  (T4 $0.55/h, L4 $0.79/h; new-account free GPU hours quoted as 50–80 depending on promo).
- Google Colab signup / compute units: <https://colab.research.google.com/signup>
  ($9.99 per 100 compute units; T4 ≈ 1.1–1.2 CU/h).

Local evidence: `logs/train_v4.log` (aborted CPU run), `models/manifest.json`
(v3 = 10,838 train samples, 3 epochs, 3.5 min on CPU for eval at ~54 samples/s).
