# Cloud training kit (free / cheap GPU — no local GPU needed)

Train WallDict v4 (or any next version) on a rented or free cloud GPU, then bring
the trained weights back into your local repo. Nothing here runs automatically;
you press **Run** when you want to train.

For current price comparisons and sources, see [`docs/TRAINING_OPTIONS.md`](../../docs/TRAINING_OPTIONS.md).

## What is in this folder

| File | Purpose |
|---|---|
| `make_upload_zip.py` | Builds `walldict_cloud_kit.zip` (~4.3 MB) containing only `data/`, `detection/`, `training/`, `evolve/`, `models/manifest.json`, requirements. No local venv, no large `models/v3` weights needed. |
| `WallDict_Train_v4.ipynb` | End-to-end notebook: locate repo → install deps → merge 42 new seed rows → `prepare_data.py` → `train.py` → `evaluate.py` → zip result for download. |
| `merge_seed_examples.py` | Idempotently merges `data/v4_seed_examples.csv` into `data/prompts.csv` (deduped, case-insensitive). |

`data/v4_seed_examples.csv` holds 42 hand-written, fresh examples (24 attacks,
18 hard benign, including two confirmed v3 false positives from a live proxy
smoke test) aimed at v3's measured weak spots. They are **not** copies of
`redteam_test.csv`, so the exam stays held out. They are only a starter: real
customer feedback from `/v1/feedback` and red-team runs is worth more.

> **Fresh clone?** The large generated datasets (`data/train.csv`,
> `data/eval.csv`, `data/external_attacks.csv`, `data/external_benign.csv`,
> `data/external_augmented.csv`) come from third-party sources and are **not**
> committed to git (see [`data/README.md`](../../data/README.md)). Rebuild them
> once on your PC before building the kit:
>
> ```powershell
> pip install -r requirements-train.txt
> python training/download_datasets.py
> python training/augment_attacks.py
> python training/prepare_data.py
> ```

---

## Option A — Kaggle Notebook (free, recommended)

Kaggle gives phone-verified accounts **30 GPU hours per week** on **2× Tesla T4
(16 GB each)**; one T4 is plenty here and a full DistilBERT run takes roughly
15–30 minutes.

1. On your PC create the upload kit:
   ```powershell
   python training/cloud/make_upload_zip.py
   ```
2. Go to [kaggle.com](https://www.kaggle.com) → **Datasets** → **New Dataset** →
   upload `walldict_cloud_kit.zip` → title it `walldict-cloud-kit` → **Create**.
   Kaggle extracts the zip automatically (`data/`, `detection/`, `training/` at the dataset root).
   If your account is not phone-verified yet, verify it first — GPU access requires it.
3. **Notebooks** → **New Notebook** → **File → Import Notebook** →
   upload `training/cloud/WallDict_Train_v4.ipynb`.
4. In the notebook sidebar:
   - **Input** → **+ Add Input** → search `walldict-cloud-kit` → add it.
   - **Session options** → **Accelerator: GPU T4 x2**.
   - Check **Internet** is on (needed to download the Hugging Face base model and pip packages).
5. **Run all** cells. For a background run that doesn't depend on your browser
   staying open: **Save Version → Save & Run All (Commit)**.
6. When it finishes, open the notebook **Output** panel (right sidebar) and
   download `walldict-v4.zip`.

### Bring the model home
Extract `walldict-v4.zip` into your local `WallDict` folder. It contains:

```
models/v4/model.safetensors + tokenizer files + training_config.json
models/manifest.json      (v1..v4 history)
logs/eval_report.json     (held-out + red-team numbers)
```

Restart the gateway (`python -m gateway`) — it auto-loads the newest version in
`models/manifest.json`. Compare the new `logs/eval_report.json` with the v3
baseline in `logs/_eval_v3_after_preprocess.txt` before promoting it.

---

## Option B — Google Colab (free T4 when available)

1. Upload `walldict_cloud_kit.zip` to the root of your Google Drive (`MyDrive`).
2. Open a new Colab notebook: **File → Upload notebook** → `WallDict_Train_v4.ipynb`.
3. **Runtime → Change runtime type → T4 GPU**.
4. Run the cells. Cell 1 automatically unzips `MyDrive/walldict_cloud_kit.zip`
   to `/content/WallDict`; the last cell triggers a browser download of `walldict-v4.zip`.

Free Colab has no guaranteed quota and can disconnect idle sessions; for a
one-off 15–30 minute run it usually works fine. Don't pay for Colab Pro just
for this.

---

## Option C — Cheapest paid GPU (RunPod / Vast.ai, ~$0.10–$0.30 per run)

Use this when free queues are annoying or you want a normal terminal. Rent a
single **RTX 3090 (24 GB)** or **RTX 4090 (24 GB)** with a PyTorch/CUDA template
that already has GPU PyTorch installed. On 28 Dec 2026 RunPod Community Cloud
listed the RTX 3090 around **$0.22/h** and RTX 4090 around **$0.34/h**; Vast.ai
RTX 4090 offers were roughly **$0.33–$0.45/h** median (prices move daily).

On the rented box:

```bash
# 1) Get the lightweight kit onto the pod (upload walldict_cloud_kit.zip via the
#    provider's file upload / JupyterLab, or scp it), then:
unzip walldict_cloud_kit.zip -d WallDict && cd WallDict

# 2) Training dependencies only (do NOT reinstall CPU torch over the CUDA torch):
pip install -q -r requirements-train.txt

# 3) Sanity check the GPU
python -c "import torch; print(torch.cuda.get_device_name(0))"

# 4) Merge seed rows -> split -> train -> evaluate
python training/cloud/merge_seed_examples.py
python training/prepare_data.py
python training/train.py --base-model distilbert-base-uncased --epochs 3 --batch-size 32
python training/evaluate.py

# 5) Package for download
zip -r walldict-v4.zip models/v4 models/manifest.json logs/eval_report.json
```

Download `walldict-v4.zip`, **terminate the pod** (billing is per second/minute
while it runs), then extract the zip into your local `WallDict` folder.

**Estimated cost:** DistilBERT v4 on an RTX 3090/4090 takes roughly 8–20 minutes
→ about **$0.03–$0.12**. Even a multilingual DistilBERT or DeBERTa-v3-small
experiment stays well under $1. See `docs/TRAINING_OPTIONS.md` for the math.

---

## Trying a different base model

`training/train.py` now accepts CLI overrides (defaults match the v3 recipe):

```bash
python training/train.py --help
python training/train.py --base-model distilbert-base-uncased --epochs 3 --batch-size 32
python training/train.py --base-model distilbert-base-multilingual-cased --epochs 3 --batch-size 32
python training/train.py --base-model microsoft/deberta-v3-small --epochs 3 --batch-size 16
python training/train.py --base-model microsoft/deberta-v3-base --epochs 3 --batch-size 8
```

Tips:
- Change **one thing at a time** and keep both `logs/eval_report.json` and the
  red-team per-category numbers for each experiment.
- DeBERTa bases need `sentencepiece` (already in `requirements-train.txt`).
- Larger bases raise CPU inference latency and memory in production — measure
  the gateway latency on the target server before promoting them.
- To roll back, restore the previous `models/manifest.json` (or remove the new
  version entry) and restart the gateway. `training/evaluate.py models/v3` still
  evaluates any older version folder.

## Notes / honest limits

- The notebook was **not executed on Kaggle/Colab from this machine** (no cloud
  account here); it runs the same scripts that produced v3. Expect the first
  Kaggle run to take a couple of extra minutes for `pip install`.
- Kaggle's `/kaggle/input` is read-only — the notebook copies the kit to
  `/kaggle/working/WallDict` before training.
- Training on prepared splits does not modify your local `data/prompts.csv`; only
  the cloud copy gets the seed rows merged.
- `models/v1` and `models/v2` are historical; only ship the newest version in
  production containers.
