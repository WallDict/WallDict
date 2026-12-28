import json
import os
from pathlib import Path

import torch
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from detection.preprocess import scan_variants, text_windows

ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT / "models"
MANIFEST = MODELS_DIR / "manifest.json"
BATCH_SIZE = 16


def resolve_model_path():
    if MANIFEST.exists():
        with open(MANIFEST, encoding="utf-8") as f:
            versions = json.load(f).get("versions", [])
        if versions:
            latest = max(versions, key=lambda v: v["version"])
            return ROOT / latest["path"]
    legacy = ROOT / "my_custom_firewall_model"
    return legacy if legacy.exists() else None


def resolve_device(device=None):
    """Resolve the torch device. Defaults to CPU so serving never grabs a GPU by accident.

    Override with WALLDICT_DEVICE (cpu | cuda | cuda:0 | auto).
    """
    requested = str(device or os.getenv("WALLDICT_DEVICE", "cpu") or "cpu").strip().lower()
    if requested == "auto":
        return torch.device("cuda" if torch.cuda.is_available() else "cpu")
    try:
        resolved = torch.device(requested)
    except (RuntimeError, ValueError):
        return torch.device("cpu")
    if resolved.type == "cuda" and not torch.cuda.is_available():
        print(f"[!] Device '{requested}' requested but CUDA is not available; using cpu.")
        return torch.device("cpu")
    return resolved


def build_windows(text):
    windows, seen = [], set()
    for _, variant in scan_variants(text):
        for window in text_windows(variant):
            key = window.lower()
            if key not in seen:
                seen.add(key)
                windows.append(window)
    return windows


@torch.no_grad()
def score_texts(model, tokenizer, texts, device=None, batch_size=BATCH_SIZE):
    """Max malicious probability over every decoded variant and text window of each input."""
    if device is None:
        device = next(model.parameters()).device
    spans, flat = [], []
    for text in texts:
        windows = build_windows(text) if text and text.strip() else []
        spans.append((len(flat), len(flat) + len(windows)))
        flat.extend(windows)
    probs = []
    for start in range(0, len(flat), batch_size):
        inputs = tokenizer(
            flat[start:start + batch_size], padding=True, truncation=True, max_length=512, return_tensors="pt"
        ).to(device)
        logits = model(**inputs).logits
        probs.extend(torch.softmax(logits, dim=-1)[:, 1].tolist())
    return [max(probs[a:b]) if b > a else 0.0 for a, b in spans]


class ModelScorer:
    def __init__(self, device=None):
        self.tokenizer = None
        self.model = None
        self.device = resolve_device(device)

    def load(self, model_dir=None):
        path = Path(model_dir) if model_dir else resolve_model_path()
        if not path or not Path(path).exists():
            raise FileNotFoundError("No trained model found. Run training/train.py first.")
        self.tokenizer = AutoTokenizer.from_pretrained(path)
        self.model = AutoModelForSequenceClassification.from_pretrained(path)
        self.model.to(self.device)
        self.model.eval()
        return str(path)

    @torch.no_grad()
    def malicious_probability(self, text):
        if not text or not text.strip():
            return 0.0
        return float(score_texts(self.model, self.tokenizer, [text], device=self.device)[0])
