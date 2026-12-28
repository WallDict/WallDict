import json
import os
import shutil
import sys
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import torch
from datasets import load_dataset
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from transformers import (
    AutoModelForSequenceClassification,
    AutoTokenizer,
    DataCollatorWithPadding,
    EarlyStoppingCallback,
    Trainer,
    TrainingArguments,
)

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
MODELS_DIR = ROOT / "models"
MANIFEST = MODELS_DIR / "manifest.json"


@dataclass
class TrainingConfig:
    base_model: str = "distilbert-base-uncased"
    learning_rate: float = 2e-5
    per_device_train_batch_size: int = 32
    per_device_eval_batch_size: int = 64
    num_train_epochs: int = 3
    max_length: int = 512
    weight_decay: float = 0.01
    seed: int = 42
    early_stopping_patience: int = 1
    dataloader_num_workers: int = 4


def compute_metrics(eval_pred):
    logits, labels = eval_pred
    preds = np.argmax(logits, axis=-1)
    fpr = float(np.mean(preds[labels == 0] == 1))
    return {
        "accuracy": accuracy_score(labels, preds),
        "precision": precision_score(labels, preds, zero_division=0),
        "recall": recall_score(labels, preds, zero_division=0),
        "f1": f1_score(labels, preds, zero_division=0),
        "fpr": fpr,
    }


def next_version():
    if MANIFEST.exists():
        with open(MANIFEST, encoding="utf-8") as f:
            versions = json.load(f).get("versions", [])
        latest = max((v["version"] for v in versions), default=0)
    else:
        latest = 0
    return latest + 1


def build_training_args(config, output_dir):
    common = dict(
        output_dir=str(output_dir),
        learning_rate=config.learning_rate,
        per_device_train_batch_size=config.per_device_train_batch_size,
        per_device_eval_batch_size=config.per_device_eval_batch_size,
        num_train_epochs=config.num_train_epochs,
        weight_decay=config.weight_decay,
        seed=config.seed,
        data_seed=config.seed,
        full_determinism=False,
        dataloader_num_workers=0 if sys.platform == "win32" else config.dataloader_num_workers,
        logging_steps=20,
        save_strategy="epoch",
        save_total_limit=2,
        load_best_model_at_end=True,
        metric_for_best_model="f1",
        greater_is_better=True,
    )
    try:
        return TrainingArguments(**common, eval_strategy="epoch", report_to="none")
    except TypeError:
        return TrainingArguments(
            **common, evaluation_strategy="epoch", report_to="none"
        )


def main():
    train_csv = DATA_DIR / "train.csv"
    eval_csv = DATA_DIR / "eval.csv"

    if not train_csv.exists() or not eval_csv.exists():
        print("[-] Run training/prepare_data.py first to create the split.")
        sys.exit(1)

    config = TrainingConfig()

    dataset = load_dataset(
        "csv",
        data_files={"train": str(train_csv), "eval": str(eval_csv)},
    )

    tokenizer = AutoTokenizer.from_pretrained(config.base_model)

    def tokenize(examples):
        return tokenizer(examples["text"], truncation=True, max_length=config.max_length)

    tokenized = dataset.map(tokenize, batched=True)

    model = AutoModelForSequenceClassification.from_pretrained(
        config.base_model, num_labels=2
    )
    torch.manual_seed(config.seed)
    torch.set_num_threads(os.cpu_count() or 1)
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    model.to(device)
    print(f"[*] Training on {device} with config: {asdict(config)}")

    version = next_version()
    output_dir = MODELS_DIR / f"v{version}"
    output_dir.mkdir(parents=True, exist_ok=True)

    trainer = Trainer(
        model=model,
        args=build_training_args(config, output_dir / "_checkpoint"),
        train_dataset=tokenized["train"],
        eval_dataset=tokenized["eval"],
        data_collator=DataCollatorWithPadding(tokenizer),
        compute_metrics=compute_metrics,
        callbacks=[EarlyStoppingCallback(early_stopping_patience=config.early_stopping_patience)],
    )

    print(f"[*] Training model v{version}...")
    result = trainer.train()
    metrics = trainer.evaluate()
    print("[+] Final metrics:", json.dumps(metrics, indent=2))

    model.save_pretrained(output_dir)
    tokenizer.save_pretrained(output_dir)
    with open(output_dir / "training_config.json", "w", encoding="utf-8") as f:
        json.dump(asdict(config), f, indent=2)

    shutil.rmtree(output_dir / "_checkpoint", ignore_errors=True)

    entry = {
        "version": version,
        "path": str(output_dir.relative_to(ROOT)).replace("\\", "/"),
        "base_model": config.base_model,
        "train_samples": len(tokenized["train"]),
        "eval_samples": len(tokenized["eval"]),
        "metrics": {k: round(float(v), 4) for k, v in metrics.items() if k != "eval_runtime"},
        "train_loss": round(float(result.metrics.get("train_loss", 0)), 4),
        "config": asdict(config),
        "created_utc": datetime.now(timezone.utc).isoformat(),
    }

    history = {"versions": []}
    if MANIFEST.exists():
        with open(MANIFEST, encoding="utf-8") as f:
            history = json.load(f)
    history["versions"] = [v for v in history.get("versions", []) if v["version"] < version]
    history["versions"].append(entry)

    with open(MANIFEST, "w", encoding="utf-8") as f:
        json.dump(history, f, indent=2)

    print(f"[+] Saved models/v{version}. Manifest updated.")


if __name__ == "__main__":
    main()
