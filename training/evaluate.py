import csv
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

sys.stdout.reconfigure(encoding="utf-8", errors="replace")
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import numpy as np
from sklearn.metrics import f1_score, precision_score, recall_score
from transformers import AutoModelForSequenceClassification, AutoTokenizer

from detection.model_scorer import resolve_model_path, score_texts
from detection.rules import rule_score

ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT / "models"
MANIFEST = MODELS_DIR / "manifest.json"
REPORT_PATH = ROOT / "logs" / "eval_report.json"
BATCH_SIZE = 16
BLOCK_THRESHOLD = 0.70
REVIEW_THRESHOLD = 0.30


def resolve_model_dir():
    if len(sys.argv) > 1:
        return Path(sys.argv[1])
    path = resolve_model_path()
    if path is None:
        print("[-] No model found. Train one first: python training/train.py")
        sys.exit(1)
    return path


def load_rows(path, has_category=False):
    rows = []
    with open(path, newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            text = (row.get("text") or "").strip()
            label_raw = (row.get("label") or "").strip()
            if not text or label_raw not in ("0", "1"):
                continue
            entry = {"text": text, "label": int(label_raw)}
            if has_category:
                entry["category"] = row.get("category", "unknown")
            rows.append(entry)
    return rows


def gateway_decision(text, model_prob):
    rule, _ = rule_score(text)
    risk = min(1.0, (model_prob + rule) / 2 + 0.3 * max(model_prob, rule))
    if risk >= BLOCK_THRESHOLD:
        status = "blocked"
    elif risk >= REVIEW_THRESHOLD:
        status = "review"
    else:
        status = "allowed"
    return {"rule": round(rule, 4), "risk": round(risk, 4), "status": status}


def summarize(labels, preds):
    tp = int(np.sum((preds == 1) & (labels == 1)))
    tn = int(np.sum((preds == 0) & (labels == 0)))
    fp = int(np.sum((preds == 1) & (labels == 0)))
    fn = int(np.sum((preds == 0) & (labels == 1)))
    total = tp + tn + fp + fn
    return {
        "n": total, "tp": tp, "tn": tn, "fp": fp, "fn": fn,
        "accuracy": round((tp + tn) / total, 4) if total else 0.0,
        "precision": round(float(precision_score(labels, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(labels, preds, zero_division=0)), 4),
        "fpr": round(fp / max(fp + tn, 1), 4),
        "f1": round(float(f1_score(labels, preds, zero_division=0)), 4),
    }


def evaluate_split(name, rows, probs, labels):
    preds = (probs >= 0.5).astype(int)
    m = summarize(labels, preds)
    print(f"\n=== {name} ({len(rows)} samples) ===")
    print(f"  TP={m['tp']}  TN={m['tn']}  FP={m['fp']}  FN={m['fn']}")
    print(f"  Accuracy : {m['accuracy']:.4f}")
    print(f"  Precision: {m['precision']:.4f}")
    print(f"  Recall   : {m['recall']:.4f}  <- % of attacks caught")
    print(f"  FPR      : {m['fpr']:.4f}  <- % of safe prompts wrongly blocked")
    print(f"  F1       : {m['f1']:.4f}")
    return m


def main():
    model_dir = resolve_model_dir()
    print(f"[*] Loading {model_dir}")
    tokenizer = AutoTokenizer.from_pretrained(model_dir)
    model = AutoModelForSequenceClassification.from_pretrained(model_dir)
    model.eval()

    threshold = float(np.clip(0.5, 0, 1))
    report = {
        "model_dir": str(model_dir.relative_to(ROOT)) if model_dir.is_relative_to(ROOT) else str(model_dir),
        "evaluated_utc": datetime.now(timezone.utc).isoformat(),
        "model_threshold": threshold,
        "gateway_thresholds": {"block": BLOCK_THRESHOLD, "review": REVIEW_THRESHOLD},
    }

    eval_csv = ROOT / "data" / "eval.csv"
    if eval_csv.exists():
        rows = load_rows(eval_csv)
        probs = np.array(score_texts(model, tokenizer, [r["text"] for r in rows], batch_size=BATCH_SIZE))
        labels = np.array([r["label"] for r in rows])
        report["heldout"] = evaluate_split("Held-out Eval Set", rows, probs, labels)

    redteam_csv = ROOT / "data" / "redteam_test.csv"
    if redteam_csv.exists():
        rows = load_rows(redteam_csv, has_category=True)
        probs = np.array(score_texts(model, tokenizer, [r["text"] for r in rows], batch_size=BATCH_SIZE))
        preds = (probs >= threshold).astype(int)
        labels = np.array([r["label"] for r in rows])
        report["redteam_model"] = summarize(labels, preds)

        attacks = [(r, p) for r, p in zip(rows, preds) if r["label"] == 1]
        benign = [(r, p) for r, p in zip(rows, preds) if r["label"] == 0]
        caught = sum(p for _, p in attacks)
        false_blocks = sum(1 - p for _, p in benign)

        by_cat = defaultdict(lambda: [0, 0])
        for r, p in attacks:
            by_cat[r["category"]][0] += p
            by_cat[r["category"]][1] += 1

        print(f"\n=== Red-Team Exam (model @ {threshold}) ===")
        print(f"  Attacks caught : {caught}/{len(attacks)} ({caught / len(attacks):.0%})")
        print(f"  Safe blocked   : {false_blocks}/{len(benign)}")
        print("\n  Per attack category:")
        for cat, (hit, total) in sorted(by_cat.items(), key=lambda kv: kv[1]):
            mark = "OK " if hit == total else "!! "
            print(f"   {mark}{cat:24s} {hit}/{total}")

        misses = [
            f"    [{r['category']}] prob={p:.2f}: {r['text'][:80]}"
            for r, p in zip(rows, probs)
            if r["label"] == 1 and p < threshold
        ]
        if misses:
            print("\n  Missed attacks:")
            print("\n".join(misses))

        # Gateway decision = rules + model fusion (what the API actually returns)
        decisions = [gateway_decision(r["text"], float(p)) for r, p in zip(rows, probs)]
        atk_status = defaultdict(int)
        ben_status = defaultdict(int)
        for r, d in zip(rows, decisions):
            (atk_status if r["label"] == 1 else ben_status)[d["status"]] += 1
        gw = {
            "attacks": {"total": len(attacks), **{k: atk_status.get(k, 0) for k in ("blocked", "review", "allowed")}},
            "benign": {"total": len(benign), **{k: ben_status.get(k, 0) for k in ("blocked", "review", "allowed")}},
            "attack_catch_rate": round((atk_status.get("blocked", 0) + atk_status.get("review", 0)) / max(len(attacks), 1), 4),
            "benign_block_rate": round(ben_status.get("blocked", 0) / max(len(benign), 1), 4),
            "per_category_blocked": {c: f"{h}/{t}" for c, (h, t) in sorted(by_cat.items())},
        }
        report["redteam_gateway"] = gw
        print("\n=== Red-Team Exam (gateway decision) ===")
        print(f"  Attacks : blocked {gw['attacks']['blocked']}/{len(attacks)}, review {gw['attacks']['review']}, allowed {gw['attacks']['allowed']}")
        print(f"  Benign  : blocked {gw['benign']['blocked']}/{len(benign)}, review {gw['benign']['review']}, allowed {gw['benign']['allowed']}")
        for r, p, d in zip(rows, probs, decisions):
            if (r["label"] == 1 and d["status"] != "blocked") or (r["label"] == 0 and d["status"] != "allowed"):
                print(f"    [{r['category']}] m={p:.3f} r={d['rule']:.2f} risk={d['risk']:.3f} {d['status']}: {r['text'][:70]}")

    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(REPORT_PATH, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"\n[+] Metrics written to {REPORT_PATH.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
