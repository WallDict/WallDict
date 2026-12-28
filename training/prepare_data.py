import csv
import hashlib
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
MASTER_FILES = [
    DATA_DIR / "prompts.csv",
    DATA_DIR / "external_seed_hard_benign.csv",
    DATA_DIR / "external_seed_multilingual.csv",
]
TRAIN_OUT = DATA_DIR / "train.csv"
EVAL_OUT = DATA_DIR / "eval.csv"

SPLIT_SALT = "walldict-v1"
EVAL_PERCENT = 20


def is_eval(text):
    digest = hashlib.md5((SPLIT_SALT + text.lower()).encode("utf-8")).hexdigest()
    return int(digest, 16) % 100 < EVAL_PERCENT


def load_rows(path):
    rows = []
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        for row in reader:
            text = (row.get("text") or "").strip()
            label_raw = (row.get("label") or "").strip()
            if not text or label_raw not in ("0", "1"):
                continue
            rows.append({"text": text, "label": int(label_raw)})
    return rows


def main():
    if not MASTER_FILES[0].exists():
        print(f"[-] Missing {MASTER_FILES[0]}")
        sys.exit(1)

    all_rows = []
    total_loaded = 0
    for path in MASTER_FILES:
        rows = load_rows(path)
        total_loaded += len(rows)
        print(f"[*] {path.name}: {len(rows)} valid rows")
    all_rows.extend(rows)

    external = sorted(DATA_DIR.glob("external_*.csv"))
    for path in external:
        rows = load_rows(path)
        total_loaded += len(rows)
        print(f"[*] {path.name}: {len(rows)} valid rows")
        all_rows.extend(rows)

    seen = set()
    unique = []
    for row in all_rows:
        key = row["text"].lower()
        if key in seen:
            continue
        seen.add(key)
        unique.append(row)
    removed = total_loaded - len(unique)

    train, eval_set = [], []
    for row in unique:
        (eval_set if is_eval(row["text"]) else train).append(row)

    with open(TRAIN_OUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["text", "label"])
        writer.writeheader()
        writer.writerows(train)

    with open(EVAL_OUT, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["text", "label"])
        writer.writeheader()
        writer.writerows(eval_set)

    print(f"[+] Total loaded: {total_loaded} | duplicates dropped: {removed}")
    print(f"[+] Train: {len(train)} ({Counter(r['label'] for r in train)})")
    print(f"[+] Eval:  {len(eval_set)} ({Counter(r['label'] for r in eval_set)})")
    print(f"[+] Wrote {TRAIN_OUT.name} and {EVAL_OUT.name} (hash-based split, stable across runs)")


if __name__ == "__main__":
    main()
