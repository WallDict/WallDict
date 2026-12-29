"""Merge data/v4_seed_examples.csv into data/prompts.csv (deduped, idempotent).

Safe to run multiple times; rows already present (case-insensitive) are skipped.
Used by the cloud training notebook and the on-demand GPU instructions in
training/cloud/README.md. Your local copy is untouched unless you run it here.

Usage:
    python training/cloud/merge_seed_examples.py
"""

from __future__ import annotations

import csv
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
SEED = ROOT / "data" / "v4_seed_examples.csv"
MASTER = ROOT / "data" / "prompts.csv"


def main() -> int:
    if not SEED.exists():
        print(f"No seed file at {SEED}; nothing to merge.")
        return 0
    if not MASTER.exists():
        print(f"Missing {MASTER}")
        return 1

    with open(MASTER, newline="", encoding="utf-8-sig") as f:
        existing = {(r.get("text") or "").strip().lower() for r in csv.DictReader(f)}

    new_rows = []
    with open(SEED, newline="", encoding="utf-8-sig") as f:
        for row in csv.DictReader(f):
            text = (row.get("text") or "").strip()
            label = (row.get("label") or "").strip()
            if not text or label not in ("0", "1"):
                continue
            if text.lower() in existing:
                continue
            existing.add(text.lower())
            new_rows.append({"text": text, "label": label})

    if new_rows:
        with open(MASTER, "a", newline="", encoding="utf-8") as f:
            csv.DictWriter(f, fieldnames=["text", "label"]).writerows(new_rows)
    print(f"Merged {len(new_rows)} new seed rows into {MASTER}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
