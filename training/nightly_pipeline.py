"""WallDict nightly pipeline: data -> split -> gated train -> eval -> report.

Closes the flywheel with almost no resources:
  logs/review_queue.csv (gateway /v3/feedback) +
  data/arena_failures.csv (evolve/redteam_agent.py)
    -> merged into data/prompts.csv (dedupe)
    -> training/prepare_data.py (stable hash split)
    -> skip train if growth < --min-new-samples (saves GPU)
    -> training/train.py (new models/vN)
    -> regression gate on manifest (accuracy/FPR) with auto-rollback
    -> training/evaluate.py (held-out + red-team exam, for humans)
    -> logs/nightly_report.json

Usage:
  python training/nightly_pipeline.py                      # cheap defaults
  python training/nightly_pipeline.py --with-download      # also pull HF datasets
  python training/nightly_pipeline.py --min-new-samples 50 --force-train
  python training/nightly_pipeline.py --skip-redteam --skip-augment
"""

import argparse
import csv
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT / "data"
LOGS_DIR = ROOT / "logs"
MODELS_DIR = ROOT / "models"
MANIFEST = MODELS_DIR / "manifest.json"
PROMPTS_CSV = DATA_DIR / "prompts.csv"
REVIEW_CSV = LOGS_DIR / "review_queue.csv"
ARENA_CSV = DATA_DIR / "arena_failures.csv"

sys.stdout.reconfigure(encoding="utf-8", errors="replace")


def run_step(name, *cmd, timeout=3600):
    print(f"\n=== [{name}] {' '.join(str(c) for c in cmd)} ===", flush=True)
    try:
        r = subprocess.run(cmd, cwd=str(ROOT), capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=timeout)
        print(r.stdout[-3000:] if len(r.stdout) > 3000 else r.stdout)
        if r.stderr:
            print(r.stderr[-1500:] if len(r.stderr) > 1500 else r.stderr)
        if r.returncode != 0:
            print(f"[-] {name} exited {r.returncode}")
            return False
        print(f"[+] {name} ok")
        return True
    except subprocess.TimeoutExpired:
        print(f"[-] {name} timed out after {timeout}s")
        return False


def read_manifest():
    if MANIFEST.exists():
        with open(MANIFEST, encoding="utf-8") as f:
            return json.load(f)
    return {"versions": []}


def latest_metrics():
    versions = read_manifest().get("versions", [])
    if not versions:
        return None, {}
    latest = max(versions, key=lambda v: v["version"])
    return latest, latest.get("metrics", {})


def count_csv_rows(path):
    if not Path(path).exists():
        return 0
    with open(path, newline="", encoding="utf-8-sig") as f:
        return max(sum(1 for _ in f) - 1, 0)


def merge_feedback():
    """Merge review_queue + arena_failures into prompts.csv. Returns new rows added."""
    if not PROMPTS_CSV.exists():
        print(f"[-] Missing {PROMPTS_CSV}")
        return 0
    with open(PROMPTS_CSV, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        existing = {(r.get("text") or "").strip().lower() for r in reader}
    existing.discard("")

    candidates = []
    if REVIEW_CSV.exists():
        with open(REVIEW_CSV, newline="", encoding="utf-8-sig") as f:
            for r in csv.DictReader(f):
                t = (r.get("text") or "").strip()
                lb = (r.get("label") or "").strip()
                if t and lb in ("0", "1") and 3 <= len(t) <= 4000:
                    candidates.append({"text": t, "label": lb})
        print(f"[*] review_queue: {len(candidates)} candidates")
    if ARENA_CSV.exists():
        with open(ARENA_CSV, newline="", encoding="utf-8-sig") as f:
            for r in csv.DictReader(f):
                t = (r.get("text") or "").strip()
                lb = (r.get("label") or "").strip()
                if t and lb in ("0", "1") and 3 <= len(t) <= 4000:
                    candidates.append({"text": t, "label": lb})
        print(f"[*] arena_failures: {count_csv_rows(ARENA_CSV)} rows on disk")

    fresh = [c for c in candidates if c["text"].lower() not in existing]
    # dedupe within batch, keep first occurrence
    seen, unique = set(), []
    for c in fresh:
        k = c["text"].lower()
        if k not in seen:
            seen.add(k)
            unique.append(c)
    if unique:
        with open(PROMPTS_CSV, "a", newline="", encoding="utf-8") as f:
            csv.DictWriter(f, fieldnames=["text", "label"]).writerows(unique)
        print(f"[+] merged {len(unique)} new rows into prompts.csv")
    else:
        print("[*] no new feedback to merge")
    return len(unique)


def main():
    ap = argparse.ArgumentParser(description="WallDict nightly retrain pipeline")
    ap.add_argument("--with-download", action="store_true", help="run download_datasets.py (slow, network)")
    ap.add_argument("--skip-augment", action="store_true")
    ap.add_argument("--skip-redteam", action="store_true")
    ap.add_argument("--redteam-limit", type=int, default=60, help="light default to save resources")
    ap.add_argument("--min-new-samples", type=int, default=200)
    ap.add_argument("--force-train", action="store_true")
    ap.add_argument("--skip-train", action="store_true")
    ap.add_argument("--no-rollback", action="store_true", help="keep regressed versions instead of rollback")
    args = ap.parse_args()

    LOGS_DIR.mkdir(parents=True, exist_ok=True)
    report = {"started_utc": datetime.now(timezone.utc).isoformat(), "steps": {}}

    prev_latest, prev_metrics = latest_metrics()
    prev_version = prev_latest["version"] if prev_latest else 0
    report["prev_version"] = prev_version
    report["prev_metrics"] = prev_metrics

    # 1. merge human + red-team feedback (free data, highest value)
    report["steps"]["merge_feedback"] = {"added": merge_feedback()}

    # 2. external data (opt-in, expensive)
    if args.with_download:
        report["steps"]["download"] = {"ok": run_step("download", sys.executable, "training/download_datasets.py", timeout=1800)}
    else:
        print("[*] skip download (use --with-download to refresh externals)")

    # 3. synthetic mutations (cheap CPU, always worth it)
    if not args.skip_augment:
        report["steps"]["augment"] = {"ok": run_step("augment", sys.executable, "training/augment_attacks.py", timeout=600)}
    else:
        print("[*] skip augment")

    # 4. red-team self-play (light default; finds blind spots before attackers do)
    if not args.skip_redteam:
        ok = run_step("redteam", sys.executable, "evolve/redteam_agent.py",
                      "--limit", str(args.redteam_limit), timeout=1200)
        report["steps"]["redteam"] = {"ok": ok, "failures": count_csv_rows(ARENA_CSV)}
        if ok:  # failures found belong in the next train - merge immediately
            added = merge_feedback()
            report["steps"]["redteam"]["merged_into_prompts"] = added
    else:
        print("[*] skip redteam")

    # 5. deterministic split
    if not run_step("prepare", sys.executable, "training/prepare_data.py", timeout=600):
        report["status"] = "prepare_failed"
        return write_report(report, 1)
    train_n = count_csv_rows(DATA_DIR / "train.csv")
    eval_n = count_csv_rows(DATA_DIR / "eval.csv")
    report["steps"]["prepare"] = {"train": train_n, "eval": eval_n}

    # 6. resource gate: don't burn GPU for tiny deltas
    prev_train_n = (prev_latest.get("train_samples", 0) if prev_latest else 0)
    growth = train_n - prev_train_n
    report["growth_vs_prev_train"] = growth
    if args.skip_train:
        print("[*] --skip-train: eval only")
        run_step("evaluate", sys.executable, "training/evaluate.py", timeout=1200)
        report["status"] = "eval_only"
        return write_report(report, 0)
    if not args.force_train and prev_latest and growth < args.min_new_samples:
        print(f"[*] growth {growth} < min {args.min_new_samples}: skipping train (use --force-train to override)")
        run_step("evaluate", sys.executable, "training/evaluate.py", timeout=1200)
        report["status"] = "skipped_train_small_delta"
        return write_report(report, 0)

    # 7. train next version
    manifest_before = read_manifest()
    if not run_step("train", sys.executable, "training/train.py", timeout=7200):
        report["status"] = "train_failed"
        return write_report(report, 1)

    new_latest, new_metrics = latest_metrics()
    report["new_version"] = new_latest.get("version") if new_latest else None
    report["new_metrics"] = new_metrics

    # 8. regression gate + auto-rollback (never ship a worse brain)
    regressed = False
    reasons = []
    if prev_metrics and new_metrics:
        acc_drop = prev_metrics.get("eval_accuracy", 0) - new_metrics.get("eval_accuracy", 0)
        fpr_rise = new_metrics.get("eval_fpr", 0) - prev_metrics.get("eval_fpr", 0)
        if acc_drop > 0.01:
            regressed = True
            reasons.append(f"accuracy dropped {acc_drop:.4f}")
        if fpr_rise > 0.02:
            regressed = True
            reasons.append(f"FPR rose {fpr_rise:.4f}")
    report["regressed"] = regressed
    report["regression_reasons"] = reasons
    if regressed and not args.no_rollback and new_latest:
        bad_dir = ROOT / new_latest.get("path", f"models/v{new_latest.get('version')}")
        print(f"[!] REGRESSION ({'; '.join(reasons)}). Rolling back v{new_latest.get('version')}...")
        shutil.rmtree(bad_dir, ignore_errors=True)
        with open(MANIFEST, "w", encoding="utf-8") as f:
            json.dump(manifest_before, f, indent=2)
        report["status"] = "rolled_back"
        run_step("evaluate", sys.executable, "training/evaluate.py", timeout=1200)
        return write_report(report, 2)

    # 9. exam for humans (held-out + red-team per-category)
    run_step("evaluate", sys.executable, "training/evaluate.py", timeout=1200)
    report["status"] = "promoted" if new_latest else "done"
    return write_report(report, 0)


def write_report(report, code):
    report["finished_utc"] = datetime.now(timezone.utc).isoformat()
    out = LOGS_DIR / "nightly_report.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print(f"\n[+] report -> {out} | status={report.get('status')}")
    return code


if __name__ == "__main__":
    sys.exit(main())
