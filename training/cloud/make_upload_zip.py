"""Build walldict_cloud_kit.zip for uploading to Kaggle Datasets or Colab.

The kit contains only what training/evaluation needs (data, detection, training,
evolve, manifest, requirements) so it stays small and uploads fast. The trained
models/v3 weights are NOT needed in the cloud: training starts from the base
model on Hugging Face and the gateway loads the new version afterwards.

Usage:
    python training/cloud/make_upload_zip.py
"""

from __future__ import annotations

import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
OUT = ROOT / "walldict_cloud_kit.zip"
INCLUDE_DIRS = ["data", "detection", "training", "evolve"]
INCLUDE_FILES = ["models/manifest.json", "requirements.txt", "requirements-train.txt", "README.md"]
EXCLUDE_PARTS = {"__pycache__", ".pytest_cache", ".ipynb_checkpoints"}
EXCLUDE_SUFFIXES = {".pyc", ".db", ".db-shm", ".db-wal"}


def main() -> int:
    count = 0
    with zipfile.ZipFile(OUT, "w", zipfile.ZIP_DEFLATED) as archive:
        for folder in INCLUDE_DIRS:
            base = ROOT / folder
            if not base.exists():
                continue
            for path in sorted(base.rglob("*")):
                if not path.is_file():
                    continue
                if any(part in EXCLUDE_PARTS for part in path.parts):
                    continue
                if path.suffix.lower() in EXCLUDE_SUFFIXES:
                    continue
                # Skip the cloud folder's own helper scripts inside the zip? Keep them small anyway.
                archive.write(path, path.relative_to(ROOT).as_posix())
                count += 1
        for name in INCLUDE_FILES:
            path = ROOT / name
            if path.exists():
                archive.write(path, name)
                count += 1
    size_mb = OUT.stat().st_size / 1e6
    print(f"Wrote {OUT} ({count} files, {size_mb:.2f} MB)")
    print("Next: upload this zip to Kaggle (Datasets -> New Dataset) and run training/cloud/WallDict_Train_v4.ipynb.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
