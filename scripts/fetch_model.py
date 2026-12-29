"""Download deployable WallDict model files from a Hugging Face model repo.

Model weights (``model.safetensors``, ~268 MB for v3) are intentionally not
committed to git. Once the model files are published on Hugging Face (see
``docs/OPEN_SOURCE.md``), this script populates ``models/<version>/`` so the
gateway can load the model.

Usage:
    python scripts/fetch_model.py --repo your-name/walldict-v3
    python scripts/fetch_model.py --repo your-name/walldict-v3 --revision main
    python scripts/fetch_model.py --repo your-name/walldict-v3 --version v3

    # or via environment variable:
    set WALLDICT_HF_REPO=your-name/walldict-v3   (PowerShell: $env:WALLDICT_HF_REPO=...)
    python scripts/fetch_model.py

Optional auth for gated/private repos: set HF_TOKEN in the environment.
Only ``requests`` is required (already a runtime dependency).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
MODELS_DIR = ROOT / "models"
FILES = ("config.json", "tokenizer.json", "tokenizer_config.json", "model.safetensors")
MIN_WEIGHTS_BYTES = 1_000_000


def target_dir(version: str | None) -> Path:
    """Resolve the destination folder: explicit --version or newest entry in models/manifest.json."""
    if version:
        cleaned = version.strip().replace("\\", "/").strip("/")
        if cleaned.startswith("models/"):
            cleaned = cleaned[len("models/") :]
        if not cleaned or "/" in cleaned or cleaned in (".", ".."):
            raise ValueError(f"Invalid --version value: {version!r} (expected e.g. v3 or v4)")
        return MODELS_DIR / cleaned
    manifest = MODELS_DIR / "manifest.json"
    if manifest.exists():
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
            versions = data.get("versions") or []
            if versions:
                latest = max(versions, key=lambda item: item["version"])
                return ROOT / latest["path"]
        except (ValueError, KeyError, TypeError):
            pass
    return MODELS_DIR / "v3"


def download_file(repo: str, revision: str, name: str, out: Path, headers: dict[str, str], timeout: float) -> int:
    url = f"https://huggingface.co/{repo}/resolve/{revision}/{name}"
    tmp = out.with_name(out.name + ".part")
    written = 0
    try:
        with requests.get(url, headers=headers, stream=True, timeout=timeout, allow_redirects=True) as response:
            if response.status_code in (401, 403):
                raise RuntimeError(
                    f"HTTP {response.status_code} for {url} — check the repo name and set HF_TOKEN if it is gated/private."
                )
            if response.status_code == 404:
                raise RuntimeError(
                    f"HTTP 404 for {url} — does the repo contain {name} at the root of revision '{revision}'?"
                )
            response.raise_for_status()
            with open(tmp, "wb") as handle:
                for chunk in response.iter_content(chunk_size=1024 * 1024):
                    if chunk:
                        handle.write(chunk)
                        written += len(chunk)
        if written <= 0:
            raise RuntimeError(f"Downloaded an empty file for {url}")
        tmp.replace(out)
        return written
    finally:
        if tmp.exists():
            tmp.unlink()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch WallDict model files from Hugging Face into models/.")
    parser.add_argument(
        "--repo",
        default=os.getenv("WALLDICT_HF_REPO", "").strip(),
        help="Hugging Face model repo id, e.g. your-name/walldict-v3 (or env WALLDICT_HF_REPO).",
    )
    parser.add_argument("--revision", default="main", help="Branch, tag or commit (default: main).")
    parser.add_argument("--version", default=None, help="Destination folder under models/ (default: newest manifest entry).")
    parser.add_argument("--timeout", type=float, default=120.0, help="Per-request timeout in seconds.")
    args = parser.parse_args(argv)

    repo = (args.repo or "").strip().strip("/")
    if not repo:
        parser.error("--repo is required (or set WALLDICT_HF_REPO). Example: --repo your-name/walldict-v3")

    try:
        destination = target_dir(args.version)
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2

    token = os.getenv("HF_TOKEN", "").strip()
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    destination.mkdir(parents=True, exist_ok=True)
    print(f"[*] Fetching {repo}@{args.revision} -> {destination}")
    try:
        for name in FILES:
            size = download_file(repo, args.revision, name, destination / name, headers, args.timeout)
            print(f"[+] {name}: {size / 1_048_576:.2f} MB")
    except (requests.RequestException, RuntimeError) as exc:
        print(f"[!] Download failed: {exc}", file=sys.stderr)
        return 1

    weights = destination / "model.safetensors"
    if not weights.exists() or weights.stat().st_size < MIN_WEIGHTS_BYTES:
        print("[!] model.safetensors is missing or suspiciously small; the model will not load.", file=sys.stderr)
        return 1
    print(f"[*] Done. Restart the gateway: python -m gateway (it loads the newest manifest entry: {destination.name})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
