"""Download deployable WallDict model files into ``models/<version>/``.

Model weights (``model.safetensors``, ~268 MB for v3) are intentionally not
committed to git. By default this script downloads them from the ``model-v3``
release of this repository once that release is public, so a fresh clone only
needs:

    python scripts/fetch_model.py

If the release assets are not published yet the command exits with an
explanation; host the files yourself (any of the sources below) or train v3
with the pipeline in ``training/``.

Other sources:

    # Hugging Face mirror (optional)
    python scripts/fetch_model.py --repo your-name/walldict-v3
    set WALLDICT_HF_REPO=your-name/walldict-v3 && python scripts/fetch_model.py

    # Any HTTP directory hosting the four model files at its root
    python scripts/fetch_model.py --base-url https://example.com/walldict-v3

Options:
    --version v3     destination under models/ (default: newest manifest entry)
    --source-only    print the resolved base URL and exit (no download)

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
DEFAULT_RELEASE_TAG = "model-v3"
DEFAULT_REPO = "WallDict/WallDict"
DEFAULT_BASE_URL = f"https://github.com/{DEFAULT_REPO}/releases/download/{DEFAULT_RELEASE_TAG}"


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


def resolve_source(args: argparse.Namespace) -> tuple[str, dict[str, str], bool]:
    """Return (base_url, headers, is_hugging_face)."""
    token = os.getenv("HF_TOKEN", "").strip()
    repo = (args.repo or os.getenv("WALLDICT_HF_REPO", "")).strip().strip("/")
    if repo:
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        return f"https://huggingface.co/{repo}/resolve/{args.revision}", headers, True
    if args.base_url:
        headers = {}
        github_token = os.getenv("GITHUB_TOKEN", "").strip()
        if github_token and "github.com" in args.base_url:
            headers["Authorization"] = f"Bearer {github_token}"
        return args.base_url.strip().rstrip("/"), headers, False
    headers = {}
    github_token = os.getenv("GITHUB_TOKEN", "").strip()
    if github_token:
        headers["Authorization"] = f"Bearer {github_token}"
    return DEFAULT_BASE_URL, headers, False


def download_file(url: str, out: Path, headers: dict[str, str], timeout: float, is_hf: bool) -> int:
    tmp = out.with_name(out.name + ".part")
    written = 0
    try:
        with requests.get(url, headers=headers, stream=True, timeout=timeout, allow_redirects=True) as response:
            if response.status_code in (401, 403):
                hint = " Set HF_TOKEN if the Hugging Face repo is gated/private." if is_hf else ""
                raise RuntimeError(f"HTTP {response.status_code} for {url}.{hint}")
            if response.status_code == 404:
                raise RuntimeError(
                    f"HTTP 404 for {url} — check the source URL/repo and that it contains {out.name} at its root."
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
    parser = argparse.ArgumentParser(description="Fetch WallDict model files into models/.")
    parser.add_argument(
        "--repo",
        default="",
        help=(
            "Hugging Face model repo id, e.g. your-name/walldict-v3 (or env WALLDICT_HF_REPO). "
            "When omitted (and no --base-url), weights are fetched from the public "
            f"{DEFAULT_RELEASE_TAG!r} GitHub release of {DEFAULT_REPO}."
        ),
    )
    parser.add_argument("--revision", default="main", help="Hugging Face branch/tag/commit (default: main).")
    parser.add_argument(
        "--base-url",
        default="",
        help="Custom HTTP directory containing config.json, tokenizer files and model.safetensors.",
    )
    parser.add_argument("--version", default=None, help="Destination folder under models/ (default: newest manifest entry).")
    parser.add_argument("--timeout", type=float, default=300.0, help="Per-request timeout in seconds.")
    parser.add_argument("--source-only", action="store_true", help="Print the resolved base URL and exit.")
    args = parser.parse_args(argv)

    base_url, headers, is_hf = resolve_source(args)
    if args.source_only:
        print(base_url)
        return 0

    try:
        destination = target_dir(args.version)
    except ValueError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2

    destination.mkdir(parents=True, exist_ok=True)
    print(f"[*] Fetching model files from {base_url} -> {destination}")
    try:
        for name in FILES:
            size = download_file(f"{base_url}/{name}", destination / name, headers, args.timeout, is_hf)
            print(f"[+] {name}: {size / 1_048_576:.2f} MB")
    except (requests.RequestException, RuntimeError) as exc:
        print(f"[!] Download failed: {exc}", file=sys.stderr)
        if base_url == DEFAULT_BASE_URL:
            print(
                "[i] The public model-v3 release assets are not available yet. See "
                "docs/OPEN_SOURCE.md section 3, pass --repo or --base-url to use another "
                "host, or train v3 yourself (docs/TRAINING_OPTIONS.md).",
                file=sys.stderr,
            )
        return 1

    weights = destination / "model.safetensors"
    if not weights.exists() or weights.stat().st_size < MIN_WEIGHTS_BYTES:
        print("[!] model.safetensors is missing or suspiciously small; the model will not load.", file=sys.stderr)
        return 1
    print(f"[*] Done. Restart the gateway: python -m gateway (loads the newest manifest entry: {destination.name})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
