#!/usr/bin/env python3
"""Copy pipeline outputs from data/ to frontend/data/ and refresh sites.json."""

from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from urllib.parse import urlparse


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def sync_all(*, labels: list[str] | None = None) -> list[str]:
    root = repo_root()
    src = Path(os.environ.get("DATA_DIR", root / "data"))
    dest = root / "frontend" / "data"
    manifest = root / "frontend" / "sites.json"

    if not src.is_dir():
        raise FileNotFoundError(f"Source data directory not found: {src}")

    dest.mkdir(parents=True, exist_ok=True)
    synced: list[str] = []

    if labels:
        candidates = [src / label for label in labels]
    else:
        candidates = sorted(p for p in src.iterdir() if p.is_dir())

    for site_dir in candidates:
        if not site_dir.is_dir():
            continue
        label = site_dir.name
        if not (site_dir / "run_meta.json").is_file():
            continue
        target = dest / label
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(site_dir, target)
        synced.append(label)
        print(f"Synced {label}")

    if not synced:
        raise FileNotFoundError(f"No site folders with run_meta.json under {src}")

    existing: dict = {}
    if manifest.is_file():
        existing = json.loads(manifest.read_text(encoding="utf-8"))

    titles = {e["label"]: e.get("title") for e in existing.get("sites", [])}
    descriptions = {e["label"]: e.get("description") for e in existing.get("sites", [])}

    all_labels = sorted({p.name for p in dest.iterdir() if (p / "run_meta.json").is_file()})
    sites = []
    for label in all_labels:
        meta_path = dest / label / "run_meta.json"
        title = titles.get(label)
        if not title and meta_path.is_file():
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            url = meta.get("site_url") or label
            try:
                title = urlparse(url).netloc or label
            except Exception:
                title = label
        entry: dict = {"label": label, "title": title or label}
        if descriptions.get(label):
            entry["description"] = descriptions[label]
        sites.append(entry)

    manifest.write_text(
        json.dumps({"sites": sites}, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Updated {manifest} ({len(sites)} sites)")
    return synced


def main() -> int:
    sync_all()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
