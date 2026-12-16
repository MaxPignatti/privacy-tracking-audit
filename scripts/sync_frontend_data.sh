#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SRC="${DATA_DIR:-$ROOT_DIR/data}"
DEST="$ROOT_DIR/frontend/data"
MANIFEST="$ROOT_DIR/frontend/sites.json"

if [[ ! -d "$SRC" ]]; then
  echo "Source data directory not found: $SRC" >&2
  echo "Run scripts/generate_site_outputs.sh first." >&2
  exit 1
fi

mkdir -p "$DEST"

labels=()
for dir in "$SRC"/*/; do
  [[ -d "$dir" ]] || continue
  label="$(basename "$dir")"
  if [[ -f "$dir/run_meta.json" ]]; then
    labels+=("$label")
    rm -rf "$DEST/$label"
    cp -R "$dir" "$DEST/$label"
    echo "Synced $label"
  fi
done

if [[ ${#labels[@]} -eq 0 ]]; then
  echo "No site folders with run_meta.json under $SRC" >&2
  exit 1
fi

python3 - "$MANIFEST" "${labels[@]}" <<'PY'
import json
import sys
from pathlib import Path

manifest_path = Path(sys.argv[1])
labels = sys.argv[2:]
existing = {}
if manifest_path.is_file():
    existing = json.loads(manifest_path.read_text(encoding="utf-8"))
titles = {entry["label"]: entry.get("title") for entry in existing.get("sites", [])}
descriptions = {entry["label"]: entry.get("description") for entry in existing.get("sites", [])}

sites = []
for label in sorted(labels):
    meta_path = manifest_path.parent / "data" / label / "run_meta.json"
    title = titles.get(label)
    if not title and meta_path.is_file():
        meta = json.loads(meta_path.read_text(encoding="utf-8"))
        url = meta.get("site_url") or label
        try:
            from urllib.parse import urlparse

            title = urlparse(url).netloc or label
        except Exception:
            title = label
    sites.append(
        {
            "label": label,
            "title": title or label,
            **({"description": descriptions[label]} if descriptions.get(label) else {}),
        }
    )

manifest_path.write_text(
    json.dumps({"sites": sites}, ensure_ascii=False, indent=2) + "\n",
    encoding="utf-8",
)
print(f"Updated {manifest_path} ({len(sites)} sites)")
PY

echo "Done. Frontend data at $DEST"
