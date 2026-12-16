#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

usage() {
  cat >&2 <<'EOF'
Usage:
  scripts/generate_site_outputs.sh SITE_URL [LABEL] [-- TRACKING_AUDIT_ARGS...]

Examples:
  scripts/generate_site_outputs.sh https://www.example.com
  scripts/generate_site_outputs.sh https://www.ebay.it ebay -- --timeout-ms 45000

Environment overrides:
  PYTHON_BIN       Python executable. Defaults to .venv/bin/python, then python3.
  DATA_DIR         Output root directory. Defaults to data.
  LEGAL_SCAN_MODE  legal scan mode: fast or deep. Defaults to deep.
EOF
}

if [[ $# -lt 1 || "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

SITE_URL="$1"
shift

LABEL=""
if [[ $# -gt 0 && "${1:-}" != "--" ]]; then
  LABEL="$1"
  shift
fi

if [[ $# -gt 0 && "${1:-}" == "--" ]]; then
  shift
fi
TRACKING_AUDIT_ARGS=("$@")

resolve_python() {
  local candidate="${PYTHON_BIN:-}"
  if [[ -z "$candidate" ]]; then
    if [[ -x "$ROOT_DIR/.venv/bin/python" ]]; then
      candidate="$ROOT_DIR/.venv/bin/python"
    else
      candidate="python3"
    fi
  elif [[ "$candidate" == */* && "$candidate" != /* ]]; then
    candidate="$ROOT_DIR/$candidate"
  fi

  if [[ "$candidate" == */* ]]; then
    if [[ ! -x "$candidate" ]]; then
      echo "Python env not found or not executable: $candidate" >&2
      exit 1
    fi
    printf '%s\n' "$candidate"
    return
  fi

  if ! command -v "$candidate" >/dev/null 2>&1; then
    echo "Python executable not found on PATH: $candidate" >&2
    exit 1
  fi
  command -v "$candidate"
}

PYTHON_BIN="$(resolve_python)"
DATA_DIR="${DATA_DIR:-data}"
LEGAL_SCAN_MODE="${LEGAL_SCAN_MODE:-deep}"
PYTHONPATH_VALUE="$ROOT_DIR:$ROOT_DIR/backend${PYTHONPATH:+:$PYTHONPATH}"
export LEGAL_LLM_CACHE_DIR="${LEGAL_LLM_CACHE_DIR:-$ROOT_DIR/backend/.legal_cache}"

if [[ -z "$LABEL" ]]; then
  LABEL="$(
    PYTHONPATH="$PYTHONPATH_VALUE" "$PYTHON_BIN" -c \
      'from legal.url_candidates import site_nickname; import sys; print(site_nickname(sys.argv[1]))' \
      "$SITE_URL"
  )"
fi
LEGAL_NICK="$(
  PYTHONPATH="$PYTHONPATH_VALUE" "$PYTHON_BIN" -c \
    'from legal.url_candidates import site_nickname; import sys; print(site_nickname(sys.argv[1]))' \
    "$SITE_URL"
)"

SITE_DIR="$DATA_DIR/$LABEL"
LEGAL_TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/site-pipeline-legal.XXXXXX")"
cleanup() {
  rm -rf "$LEGAL_TMP_DIR"
}
trap cleanup EXIT

LEGAL_WORK_DIR="$LEGAL_TMP_DIR/legal_results"
LEGAL_FULL_SRC="$LEGAL_WORK_DIR/${LEGAL_NICK}_full.json"
LEGAL_COMPACT_SRC="$LEGAL_WORK_DIR/${LEGAL_NICK}_compact.json"
LEGAL_FULL_OUT="$SITE_DIR/legal_full.json"
LEGAL_COMPACT_OUT="$SITE_DIR/legal_compact.json"
TRACKING_AUDIT_OUT="$SITE_DIR/tracking_audit.json"
TRACKING_SCORE_OUT="$SITE_DIR/tracking_score.json"
POLICY_SCORE_OUT="$SITE_DIR/policy_compliance_score.json"
RUN_META_OUT="$SITE_DIR/run_meta.json"

mkdir -p "$SITE_DIR"

echo "==> [$LABEL] legal ($LEGAL_SCAN_MODE): $SITE_URL"
(
  cd "$LEGAL_TMP_DIR"
  PYTHONPATH="$PYTHONPATH_VALUE" "$PYTHON_BIN" -m legal.main "$SITE_URL" --scan-mode "$LEGAL_SCAN_MODE"
)

if [[ ! -f "$LEGAL_FULL_SRC" || ! -f "$LEGAL_COMPACT_SRC" ]]; then
  echo "Expected legal outputs not found under $LEGAL_WORK_DIR" >&2
  echo "Expected: $LEGAL_FULL_SRC and $LEGAL_COMPACT_SRC" >&2
  exit 1
fi
cp "$LEGAL_FULL_SRC" "$LEGAL_FULL_OUT"
cp "$LEGAL_COMPACT_SRC" "$LEGAL_COMPACT_OUT"

echo "==> [$LABEL] tracking audit: $SITE_URL"
"$PYTHON_BIN" -m backend.tracking_audit \
  "$SITE_URL" \
  -o "$TRACKING_AUDIT_OUT" \
  "${TRACKING_AUDIT_ARGS[@]}"

echo "==> [$LABEL] tracking score"
"$PYTHON_BIN" -m backend.tracking_score \
  "$TRACKING_AUDIT_OUT" \
  -o "$TRACKING_SCORE_OUT" \
  --pretty

echo "==> [$LABEL] policy compliance score"
"$PYTHON_BIN" -m backend.policy_compliance_score \
  "$TRACKING_AUDIT_OUT" \
  "$LEGAL_COMPACT_OUT" \
  --tracking-score "$TRACKING_SCORE_OUT" \
  -o "$POLICY_SCORE_OUT" \
  --pretty

"$PYTHON_BIN" -c '
import json
import sys
from datetime import datetime, timezone
payload = {
    "site_url": sys.argv[1],
    "label": sys.argv[2],
    "generated_at": datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z"),
    "legal_scan_mode": sys.argv[3],
    "outputs": {
        "legal_full": sys.argv[4],
        "legal_compact": sys.argv[5],
        "tracking_audit": sys.argv[6],
        "tracking_score": sys.argv[7],
        "policy_compliance_score": sys.argv[8],
    },
}
print(json.dumps(payload, ensure_ascii=False, indent=2))
' \
  "$SITE_URL" \
  "$LABEL" \
  "$LEGAL_SCAN_MODE" \
  "$LEGAL_FULL_OUT" \
  "$LEGAL_COMPACT_OUT" \
  "$TRACKING_AUDIT_OUT" \
  "$TRACKING_SCORE_OUT" \
  "$POLICY_SCORE_OUT" \
  > "$RUN_META_OUT"

echo "Done. Outputs written to $SITE_DIR:"
echo "  $LEGAL_FULL_OUT"
echo "  $LEGAL_COMPACT_OUT"
echo "  $TRACKING_AUDIT_OUT"
echo "  $TRACKING_SCORE_OUT"
echo "  $POLICY_SCORE_OUT"
echo "  $RUN_META_OUT"
