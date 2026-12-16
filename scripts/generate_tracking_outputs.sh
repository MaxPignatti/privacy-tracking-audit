#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

PYTHON_BIN="${PYTHON_BIN:-.venv/bin/python}"
DATA_DIR="${DATA_DIR:-data}"

if [[ ! -x "$PYTHON_BIN" ]]; then
  echo "Python env not found or not executable: $PYTHON_BIN" >&2
  exit 1
fi

mkdir -p "$DATA_DIR"

# label|url|tracking_report|score_report
TARGETS=(
  "acquadela|https://acquadela.it|acquadela_tracking_report.json|acquadela_score.json"
  "amazon|https://amazon.com/|amazon_tracking_report.json|amazon_score.json"
  "duckduckgo|https://duckduckgo.com/|duckduckgo_tracking_report.json|duckduckgo_score.json"
  "google|https://google.com/|google_tracking_report.json|google_score.json"
  "mozilla|https://mozilla.org/|mozilla_tracking_report.json|mozilla_score.json"
  "olivia|https://www.olivia-software.com|olivia_tracking_report.json|olivia_score.json"
  "proton|https://proton.me/|proton_tracking_report.json|proton_score.json"
  "signal|https://signal.org/|signal_tracking_report.json|signal_score.json"
  "wikipedia|https://wikipedia.org/|wikipedia_tracking_report.json|wikipedia_score.json"
  "reddit|https://www.reddit.com/|reddit_tracking_report.json|reddit_score.json"
  "subito|https://www.subito.it/|subito_tracking_report.json|subito_score.json"
  "ebay|https://www.ebay.it/|ebay_tracking_report.json|ebay_score.json"
  "booking|https://www.booking.com/|booking_tracking_report.json|booking_score.json"
  "tripadvisor|https://www.tripadvisor.it/|tripadvisor_tracking_report.json|tripadvisor_score.json"
)

for target in "${TARGETS[@]}"; do
  IFS="|" read -r label url report_file score_file <<< "$target"

  echo "==> [$label] audit: $url -> $DATA_DIR/$report_file"
  "$PYTHON_BIN" -m backend.tracking_audit "$url" -o "$DATA_DIR/$report_file" "$@"

  echo "==> [$label] score: $DATA_DIR/$report_file -> $DATA_DIR/$score_file"
  "$PYTHON_BIN" -m backend.tracking_score "$DATA_DIR/$report_file" -o "$DATA_DIR/$score_file" --pretty
done

echo "Done. Regenerated ${#TARGETS[@]} tracking reports and scores in $DATA_DIR."
