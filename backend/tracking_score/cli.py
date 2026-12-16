from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from backend.tracking_score import score_tracking_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tracking_score",
        description=(
            "Read a tracking_audit JSON report and write a deterministic "
            "tracking_score.v2 privacy score report."
        ),
    )
    parser.add_argument("report", help="Path to a tracking_audit JSON report")
    parser.add_argument(
        "-o",
        "--output",
        default="-",
        help="Output JSON path. Use '-' for stdout. Defaults to stdout.",
    )
    parser.add_argument("--pretty", action="store_true", help="Pretty-print JSON output")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        payload = json.loads(Path(args.report).read_text(encoding="utf-8"))
    except OSError as exc:
        parser.error(f"could not read report: {exc}")
    except json.JSONDecodeError as exc:
        parser.error(f"report is not valid JSON: {exc}")

    try:
        score_report = score_tracking_report(payload)
    except ValueError as exc:
        parser.error(str(exc))
    text = score_report.to_json(indent=2 if args.pretty else None)

    if args.output == "-":
        print(text)
    else:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
