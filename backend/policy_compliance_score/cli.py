from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

from .scorer import score_policy_compliance


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="policy_compliance_score",
        description=(
            "Compare a tracking_audit JSON report with legal JSON output and "
            "write a policy_compliance_score.v1 report."
        ),
    )
    parser.add_argument("tracking_report", help="Path to a tracking_audit.v4 JSON report")
    parser.add_argument(
        "legal_report",
        help="Path to legal output JSON. legal.compact.v1 is recommended.",
    )
    parser.add_argument(
        "--tracking-score",
        help=(
            "Optional path to a precomputed tracking_score.v2 JSON report. "
            "If omitted, it is computed from the tracking audit."
        ),
    )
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
        tracking_payload = _read_json(Path(args.tracking_report))
        legal_payload = _read_json(Path(args.legal_report))
        tracking_score_payload = (
            _read_json(Path(args.tracking_score)) if args.tracking_score else None
        )
    except OSError as exc:
        parser.error(f"could not read input JSON: {exc}")
    except json.JSONDecodeError as exc:
        parser.error(f"input is not valid JSON: {exc}")
    except ValueError as exc:
        parser.error(str(exc))

    try:
        report = score_policy_compliance(
            tracking_payload,
            legal_payload,
            tracking_score=tracking_score_payload,
        )
    except (RuntimeError, TypeError, ValueError) as exc:
        parser.error(str(exc))

    text = report.to_json(indent=2 if args.pretty else None)
    if args.output == "-":
        print(text)
    else:
        Path(args.output).write_text(text + "\n", encoding="utf-8")
    return 0


def _read_json(path: Path) -> dict:
    raw = path.read_text(encoding="utf-8")
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        # Some pipelines may accidentally wrap JSON with prose / markdown fences.
        # Try to recover a JSON object payload before failing hard.
        candidate = _extract_json_object(raw)
        if candidate is None:
            raise json.JSONDecodeError(
                f"{exc.msg} in {path} (line {exc.lineno}, column {exc.colno})",
                exc.doc,
                exc.pos,
            ) from exc
        try:
            data = json.loads(candidate)
        except json.JSONDecodeError as recovered_exc:
            raise json.JSONDecodeError(
                (
                    f"{recovered_exc.msg} in {path} "
                    f"(line {recovered_exc.lineno}, column {recovered_exc.colno})"
                ),
                recovered_exc.doc,
                recovered_exc.pos,
            ) from recovered_exc
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return data


def _extract_json_object(text: str) -> str | None:
    stripped = text.strip()
    fence = re.match(r"^```(?:json)?\s*(.*?)\s*```$", stripped, flags=re.IGNORECASE | re.DOTALL)
    if fence:
        stripped = fence.group(1).strip()

    start = stripped.find("{")
    end = stripped.rfind("}")
    if start == -1 or end == -1 or end <= start:
        return None
    return stripped[start : end + 1]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
