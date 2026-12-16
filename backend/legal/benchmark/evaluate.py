"""
Evaluate the regex rule pack against a labeled clause benchmark.

Usage
-----
From ``backend/``::

    python -m legal.benchmark.evaluate
    python -m legal.benchmark.evaluate --dataset legal/benchmark/clauses.jsonl
    python -m legal.benchmark.evaluate --output legal/benchmark/results.json

The evaluator runs every benchmark clause through :func:`legal.rules.apply_rules`
and computes precision / recall / F1 per category, then macro and micro averages.

Dataset format (one JSON object per line)
-----------------------------------------
::

    {
      "id": "en_tos_arb_001",                  # stable, unique
      "language": "en" | "it",
      "document_type": "tos" | "privacy",
      "is_fair": false,                        # true ⇒ clause should NOT trigger unfair rules
      "expected_categories": ["cat_arbitration"],   # category_ids that SHOULD fire
      "text": "Any dispute shall be resolved through binding arbitration."
    }

Per-category scoring (standard multi-label view)
------------------------------------------------
For each ``category_id`` C in the union of expected and observed categories:

* TP — clause where ``C ∈ expected`` and the rule for C fired
* FN — clause where ``C ∈ expected`` and the rule for C did not fire
* FP — clause where ``C ∉ expected`` and the rule for C fired

Precision = TP / (TP + FP), Recall = TP / (TP + FN), F1 = harmonic mean.

This script depends only on the in-repo regex rules (zero API calls), so it
can run in CI on every push.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from legal.rules import (
    CLAUDETTE_RULES,
    EXTENDED_RULES,
    GDPR_SIGNAL_RULES,
    POSITIVE_DISCLOSURE_RULES,
    apply_rules,
)

_DEFAULT_RULES = CLAUDETTE_RULES + GDPR_SIGNAL_RULES + EXTENDED_RULES + POSITIVE_DISCLOSURE_RULES

_DEFAULT_DATASET = Path(__file__).resolve().parent / "clauses.jsonl"


@dataclass(frozen=True)
class ClauseExample:
    id: str
    language: str
    document_type: str
    is_fair: bool
    expected_categories: tuple[str, ...]
    text: str


@dataclass
class CategoryStats:
    tp: int = 0
    fp: int = 0
    fn: int = 0

    def precision(self) -> float:
        denom = self.tp + self.fp
        return (self.tp / denom) if denom else 0.0

    def recall(self) -> float:
        denom = self.tp + self.fn
        return (self.tp / denom) if denom else 0.0

    def f1(self) -> float:
        p, r = self.precision(), self.recall()
        return (2 * p * r / (p + r)) if (p + r) else 0.0


def load_dataset(path: Path) -> list[ClauseExample]:
    examples: list[ClauseExample] = []
    with path.open("r", encoding="utf-8") as fh:
        for line_no, line in enumerate(fh, 1):
            line = line.strip()
            if not line or line.startswith("//") or line.startswith("#"):
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"{path}:{line_no} invalid JSON: {exc}") from exc
            examples.append(
                ClauseExample(
                    id=str(row["id"]),
                    language=str(row.get("language", "")),
                    document_type=str(row.get("document_type", "")),
                    is_fair=bool(row.get("is_fair", False)),
                    expected_categories=tuple(row.get("expected_categories") or ()),
                    text=str(row["text"]),
                )
            )
    return examples


def _fired_categories(text: str) -> set[str]:
    findings = apply_rules((text,), url="benchmark://clause", rules=_DEFAULT_RULES)
    return {f.category_id for f in findings}


def evaluate(examples: Iterable[ClauseExample]) -> dict[str, CategoryStats]:
    stats: dict[str, CategoryStats] = defaultdict(CategoryStats)
    for ex in examples:
        expected = set(ex.expected_categories)
        fired = _fired_categories(ex.text)
        for cat in expected:
            cs = stats[cat]
            if cat in fired:
                cs.tp += 1
            else:
                cs.fn += 1
        for cat in fired - expected:
            stats[cat].fp += 1
    return stats


def _macro_avg(stats: dict[str, CategoryStats]) -> tuple[float, float, float]:
    if not stats:
        return 0.0, 0.0, 0.0
    p = sum(s.precision() for s in stats.values()) / len(stats)
    r = sum(s.recall() for s in stats.values()) / len(stats)
    f1 = (2 * p * r / (p + r)) if (p + r) else 0.0
    return p, r, f1


def _micro_avg(stats: dict[str, CategoryStats]) -> tuple[float, float, float]:
    tp = sum(s.tp for s in stats.values())
    fp = sum(s.fp for s in stats.values())
    fn = sum(s.fn for s in stats.values())
    p = (tp / (tp + fp)) if (tp + fp) else 0.0
    r = (tp / (tp + fn)) if (tp + fn) else 0.0
    f1 = (2 * p * r / (p + r)) if (p + r) else 0.0
    return p, r, f1


def _format_report(stats: dict[str, CategoryStats], n_examples: int) -> str:
    rows = sorted(stats.items(), key=lambda kv: (-kv[1].f1(), kv[0]))
    width = max((len(k) for k in stats.keys()), default=10)
    lines = [
        f"Evaluated on {n_examples} clauses, {len(stats)} categories observed",
        "",
        f"{'category_id'.ljust(width)}  {'P':>6}  {'R':>6}  {'F1':>6}  {'TP':>3}  {'FP':>3}  {'FN':>3}",
        f"{'-' * width}  {'-' * 6}  {'-' * 6}  {'-' * 6}  {'-' * 3}  {'-' * 3}  {'-' * 3}",
    ]
    for cat, cs in rows:
        lines.append(
            f"{cat.ljust(width)}  "
            f"{cs.precision():>6.3f}  {cs.recall():>6.3f}  {cs.f1():>6.3f}  "
            f"{cs.tp:>3}  {cs.fp:>3}  {cs.fn:>3}"
        )
    mp, mr, mf = _macro_avg(stats)
    up, ur, uf = _micro_avg(stats)
    lines.append("")
    lines.append(f"macro avg: P={mp:.3f}  R={mr:.3f}  F1={mf:.3f}")
    lines.append(f"micro avg: P={up:.3f}  R={ur:.3f}  F1={uf:.3f}")
    return "\n".join(lines)


def _stats_to_dict(stats: dict[str, CategoryStats]) -> dict[str, dict[str, float | int]]:
    return {
        cat: {
            "tp": cs.tp,
            "fp": cs.fp,
            "fn": cs.fn,
            "precision": round(cs.precision(), 4),
            "recall": round(cs.recall(), 4),
            "f1": round(cs.f1(), 4),
        }
        for cat, cs in sorted(stats.items())
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run the legal-rules benchmark.")
    parser.add_argument(
        "--dataset",
        type=Path,
        default=_DEFAULT_DATASET,
        help=f"Path to JSONL benchmark (default: {_DEFAULT_DATASET}).",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path to write a machine-readable JSON report.",
    )
    parser.add_argument(
        "--by-language",
        action="store_true",
        help="Print one report per language slice in addition to the global report.",
    )
    args = parser.parse_args(argv)

    if not args.dataset.exists():
        parser.error(f"dataset not found: {args.dataset}")

    examples = load_dataset(args.dataset)
    stats = evaluate(examples)
    print(_format_report(stats, len(examples)))

    if args.by_language:
        for lang in sorted({ex.language for ex in examples}):
            subset = [ex for ex in examples if ex.language == lang]
            lang_stats = evaluate(subset)
            print(f"\n--- language={lang} ({len(subset)} clauses) ---")
            print(_format_report(lang_stats, len(subset)))

    if args.output:
        mp, mr, mf = _macro_avg(stats)
        up, ur, uf = _micro_avg(stats)
        report = {
            "dataset": str(args.dataset),
            "n_examples": len(examples),
            "categories": _stats_to_dict(stats),
            "macro_avg": {"precision": round(mp, 4), "recall": round(mr, 4), "f1": round(mf, 4)},
            "micro_avg": {"precision": round(up, 4), "recall": round(ur, 4), "f1": round(uf, 4)},
        }
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2), encoding="utf-8")
        print(f"\nWrote machine-readable report to {args.output}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
