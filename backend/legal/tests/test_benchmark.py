"""Smoke tests for the labeled benchmark and its evaluator."""

from __future__ import annotations

from pathlib import Path

import pytest

from legal.benchmark.evaluate import (
    _DEFAULT_DATASET,
    evaluate,
    load_dataset,
    main,
)

# Minimum macro F1 the rule pack must hit on the shipped benchmark.
# Lower this guard if the dataset grows significantly or rules change; raise
# it after a substantive precision improvement.
_MACRO_F1_FLOOR = 0.75


def test_default_dataset_loads_and_is_balanced() -> None:
    examples = load_dataset(_DEFAULT_DATASET)
    assert len(examples) >= 50
    languages = {e.language for e in examples}
    assert {"en", "it"}.issubset(languages)
    doc_types = {e.document_type for e in examples}
    assert {"tos", "privacy"}.issubset(doc_types)
    # At least 10 fair and 10 unfair examples each.
    fair = sum(1 for e in examples if e.is_fair)
    unfair = sum(1 for e in examples if not e.is_fair)
    assert fair >= 10
    assert unfair >= 10


def test_evaluator_meets_macro_f1_floor() -> None:
    examples = load_dataset(_DEFAULT_DATASET)
    stats = evaluate(examples)
    assert stats, "evaluator returned no per-category stats"
    macro_f1 = sum(s.f1() for s in stats.values()) / len(stats)
    assert macro_f1 >= _MACRO_F1_FLOOR, (
        f"macro F1 dropped below floor ({macro_f1:.3f} < {_MACRO_F1_FLOOR})"
    )


def test_main_writes_json_report(tmp_path: Path) -> None:
    out = tmp_path / "report.json"
    rc = main(["--output", str(out)])
    assert rc == 0
    assert out.exists()
    import json

    data = json.loads(out.read_text(encoding="utf-8"))
    assert "categories" in data
    assert "macro_avg" in data
    assert "micro_avg" in data
    assert data["n_examples"] >= 50
