"""CLI argument parsing for ``python -m legal``."""

from __future__ import annotations

import pytest

from legal.main import LEGAL_RESULTS_DIR, _default_result_paths, build_parser


def test_cli_scan_mode_default_and_deep() -> None:
    parser = build_parser()
    assert parser.parse_args(["https://example.com"]).scan_mode == "fast"
    assert parser.parse_args(["https://example.com", "--scan-mode", "deep"]).scan_mode == "deep"


def test_cli_only_site_and_scan_mode_flags() -> None:
    dests = {a.dest for a in build_parser()._actions if a.dest not in ("help", "site")}
    assert dests == {"scan_mode"}


def test_cli_scan_mode_rejects_unknown_value() -> None:
    parser = build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["https://example.com", "--scan-mode", "both"])


def test_cli_rejects_mistaken_site_placeholder() -> None:
    parser = build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["site"])


def test_default_result_paths_use_legal_results_dir(tmp_path, monkeypatch) -> None:
    monkeypatch.chdir(tmp_path)
    full_path, compact_path = _default_result_paths("https://www.amazon.it")
    assert full_path == LEGAL_RESULTS_DIR / "amazon-it_full.json"
    assert compact_path == LEGAL_RESULTS_DIR / "amazon-it_compact.json"
    assert full_path.parent.exists()
