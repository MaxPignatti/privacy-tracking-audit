"""CLI entrypoint for running discovery and rule checks."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

try:
    from dotenv import load_dotenv

    load_dotenv()
except ImportError:
    pass

from legal.analysis import analyze_legal
from legal.fairness import fairness_label, is_protective_finding, summarize_fairness
from legal.http_fetcher import DEFAULT_ACCEPT_LANGUAGE, RequestsFetcher
from legal.llm_classifier import DEFAULT_LLM_MODEL
from legal.llm_retry import ensure_llm_logging
from legal.scan_output import (
    MIN_PRIMARY_FINDING_CONFIDENCE,
    build_compact_payload,
    build_coverage_summary,
    fairness_verdict_block,
    split_findings_by_confidence,
    user_relevance_explanation,
)
from legal.schema import AnalysisResult, ExtractionStatus
from legal.url_candidates import site_nickname

LEGAL_RESULTS_DIR = Path("legal_results")
_JSON_INDENT = 2


def _default_result_paths(site: str) -> tuple[Path, Path]:
    nick = site_nickname(site)
    LEGAL_RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    return (
        LEGAL_RESULTS_DIR / f"{nick}_full.json",
        LEGAL_RESULTS_DIR / f"{nick}_compact.json",
    )


def _rollup_status(result: AnalysisResult) -> str:
    if not result.normalized_origin:
        return "failed"
    verdict = fairness_verdict_block(result)
    if verdict["scan_incomplete_for_fairness"]:
        return "incomplete"
    t = result.coverage.tos_status
    p = result.coverage.privacy_policy_status
    c = result.coverage.cookie_policy_status
    if any(x == ExtractionStatus.BLOCKED for x in (t, p, c)):
        return "blocked"
    if any(x == ExtractionStatus.FAILED for x in (t, p, c)):
        return "failed"
    if any(x == ExtractionStatus.AMBIGUOUS for x in (t, p, c)):
        return "ambiguous"
    if t == ExtractionStatus.NOT_FOUND and p == ExtractionStatus.NOT_FOUND and c == ExtractionStatus.NOT_FOUND:
        return "not_found"
    return "ok"


def _finding_export_dict(f, fairness: str) -> dict:
    ev = f.evidence
    score_trace = dict(f.score_trace or {})
    score_trace.pop("fairness_context", None)
    user_impact = score_trace.get("user_impact") or score_trace.get("llm_user_impact")
    row = {
        "id": f.id,
        "category_id": f.category_id,
        "category": f.category,
        "risk_category": f.risk_category,
        "fairness": fairness,
        "severity": f.severity.value,
        "confidence": f.confidence,
        "label": f.label,
        "rationale": f.rationale,
        "detector": f.detector,
        "user_relevance": user_relevance_explanation(f),
        "score_trace": score_trace,
        "url": ev.url,
        "evidence": {
            "section": ev.section,
            "paragraph_index": ev.paragraph_index,
            "sentence_index": ev.sentence_index,
            "char_offset": ev.char_offset,
        },
        "text": ev.text,
    }
    if isinstance(user_impact, str) and user_impact.strip():
        row["user_impact"] = user_impact.strip().lower()
    return row


def _site_url_arg(value: str) -> str:
    v = value.strip()
    lowered = v.lower()
    if lowered in {"site", "url", "domain", "help"}:
        raise argparse.ArgumentTypeError(
            f"{value!r} is not a website: it looks like a mistaken placeholder. "
            "Pass the target URL, for example: python -m legal https://example.com"
        )
    return v


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="legal",
        description="Scan a site for legal documents and write JSON results to legal_results/.",
        epilog=(
            "Examples:\n"
            "  python -m legal https://example.com\n"
            "  python -m legal https://www.subito.it --scan-mode deep"
        ),
    )
    parser.add_argument(
        "site",
        metavar="SITE_URL",
        type=_site_url_arg,
        help="Website URL or hostname (https:// is assumed if no scheme).",
    )
    parser.add_argument(
        "--scan-mode",
        choices=("fast", "deep"),
        default="fast",
        help="fast: regex rules only (default). deep: regex plus LLM analysis (needs GEMINI_API_KEY).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.scan_mode == "deep":
        ensure_llm_logging()

    fetcher = RequestsFetcher(accept_language=DEFAULT_ACCEPT_LANGUAGE)
    result = analyze_legal(
        args.site,
        fetcher=fetcher,
        scan_mode=args.scan_mode,
    )
    payload = result.to_json_dict()
    fairness_by_id = {id(f): fairness_label(f) for f in result.findings}
    primary, low_conf = split_findings_by_confidence(result.findings)
    vb = fairness_verdict_block(result)

    payload["site"] = result.input_url
    payload["scan_mode"] = args.scan_mode
    payload["llm_model"] = DEFAULT_LLM_MODEL if result.llm_pipeline_meta else None
    if result.llm_pipeline_meta:
        payload["llm_pipeline"] = result.llm_pipeline_meta
    payload["status"] = _rollup_status(result)
    payload["scan_completeness"] = (
        "blocked"
        if all(
            x == ExtractionStatus.BLOCKED
            for x in (
                result.coverage.tos_status,
                result.coverage.privacy_policy_status,
                result.coverage.cookie_policy_status,
            )
        )
        else ("complete" if vb["fairness_verdict_available"] else "incomplete")
    )
    payload["fairness_verdict"] = vb
    payload["coverage_summary"] = build_coverage_summary(result)

    primary_rows = [_finding_export_dict(f, fairness_by_id[id(f)]) for f in primary]
    low_rows = [_finding_export_dict(f, fairness_by_id[id(f)]) for f in low_conf]
    protective_primary = [f for f in primary if is_protective_finding(f)]
    concerning_primary = [f for f in primary if not is_protective_finding(f)]
    protective_rows = [_finding_export_dict(f, fairness_by_id[id(f)]) for f in protective_primary]
    concerning_rows = [_finding_export_dict(f, fairness_by_id[id(f)]) for f in concerning_primary]

    payload["total_findings"] = len(result.findings)
    payload["findings"] = primary_rows
    payload["findings_detail"] = primary_rows
    payload["findings_primary"] = primary_rows
    payload["findings_protective"] = protective_rows
    payload["findings_concerning"] = concerning_rows
    payload["findings_low_confidence"] = low_rows
    payload["fairness_summary"] = summarize_fairness(
        primary,
        min_concern_confidence=MIN_PRIMARY_FINDING_CONFIDENCE,
    )
    payload["fairness_summary_all_findings"] = summarize_fairness(result.findings, min_concern_confidence=0.0)
    payload["low_confidence_threshold"] = MIN_PRIMARY_FINDING_CONFIDENCE

    payload["accepted_documents"] = [
        {
            "url": d.url,
            "document_type": d.document_type.value,
            "language": d.language,
            "title": d.title,
            "word_count": d.word_count,
            "quality": d.quality.value,
        }
        for d in result.documents
    ]

    compact_kwargs = dict(
        concerning_with_labels=[(f, fairness_by_id[id(f)]) for f in concerning_primary],
        protective_with_labels=[(f, fairness_by_id[id(f)]) for f in protective_primary],
        low_conf_with_labels=[(f, fairness_by_id[id(f)]) for f in low_conf],
        include_low_confidence=False,
    )

    output_path, compact_path = _default_result_paths(args.site)
    output_path.write_text(
        json.dumps(payload, ensure_ascii=True, indent=_JSON_INDENT),
        encoding="utf-8",
    )
    compact_path.write_text(
        json.dumps(build_compact_payload(payload, **compact_kwargs), ensure_ascii=True, indent=_JSON_INDENT),
        encoding="utf-8",
    )

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
