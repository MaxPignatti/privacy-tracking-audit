"""Core data structures for legal analysis results."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any


class DocumentType(str, Enum):
    TERMS_OF_SERVICE = "terms_of_service"
    PRIVACY_POLICY = "privacy_policy"
    COOKIE_POLICY = "cookie_policy"
    ACCEPTABLE_USE_POLICY = "acceptable_use_policy"
    COMMUNITY_GUIDELINES = "community_guidelines"
    DATA_PROCESSING_AGREEMENT = "data_processing_agreement"
    SUBSCRIPTION_TERMS = "subscription_terms"
    MARKETPLACE_TERMS = "marketplace_terms"
    EULA = "eula"
    UNKNOWN_LEGAL = "unknown_legal"


class ExtractionStatus(str, Enum):
    FOUND = "found"
    PARTIAL = "partial"
    BLOCKED = "blocked"
    NOT_FOUND = "not_found"
    AMBIGUOUS = "ambiguous"
    FAILED = "failed"


class DocumentQuality(str, Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class Severity(str, Enum):
    """``INFO`` marks user-protective highlights (fairness ``positive_disclosure`` path)."""

    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True)
class Evidence:
    url: str
    section: str | None
    paragraph_index: int
    sentence_index: int
    text: str
    char_offset: int | None = None


@dataclass(frozen=True)
class DiscoveredDocument:
    url: str
    document_type: DocumentType
    document_type_confidence: float
    language: str | None
    title: str | None
    status: ExtractionStatus
    quality: DocumentQuality
    word_count: int
    last_updated: str | None
    content_hash: str
    extracted_at: datetime
    extraction_confidence: float
    effective_date: str | None = None
    jurisdiction: str | None = None
    region: str | None = None


@dataclass(frozen=True)
class Finding:
    id: str
    category_id: str
    category: str
    risk_category: str
    severity: Severity
    confidence: float
    label: str
    rationale: str
    evidence: Evidence
    score_trace: dict[str, Any] = field(default_factory=dict)
    # Provenance: which detector produced this finding.
    # - "regex"    — matched by a deterministic rule in legal.rules.
    # - "llm"      — produced by the LLM discovery stage.
    # - "verified" — produced by the LLM discovery stage and confirmed by the LLM verify stage.
    # Always exposed in JSON output (full + compact) so downstream consumers
    # can separate deterministic from statistical findings without reading
    # ``score_trace``.
    detector: str = "regex"


@dataclass(frozen=True)
class AttemptedUrlLogEntry:
    url: str
    status_code: int | None
    outcome: str
    detail: str | None = None


@dataclass(frozen=True)
class Coverage:
    tos_status: ExtractionStatus
    privacy_policy_status: ExtractionStatus
    cookie_policy_status: ExtractionStatus
    attempted_urls: int
    successful_documents: int
    attempted_url_log: tuple[AttemptedUrlLogEntry, ...] = field(default_factory=tuple)
    warnings: tuple[str, ...] = field(default_factory=tuple)
    limitation_codes: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class AnalysisResult:
    input_url: str
    normalized_origin: str
    documents: tuple[DiscoveredDocument, ...]
    findings: tuple[Finding, ...]
    coverage: Coverage
    discovery_confidence: float
    extraction_confidence: float
    classification_confidence: float
    scan_started_at: datetime
    scan_finished_at: datetime
    llm_pipeline_meta: dict[str, Any] | None = None

    def to_json_dict(self) -> dict[str, Any]:
        return {
            "input_url": self.input_url,
            "normalized_origin": self.normalized_origin,
            "static_probes": sum(
                1
                for e in self.coverage.attempted_url_log
                if e.detail == "static_probe"
                or (e.detail or "").startswith("static_probe:")
            ),
            "documents": [
                {
                    "url": d.url,
                    "document_type": d.document_type.value,
                    "document_type_confidence": d.document_type_confidence,
                    "language": d.language,
                    "title": d.title,
                    "status": d.status.value,
                    "quality": d.quality.value,
                    "word_count": d.word_count,
                    "last_updated": d.last_updated,
                    "effective_date": d.effective_date,
                    "jurisdiction": d.jurisdiction,
                    "region": d.region,
                    "content_hash": d.content_hash,
                    "extracted_at": d.extracted_at.isoformat(),
                    "extraction_confidence": d.extraction_confidence,
                }
                for d in self.documents
            ],
            "findings": [
                {
                    "id": f.id,
                    "category_id": f.category_id,
                    "category": f.category,
                    "risk_category": f.risk_category,
                    "severity": f.severity.value,
                    "confidence": f.confidence,
                    "label": f.label,
                    "rationale": f.rationale,
                    "detector": f.detector,
                    "score_trace": f.score_trace,
                    "evidence": {
                        "url": f.evidence.url,
                        "section": f.evidence.section,
                        "paragraph_index": f.evidence.paragraph_index,
                        "sentence_index": f.evidence.sentence_index,
                        "text": f.evidence.text,
                        "char_offset": f.evidence.char_offset,
                    },
                }
                for f in self.findings
            ],
            "coverage": {
                "tos_status": self.coverage.tos_status.value,
                "privacy_policy_status": self.coverage.privacy_policy_status.value,
                "cookie_policy_status": self.coverage.cookie_policy_status.value,
                "attempted_urls": self.coverage.attempted_urls,
                "successful_documents": self.coverage.successful_documents,
                "attempted_url_log": [
                    {
                        "url": e.url,
                        "status_code": e.status_code,
                        "outcome": e.outcome,
                        "detail": e.detail,
                    }
                    for e in self.coverage.attempted_url_log
                ],
                "warnings": list(self.coverage.warnings),
                "limitation_codes": list(self.coverage.limitation_codes),
            },
            "discovery_confidence": self.discovery_confidence,
            "extraction_confidence": self.extraction_confidence,
            "classification_confidence": self.classification_confidence,
            "scan_started_at": self.scan_started_at.isoformat(),
            "scan_finished_at": self.scan_finished_at.isoformat(),
        }
