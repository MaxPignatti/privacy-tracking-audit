from __future__ import annotations

import json
from dataclasses import dataclass, field, fields, is_dataclass
from enum import Enum
from typing import Any

try:
    from backend.tracking_score.models import ScoreBand
except ModuleNotFoundError:  # pragma: no cover - supports running from backend/
    from tracking_score.models import ScoreBand


class AlignmentStatus(str, Enum):
    ALIGNED = "aligned"
    POTENTIAL_MISMATCH = "potential_mismatch"
    MISMATCH = "mismatch"
    INSUFFICIENT_POLICY = "insufficient_policy"
    INSUFFICIENT_AUDIT = "insufficient_audit"


class AlignmentSeverity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


@dataclass(frozen=True)
class PolicyLlmResult:
    payload: dict[str, Any]
    meta: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class PolicyAlignmentFinding:
    id: str
    topic: str
    status: AlignmentStatus
    severity: AlignmentSeverity
    confidence: float
    penalty: float
    policy_claim: str
    observed_behavior: str
    rationale: str
    legal_finding_ids: list[str] = field(default_factory=list)
    audit_signal_keys: list[str] = field(default_factory=list)


@dataclass(frozen=True)
class PolicyScoreComponent:
    id: str
    label: str
    score: int
    weight: float
    weighted_score: float


@dataclass(frozen=True)
class PolicyComplianceScoreReport:
    schema_version: str
    tracking_audit_schema_version: str | None
    legal_schema_version: str | None
    tracking_score_schema_version: str | None
    target_url: str | None
    final_url: str | None
    generated_at: str
    final_score: int
    raw_final_score: int
    band: ScoreBand
    policy_alignment_score: int
    raw_policy_alignment_score: int
    tracking_privacy_score: int
    confidence: float
    legal_coverage_score: float
    audit_coverage_score: float
    overall_alignment: str
    summary: str
    components: list[PolicyScoreComponent] = field(default_factory=list)
    findings: list[PolicyAlignmentFinding] = field(default_factory=list)
    score_modifiers: list[dict[str, Any]] = field(default_factory=list)
    llm_meta: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return _to_plain(self)

    def to_json(self, *, indent: int | None = 2) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False, indent=indent)


def _to_plain(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value):
        out: dict[str, Any] = {}
        for item in fields(value):
            plain = _to_plain(getattr(value, item.name))
            if plain is None or plain == {} or plain == []:
                continue
            out[item.name] = plain
        return out
    if isinstance(value, dict):
        return {
            str(key): plain
            for key, item in value.items()
            if (plain := _to_plain(item)) is not None and plain != {} and plain != []
        }
    if isinstance(value, (list, tuple)):
        return [
            plain
            for item in value
            if (plain := _to_plain(item)) is not None and plain != {} and plain != []
        ]
    return value
