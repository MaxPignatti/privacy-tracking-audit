from __future__ import annotations

import json
from dataclasses import dataclass, field, fields, is_dataclass
from enum import Enum
from typing import Any


class ScoreBand(str, Enum):
    EXCELLENT = "excellent"
    GOOD = "good"
    FAIR = "fair"
    POOR = "poor"
    CRITICAL = "critical"


@dataclass(frozen=True)
class ScoreComponent:
    id: str
    label: str
    max_penalty: float
    penalty: float


@dataclass(frozen=True)
class ScoreFinding:
    id: str
    component: str
    severity: str
    penalty: float
    label: str


@dataclass(frozen=True)
class PrivacyScoreReport:
    schema_version: str
    source_schema_version: str | None
    target_url: str | None
    final_url: str | None
    generated_at: str
    privacy_score: int
    band: ScoreBand
    confidence: float
    components: list[ScoreComponent] = field(default_factory=list)
    findings: list[ScoreFinding] = field(default_factory=list)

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
