"""Best-effort JSON recovery for truncated or malformed Gemini responses."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Literal

ParseStatus = Literal["clean", "repaired", "truncated_recovered", "failed"]


@dataclass(frozen=True)
class RecoveryResult:
    status: ParseStatus
    data: dict[str, Any] | None
    error: str | None = None
    dropped_items: int = 0


_MARKDOWN_FENCE_RE = re.compile(r"^```[a-zA-Z]*\n?|```\s*$", re.MULTILINE)
_TRAILING_COMMA_RE = re.compile(r",\s*(?=[}\]])")


def _strip_fences(text: str) -> str:
    return _MARKDOWN_FENCE_RE.sub("", text).strip()


def _strict_load(raw: str) -> tuple[dict[str, Any] | None, str | None]:
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, str(exc)
    if not isinstance(obj, dict):
        return None, f"top-level value is not an object (got {type(obj).__name__})"
    return obj, None


def _surface_repair(raw: str) -> tuple[dict[str, Any] | None, str | None]:
    candidate = _strip_fences(raw)
    candidate = _TRAILING_COMMA_RE.sub("", candidate)
    if candidate.count('"') % 2 == 1:
        candidate = candidate + '"'
    return _strict_load(candidate)


def _truncate_to_last_complete_finding(raw: str) -> tuple[str, int] | None:
    fence_stripped = _strip_fences(raw)
    bracket_pos = fence_stripped.find("[")
    if bracket_pos == -1:
        return None

    depth = 0
    in_string = False
    escape = False
    last_complete_end: int | None = None
    item_started_at: int | None = None
    items_seen = 0
    items_complete = 0

    for i in range(bracket_pos + 1, len(fence_stripped)):
        ch = fence_stripped[i]
        if escape:
            escape = False
            continue
        if ch == "\\" and in_string:
            escape = True
            continue
        if ch == '"':
            in_string = not in_string
            continue
        if in_string:
            continue
        if ch == "{":
            if depth == 0:
                item_started_at = i
                items_seen += 1
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and item_started_at is not None:
                last_complete_end = i
                items_complete += 1
                item_started_at = None
        elif ch == "]" and depth == 0:
            return None

    if last_complete_end is None:
        return None

    repaired = fence_stripped[: last_complete_end + 1] + "]}"
    dropped = max(0, items_seen - items_complete)
    return repaired, dropped


def parse_findings_response(raw: str) -> RecoveryResult:
    """Parse a Gemini ``{"findings": [...]}`` response with escalating recovery."""
    obj, err = _strict_load(raw)
    if obj is not None:
        return RecoveryResult(status="clean", data=obj)

    obj, err2 = _surface_repair(raw)
    if obj is not None:
        return RecoveryResult(status="repaired", data=obj, error=err)

    truncated = _truncate_to_last_complete_finding(raw)
    if truncated is not None:
        repaired_text, dropped = truncated
        obj3, err3 = _strict_load(repaired_text)
        if obj3 is not None:
            return RecoveryResult(
                status="truncated_recovered",
                data=obj3,
                error=err2 or err,
                dropped_items=dropped,
            )

    return RecoveryResult(status="failed", data=None, error=err2 or err)
