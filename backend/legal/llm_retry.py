"""Internal Gemini retry/backoff helpers (not part of the public legal API)."""

from __future__ import annotations

import logging
import random
import re
import sys
from dataclasses import dataclass, replace
from typing import Callable, Literal, TypeVar

logger = logging.getLogger("legal.llm")


def ensure_llm_logging() -> None:
    """Attach a stderr handler so deep-scan progress is visible in the terminal."""
    log = logging.getLogger("legal.llm")
    if log.handlers:
        return
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(logging.Formatter("%(levelname)s legal.llm: %(message)s"))
    log.addHandler(handler)
    log.setLevel(logging.INFO)
    log.propagate = False


# Conservative defaults for deep-scan production use.
MAX_RETRIES = 3
BASE_BACKOFF_SECONDS = 30.0
MAX_BACKOFF_SECONDS = 180.0
JITTER_FRACTION = 0.15
MIN_PACING_SECONDS = 5.0
PACING_JITTER_SECONDS = 1.5

T = TypeVar("T")

GeminiCallOutcome = Literal["ok", "recovered", "failed", "cache"]

# Deep-scan model chain: fastest/strongest first, cheapest last.
DEEP_MODEL_CHAIN: tuple[str, ...] = (
    "gemini-3.1-flash-lite",
    "gemini-2.5-flash",
    "gemini-3-flash",
    "gemini-3.5-flash",
    "gemini-2.5-flash-lite",
)

DEFAULT_LLM_MODEL = DEEP_MODEL_CHAIN[0]

FallbackReason = Literal["quota_exhausted", "service_unavailable", "auth_error", "other"]


class GeminiCallFailed(Exception):
    """Raised when retryable errors are exhausted."""

    def __init__(self, original: Exception, meta: GeminiCallMeta):
        super().__init__(str(original))
        self.original = original
        self.meta = meta


@dataclass(frozen=True)
class GeminiErrorInfo:
    retryable: bool
    status_code: int | None
    reason: str | None
    suggested_delay_seconds: float | None


@dataclass(frozen=True)
class GeminiCallMeta:
    outcome: GeminiCallOutcome
    attempts: int
    retries: int
    status_code: int | None = None
    error_reason: str | None = None
    last_error: str | None = None
    used_model: str | None = None
    fallback_chain_index: int = 0
    fallback_reason: str | None = None


_RETRY_DELAY_PATTERNS = (
    re.compile(r"retry in (\d+(?:\.\d+)?)\s*s", re.IGNORECASE),
    re.compile(r'"retryDelay"\s*:\s*"(\d+(?:\.\d+)?)s"', re.IGNORECASE),
    re.compile(r"retryDelay['\"]?\s*[:=]\s*['\"]?(\d+(?:\.\d+)?)", re.IGNORECASE),
)


def _short_error(exc: Exception, *, limit: int = 240) -> str:
    msg = str(exc).replace("\n", " ").strip()
    if len(msg) > limit:
        return msg[: limit - 3] + "..."
    return msg


def _extract_status_code(exc: Exception, msg: str) -> int | None:
    for attr in ("status_code", "code", "http_status"):
        value = getattr(exc, attr, None)
        if isinstance(value, int):
            return value
    match = re.search(r"\b(429|503)\b", msg)
    if match:
        return int(match.group(1))
    return None


def _extract_reason(msg: str) -> str | None:
    upper = msg.upper()
    for token in (
        "RESOURCE_EXHAUSTED",
        "UNAVAILABLE",
        "TOO_MANY_REQUESTS",
        "RATE_LIMIT",
        "OVERLOADED",
        "HIGH DEMAND",
    ):
        if token.replace(" ", "_") in upper.replace(" ", "_") or token in upper:
            return token.replace(" ", "_")
    return None


def _extract_suggested_delay(exc: Exception, msg: str) -> float | None:
    for attr in ("retry_delay", "retry_after"):
        value = getattr(exc, attr, None)
        if isinstance(value, (int, float)) and value > 0:
            return float(value)

    details = getattr(exc, "details", None)
    if isinstance(details, dict):
        for key in ("retryDelay", "retry_delay", "Retry-After"):
            raw = details.get(key)
            if isinstance(raw, (int, float)) and raw > 0:
                return float(raw)
            if isinstance(raw, str):
                parsed = _parse_delay_string(raw)
                if parsed is not None:
                    return parsed

    for pattern in _RETRY_DELAY_PATTERNS:
        match = pattern.search(msg)
        if match:
            return float(match.group(1))
    return None


def _parse_delay_string(raw: str) -> float | None:
    text = raw.strip().lower()
    if text.endswith("s"):
        text = text[:-1]
    try:
        value = float(text)
    except ValueError:
        return None
    return value if value > 0 else None


def is_auth_error(exc: Exception) -> bool:
    msg = str(exc).lower()
    if "invalid api key" in msg or "api key not valid" in msg or "unauthenticated" in msg:
        return True
    if ("401" in str(exc) or "403" in str(exc)) and (
        "api key" in msg or "permission" in msg or "credentials" in msg
    ):
        return True
    return False


def model_fallback_reason(failed: GeminiCallFailed) -> tuple[bool, FallbackReason | None]:
    if is_auth_error(failed.original):
        return False, "auth_error"
    info = classify_gemini_error(failed.original)
    if info.status_code == 429 or info.reason == "RESOURCE_EXHAUSTED":
        return True, "quota_exhausted"
    if info.status_code == 503 or info.reason == "UNAVAILABLE":
        return True, "service_unavailable"
    if info.retryable:
        return True, "other"
    return False, None


def classify_gemini_error(exc: Exception) -> GeminiErrorInfo:
    msg = str(exc)
    lowered = msg.lower()
    status_code = _extract_status_code(exc, msg)
    reason = _extract_reason(msg)

    if status_code in (429, 503):
        return GeminiErrorInfo(
            retryable=True,
            status_code=status_code,
            reason=reason or ("RESOURCE_EXHAUSTED" if status_code == 429 else "UNAVAILABLE"),
            suggested_delay_seconds=_extract_suggested_delay(exc, msg),
        )

    retryable_tokens = (
        "429",
        "503",
        "resource_exhausted",
        "unavailable",
        "quota",
        "rate limit",
        "rate_limit",
        "overloaded",
        "high demand",
        "too many requests",
    )
    retryable = any(token in lowered for token in retryable_tokens)
    inferred_status = 429 if "429" in msg or "quota" in lowered or "rate" in lowered else None
    if retryable and "503" in msg:
        inferred_status = 503

    return GeminiErrorInfo(
        retryable=retryable,
        status_code=status_code or inferred_status,
        reason=reason,
        suggested_delay_seconds=_extract_suggested_delay(exc, msg) if retryable else None,
    )


def compute_backoff_seconds(
    retry_index: int,
    suggested_delay_seconds: float | None,
    *,
    base_seconds: float = BASE_BACKOFF_SECONDS,
    max_seconds: float = MAX_BACKOFF_SECONDS,
    jitter_fraction: float = JITTER_FRACTION,
) -> float:
    if suggested_delay_seconds is not None and suggested_delay_seconds > 0:
        wait = min(max(suggested_delay_seconds, 1.0), max_seconds)
    else:
        wait = min(base_seconds * (2 ** max(0, retry_index - 1)), max_seconds)
    jitter = random.uniform(0.0, wait * jitter_fraction)
    return wait + jitter


def paced_delay_seconds(request_delay: float) -> float:
    if request_delay <= 0:
        return 0.0
    return max(request_delay, MIN_PACING_SECONDS) + random.uniform(0.0, PACING_JITTER_SECONDS)


def call_with_gemini_retry(
    fn: Callable[[], T],
    *,
    stage: str,
    model_id: str,
    max_retries: int = MAX_RETRIES,
    sleep_fn: Callable[[float], None],
) -> tuple[T, GeminiCallMeta]:
    last_info: GeminiErrorInfo | None = None
    last_exc: Exception | None = None
    retries = 0
    attempts = 0

    while True:
        attempts += 1
        try:
            result = fn()
            outcome: GeminiCallOutcome = "recovered" if retries else "ok"
            return result, GeminiCallMeta(
                outcome=outcome,
                attempts=attempts,
                retries=retries,
                status_code=last_info.status_code if last_info else None,
                error_reason=last_info.reason if last_info else None,
            )
        except Exception as exc:
            last_exc = exc
            info = classify_gemini_error(exc)
            last_info = info
            logger.warning(
                "gemini_error stage=%s model=%s attempt=%d status=%s reason=%s retryable=%s error=%s",
                stage,
                model_id,
                attempts,
                info.status_code,
                info.reason,
                info.retryable,
                _short_error(exc),
            )
            if not info.retryable or retries >= max_retries:
                meta = GeminiCallMeta(
                    outcome="failed",
                    attempts=attempts,
                    retries=retries,
                    status_code=info.status_code,
                    error_reason=info.reason,
                    last_error=_short_error(exc),
                )
                logger.error(
                    "gemini_call_failed stage=%s model=%s attempts=%d retries=%d status=%s reason=%s error=%s",
                    stage,
                    model_id,
                    attempts,
                    retries,
                    info.status_code,
                    info.reason,
                    _short_error(exc),
                )
                raise GeminiCallFailed(exc, meta) from exc
            retries += 1
            wait = compute_backoff_seconds(retries, info.suggested_delay_seconds)
            logger.warning(
                "gemini_retry stage=%s model=%s retry=%d/%d status=%s reason=%s wait_s=%.1f error=%s",
                stage,
                model_id,
                retries,
                max_retries,
                info.status_code,
                info.reason,
                wait,
                _short_error(exc),
            )
            sleep_fn(wait)


def call_with_model_chain(
    fn: Callable[[str], T],
    *,
    model_chain: tuple[str, ...],
    stage: str,
    sleep_fn: Callable[[float], None],
    max_retries_per_model: int = MAX_RETRIES,
) -> tuple[T, GeminiCallMeta]:
    """Retry each model, then fall back through ``model_chain`` on quota/overload failures."""
    if not model_chain:
        raise ValueError("model_chain must not be empty")

    last_failure: GeminiCallFailed | None = None

    for chain_index, model_id in enumerate(model_chain):
        try:
            value, meta = call_with_gemini_retry(
                lambda mid=model_id: fn(mid),
                stage=stage,
                model_id=model_id,
                max_retries=max_retries_per_model,
                sleep_fn=sleep_fn,
            )
            fallback_reason: str | None = None
            if chain_index > 0 and last_failure is not None:
                _, fallback_reason = model_fallback_reason(last_failure)
            return value, GeminiCallMeta(
                outcome=meta.outcome,
                attempts=meta.attempts,
                retries=meta.retries,
                status_code=meta.status_code,
                error_reason=meta.error_reason,
                last_error=meta.last_error,
                used_model=model_id,
                fallback_chain_index=chain_index,
                fallback_reason=fallback_reason,
            )
        except GeminiCallFailed as exc:
            last_failure = exc
            if is_auth_error(exc.original):
                logger.error(
                    "gemini_auth_error stage=%s model=%s error=%s",
                    stage,
                    model_id,
                    _short_error(exc.original),
                )
                raise
            should_fallback, reason = model_fallback_reason(exc)
            if should_fallback and chain_index < len(model_chain) - 1:
                next_model = model_chain[chain_index + 1]
                logger.warning(
                    "gemini_model_fallback stage=%s from_model=%s to_model=%s "
                    "chain_index=%d reason=%s status=%s error=%s",
                    stage,
                    model_id,
                    next_model,
                    chain_index,
                    reason,
                    exc.meta.status_code,
                    _short_error(exc.original),
                )
                continue
            raise GeminiCallFailed(
                exc.original,
                replace(
                    exc.meta,
                    used_model=model_id,
                    fallback_chain_index=chain_index,
                    fallback_reason=reason or "other",
                ),
            ) from exc.original
