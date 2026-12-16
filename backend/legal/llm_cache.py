"""
File-based cache for LLM responses.

The cache key combines:

* ``document_content_hash`` — SHA-256 of the document text (sender-supplied);
* ``prompt_version`` — symbolic version of the prompt template (bump when
  prompts change in a way that should invalidate previous responses);
* ``model_id`` — the Gemini model that produced the response.

The cache stores the **raw JSON text** Gemini returned, not the parsed
findings. Cache hits therefore go through the same recovery / parsing /
grounding pipeline as live responses, so behaviour is identical down-stream.

Layout (one file per cache key)::

    .legal_cache/llm/
        ab/cd/ab1234ef….json

The cache is safe to delete at any time; absent entries simply trigger a live
call. To force a refresh either delete the corresponding file, bump
``PROMPT_VERSION`` in :mod:`legal.llm_classifier`, or set the env variable
``LEGAL_LLM_CACHE_DISABLED=1``.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

# Bumped when the on-disk file format changes in an incompatible way.
CACHE_FORMAT_VERSION = 1

# Default location, override with the ``LEGAL_LLM_CACHE_DIR`` env variable.
_DEFAULT_CACHE_DIRNAME = ".legal_cache"
_LLM_SUBDIR = "llm"


def cache_disabled() -> bool:
    """Return True when the on-disk cache is explicitly disabled."""
    return os.environ.get("LEGAL_LLM_CACHE_DISABLED", "").strip() in ("1", "true", "TRUE", "yes")


def cache_root() -> Path:
    """Resolve the LLM cache directory (creating it lazily on first write)."""
    override = os.environ.get("LEGAL_LLM_CACHE_DIR", "").strip()
    if override:
        return Path(override) / _LLM_SUBDIR
    return Path.cwd() / _DEFAULT_CACHE_DIRNAME / _LLM_SUBDIR


def content_hash(text: str) -> str:
    """SHA-256 of a UTF-8 string; canonical content fingerprint used in the key."""
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def cache_key(
    *,
    document_content_hash: str,
    prompt_version: str,
    model_id: str,
    stage: str = "discovery",
) -> str:
    """
    Compose the cache key. ``stage`` distinguishes ``discovery`` vs ``verify``
    responses so the two stages do not collide for the same document.
    """
    blob = f"{stage}|{model_id}|{prompt_version}|{document_content_hash}".encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def _cache_path(key: str, *, root: Path | None = None) -> Path:
    base = root if root is not None else cache_root()
    return base / key[:2] / key[2:4] / f"{key}.json"


@dataclass(frozen=True)
class CacheEntry:
    response_text: str
    model_id: str
    prompt_version: str
    document_content_hash: str
    stage: str
    cached_at: float
    format_version: int = CACHE_FORMAT_VERSION


def get(
    key: str,
    *,
    root: Path | None = None,
) -> CacheEntry | None:
    """Return the cached entry for ``key`` or ``None`` on miss / read error."""
    if cache_disabled():
        return None
    path = _cache_path(key, root=root)
    try:
        text = path.read_text(encoding="utf-8")
    except (FileNotFoundError, NotADirectoryError):
        return None
    except OSError:
        return None
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    if int(data.get("format_version", 0)) != CACHE_FORMAT_VERSION:
        return None
    try:
        return CacheEntry(
            response_text=str(data["response_text"]),
            model_id=str(data["model_id"]),
            prompt_version=str(data["prompt_version"]),
            document_content_hash=str(data["document_content_hash"]),
            stage=str(data.get("stage", "discovery")),
            cached_at=float(data.get("cached_at", 0.0)),
        )
    except (KeyError, ValueError):
        return None


def put(
    key: str,
    *,
    response_text: str,
    model_id: str,
    prompt_version: str,
    document_content_hash: str,
    stage: str = "discovery",
    root: Path | None = None,
) -> bool:
    """
    Persist ``response_text`` to the cache. Returns True on success, False on any
    write error (cache writes must never break the live pipeline).

    Writes are atomic (``tempfile.NamedTemporaryFile`` + ``os.replace``) so
    concurrent runs in CI cannot leave a half-written file behind.
    """
    if cache_disabled():
        return False
    path = _cache_path(key, root=root)
    payload = {
        "format_version": CACHE_FORMAT_VERSION,
        "response_text": response_text,
        "model_id": model_id,
        "prompt_version": prompt_version,
        "document_content_hash": document_content_hash,
        "stage": stage,
        "cached_at": time.time(),
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=str(path.parent),
            delete=False,
            prefix=".tmp.",
            suffix=".json",
        ) as tmp:
            json.dump(payload, tmp, ensure_ascii=False)
            tmp_path = Path(tmp.name)
        os.replace(tmp_path, path)
        return True
    except OSError:
        return False


def clear(*, root: Path | None = None) -> int:
    """Remove every cache entry under ``root``. Returns the number of files removed."""
    base = root if root is not None else cache_root()
    if not base.exists():
        return 0
    removed = 0
    for p in base.rglob("*.json"):
        try:
            p.unlink()
            removed += 1
        except OSError:
            continue
    return removed
