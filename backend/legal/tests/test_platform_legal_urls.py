"""Tests for optional platform legal URL registry (generic by default)."""

from __future__ import annotations

import json

import pytest

from legal.platform_legal_urls import (
    clear_platform_registry,
    is_privacy_policy_length_exempt,
    load_platform_registry_from_json,
    platform_probe_entries,
    set_platform_registry,
)


@pytest.fixture(autouse=True)
def _reset_platform_registry() -> None:
    clear_platform_registry()
    yield
    clear_platform_registry()


def test_platform_registry_empty_by_default() -> None:
    assert platform_probe_entries("https://www.instagram.com") == []
    assert not is_privacy_policy_length_exempt("https://instagram.com", "https://help.instagram.com/155833707900388")


def test_platform_probe_after_register() -> None:
    set_platform_registry(
        {
            "https://example.com": {
                "privacy_policy": ["https://help.example.com/privacy-policy"],
                "cookie_policy": ["https://cdn.example.com/cookies"],
            },
        }
    )
    rows = platform_probe_entries("https://www.example.com")
    urls = [u for u, _, _ in rows]
    assert "https://help.example.com/privacy-policy" in urls
    assert "https://cdn.example.com/cookies" in urls


def test_privacy_length_exempt_uses_registry() -> None:
    set_platform_registry(
        {
            "https://example.com": {
                "privacy_policy": ("https://help.example.com/privacy-policy",),
            },
        }
    )
    assert is_privacy_policy_length_exempt(
        "https://www.example.com",
        "https://help.example.com/privacy-policy",
    )


def test_load_platform_registry_from_json(tmp_path) -> None:
    path = tmp_path / "reg.json"
    path.write_text(
        json.dumps(
            {
                "https://example.org": {
                    "privacy_policy": ["https://legal.example.org/privacy"],
                },
            }
        ),
        encoding="utf-8",
    )
    load_platform_registry_from_json(path)
    assert any(u.startswith("https://legal.example.org") for u, _, _ in platform_probe_entries("https://example.org"))
