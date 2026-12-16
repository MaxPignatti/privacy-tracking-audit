from __future__ import annotations

from backend.tracking_audit.collectors.network import _prefer_main_document_response


def test_main_document_response_selection_prefers_final_200_over_early_202() -> None:
    assert _prefer_main_document_response(current_status=None, next_status=202)
    assert _prefer_main_document_response(current_status=202, next_status=200)
    assert not _prefer_main_document_response(current_status=200, next_status=202)
