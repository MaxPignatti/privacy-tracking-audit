"""Tests for section-aware extraction metadata."""

from legal.extraction import extract_document


def test_extract_document_preserves_section_labels_when_dom_rich() -> None:
    html = """
    <html><head><title>Demo Policy</title></head>
    <body>
      <main>
        <h2>Payments</h2>
        <p>By paying you agree to governing law and limitation of liability.</p>
        <h2>Termination</h2>
        <p>We may terminate your account at any time for any reason or no reason.</p>
      </main>
    </body></html>
    """
    out = extract_document(html, url="https://example.com/terms")
    assert len(out.paragraphs) >= 2
    assert any(s and "Payments" in s for s in out.section_labels if s)
    assert len(out.paragraph_spans) == len(out.paragraphs)
    for lo, hi in out.paragraph_spans:
        assert lo < hi


def test_paragraph_spans_align_with_joined_text() -> None:
    html = """
    <html><body><main>
      <p>Alpha paragraph with enough words for validation heuristics.</p>
      <p>Beta paragraph with governing law and limitation of liability terms.</p>
    </main></body></html>
    """
    out = extract_document(html)
    joined = "\n\n".join(out.paragraphs)
    for i, (lo, hi) in enumerate(out.paragraph_spans):
        chunk = joined[lo:hi]
        assert out.paragraphs[i] == chunk
