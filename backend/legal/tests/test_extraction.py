from legal.extraction import extract_document


def test_extract_document_title_and_paragraphs() -> None:
    html = """
    <html>
      <head><title>Terms of Service</title></head>
      <body>
        <h1>Terms</h1>
        <p>By using this service you agree to these terms.</p>
        <p>We may update terms and notify users.</p>
      </body>
    </html>
    """
    out = extract_document(html, url="https://example.com/terms")
    assert out.title == "Terms of Service"
    assert len(out.paragraphs) >= 2
    assert out.word_count > 5


def test_extract_document_no_xml_parsed_as_html_warning() -> None:
    """G2: typical HTML parsing must not emit ``XMLParsedAsHTMLWarning`` (filtered in extraction)."""
    import warnings

    html = "<!DOCTYPE html><html><body>" + ("<p>Terms of service and privacy policy text.</p>\n" * 80) + "</body></html>"
    with warnings.catch_warnings(record=True) as recorded:
        warnings.simplefilter("always")
        extract_document(html)
    assert not any(type(w.message).__name__ == "XMLParsedAsHTMLWarning" for w in recorded)


def test_extract_document_handles_short_or_empty() -> None:
    html = "<html><body></body></html>"
    out = extract_document(html)
    assert isinstance(out.paragraphs, tuple)
    assert out.word_count >= 0
