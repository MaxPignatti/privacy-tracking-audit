"""Legal module package."""

from legal.schema import (
    AnalysisResult,
    AttemptedUrlLogEntry,
    Coverage,
    DiscoveredDocument,
    DocumentQuality,
    DocumentType,
    Evidence,
    ExtractionStatus,
    Finding,
    Severity,
)
from legal.link_discovery import ScoredLink, discover_links
from legal.http_fetcher import FetchResponse, Fetcher, RequestsFetcher, StubFetcher
from legal.extraction import ExtractedDocument, extract_document, extraction_confidence
from legal.validation import ValidationResult, validate_legal_page
from legal.document_types import classify_document
from legal.analysis import analyze_legal
from legal.discovery import AcceptedPage, DiscoveryResult, run_discovery
from legal.rules import (
    CATEGORY_INDEX,
    CLAUDETTE_RULES,
    EXTENDED_RULES,
    GDPR_SIGNAL_RULES,
    POSITIVE_DISCLOSURE_RULES,
    Rule,
    apply_rules,
    category_meta,
)
from legal.fallback_sources import (
    FallbackURL,
    discover_fallback_urls,
    looks_legal_url,
    parse_robots_sitemaps,
    parse_sitemap_urls,
)
from legal.metadata import (
    DocumentMetadata,
    extract_jurisdiction,
    extract_metadata,
    extract_region,
)
from legal.fairness import (
    POSITIVE_DISCLOSURE_CATEGORIES,
    fairness_label,
    summarize_fairness,
)
from legal.url_candidates import CandidateURL, generate_candidates, normalize_origin

__all__ = [
    "AnalysisResult",
    "AttemptedUrlLogEntry",
    "Coverage",
    "DiscoveredDocument",
    "DocumentQuality",
    "DocumentType",
    "Evidence",
    "ExtractionStatus",
    "Finding",
    "Severity",
    "ScoredLink",
    "discover_links",
    "FetchResponse",
    "Fetcher",
    "RequestsFetcher",
    "StubFetcher",
    "ExtractedDocument",
    "extract_document",
    "extraction_confidence",
    "ValidationResult",
    "validate_legal_page",
    "classify_document",
    "AcceptedPage",
    "DiscoveryResult",
    "run_discovery",
    "analyze_legal",
    "Rule",
    "apply_rules",
    "CLAUDETTE_RULES",
    "EXTENDED_RULES",
    "GDPR_SIGNAL_RULES",
    "POSITIVE_DISCLOSURE_RULES",
    "CATEGORY_INDEX",
    "category_meta",
    "CandidateURL",
    "normalize_origin",
    "generate_candidates",
    "FallbackURL",
    "discover_fallback_urls",
    "looks_legal_url",
    "parse_robots_sitemaps",
    "parse_sitemap_urls",
    "DocumentMetadata",
    "extract_jurisdiction",
    "extract_metadata",
    "extract_region",
    "POSITIVE_DISCLOSURE_CATEGORIES",
    "fairness_label",
    "summarize_fairness",
]
