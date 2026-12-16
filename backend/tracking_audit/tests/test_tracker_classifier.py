from __future__ import annotations

from backend.tracking_audit.classifiers import TrackerClassifier
from backend.tracking_audit.models import TrackerCategory


def test_tracker_classifier_recognizes_known_categories() -> None:
    classifier = TrackerClassifier()

    assert (
        classifier.classify_domain("www.google-analytics.com").category
        == TrackerCategory.ANALYTICS
    )
    assert (
        classifier.classify_domain("connect.facebook.net").category
        == TrackerCategory.SOCIAL
    )
    assert (
        classifier.classify_domain("static.hotjar.com").category
        == TrackerCategory.SESSION_REPLAY
    )
    assert (
        classifier.classify_domain("cdn.jsdelivr.net").category
        == TrackerCategory.CDN
    )
    assert (
        classifier.classify_domain("www.googletagmanager.com").category
        == TrackerCategory.TAG_MANAGER
    )
    assert (
        classifier.classify_domain("ib.adnxs.com").category
        == TrackerCategory.ADVERTISING
    )
    assert (
        classifier.classify_domain("static.captcha-delivery.com").category
        == TrackerCategory.FRAUD_DETECTION
    )
    assert (
        classifier.classify_domain("rover.ebay.com").category
        == TrackerCategory.TRACKING
    )


def test_tracker_classifier_keeps_unknown_domain_descriptive() -> None:
    classification = TrackerClassifier().classify_domain("assets.example.test")

    assert classification.domain == "assets.example.test"
    assert classification.category is None
    assert classification.name is None
    assert classification.matched_rule is None
    assert classification.is_known_tracker is False
