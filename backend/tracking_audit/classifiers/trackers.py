from __future__ import annotations

from dataclasses import dataclass

from backend.tracking_audit.models import TrackerCategory, TrackerClassification
from backend.tracking_audit.utils import normalize_hostname


@dataclass(frozen=True)
class TrackerRule:
    domain_suffix: str
    category: TrackerCategory
    name: str


TRACKER_RULES: tuple[TrackerRule, ...] = (
    TrackerRule("google-analytics.com", TrackerCategory.ANALYTICS, "Google Analytics"),
    TrackerRule("analytics.google.com", TrackerCategory.ANALYTICS, "Google Analytics"),
    TrackerRule("googletagmanager.com", TrackerCategory.TAG_MANAGER, "Google Tag Manager"),
    TrackerRule("gtm.js", TrackerCategory.TAG_MANAGER, "Google Tag Manager"),
    TrackerRule("doubleclick.net", TrackerCategory.ADVERTISING, "Google DoubleClick"),
    TrackerRule("googleadservices.com", TrackerCategory.ADVERTISING, "Google Ads"),
    TrackerRule("googlesyndication.com", TrackerCategory.ADVERTISING, "Google Ads"),
    TrackerRule("amazon-adsystem.com", TrackerCategory.ADVERTISING, "Amazon Ads"),
    TrackerRule("aaxads.com", TrackerCategory.ADVERTISING, "Amazon Ads"),
    TrackerRule("facebook.com", TrackerCategory.SOCIAL, "Meta"),
    TrackerRule("facebook.net", TrackerCategory.SOCIAL, "Meta Pixel"),
    TrackerRule("linkedin.com", TrackerCategory.SOCIAL, "LinkedIn"),
    TrackerRule("ads.linkedin.com", TrackerCategory.ADVERTISING, "LinkedIn Ads"),
    TrackerRule("twitter.com", TrackerCategory.SOCIAL, "X/Twitter"),
    TrackerRule("x.com", TrackerCategory.SOCIAL, "X/Twitter"),
    TrackerRule("tiktok.com", TrackerCategory.SOCIAL, "TikTok"),
    TrackerRule("hotjar.com", TrackerCategory.SESSION_REPLAY, "Hotjar"),
    TrackerRule("hotjar.io", TrackerCategory.SESSION_REPLAY, "Hotjar"),
    TrackerRule("fullstory.com", TrackerCategory.SESSION_REPLAY, "FullStory"),
    TrackerRule("clarity.ms", TrackerCategory.SESSION_REPLAY, "Microsoft Clarity"),
    TrackerRule("smartlook.com", TrackerCategory.SESSION_REPLAY, "Smartlook"),
    TrackerRule("logrocket.com", TrackerCategory.SESSION_REPLAY, "LogRocket"),
    TrackerRule("segment.io", TrackerCategory.ANALYTICS, "Segment"),
    TrackerRule("segment.com", TrackerCategory.ANALYTICS, "Segment"),
    TrackerRule("mixpanel.com", TrackerCategory.ANALYTICS, "Mixpanel"),
    TrackerRule("amplitude.com", TrackerCategory.ANALYTICS, "Amplitude"),
    TrackerRule("matomo.cloud", TrackerCategory.ANALYTICS, "Matomo"),
    TrackerRule("plausible.io", TrackerCategory.ANALYTICS, "Plausible"),
    TrackerRule("scorecardresearch.com", TrackerCategory.ANALYTICS, "Comscore"),
    TrackerRule("demdex.net", TrackerCategory.TRACKING, "Adobe Audience Manager"),
    TrackerRule("everesttech.net", TrackerCategory.TRACKING, "Adobe Advertising"),
    TrackerRule("adnxs.com", TrackerCategory.ADVERTISING, "AppNexus"),
    TrackerRule("adsrvr.org", TrackerCategory.ADVERTISING, "The Trade Desk"),
    TrackerRule("bidswitch.net", TrackerCategory.ADVERTISING, "BidSwitch"),
    TrackerRule("casalemedia.com", TrackerCategory.ADVERTISING, "Index Exchange"),
    TrackerRule("criteo.com", TrackerCategory.ADVERTISING, "Criteo"),
    TrackerRule("criteo.net", TrackerCategory.ADVERTISING, "Criteo"),
    TrackerRule("contextweb.com", TrackerCategory.ADVERTISING, "PulsePoint"),
    TrackerRule("gumgum.com", TrackerCategory.ADVERTISING, "GumGum"),
    TrackerRule("id5-sync.com", TrackerCategory.ADVERTISING, "ID5"),
    TrackerRule("lijit.com", TrackerCategory.ADVERTISING, "Sovrn"),
    TrackerRule("media.net", TrackerCategory.ADVERTISING, "Media.net"),
    TrackerRule("openx.net", TrackerCategory.ADVERTISING, "OpenX"),
    TrackerRule("pubmatic.com", TrackerCategory.ADVERTISING, "PubMatic"),
    TrackerRule("rubiconproject.com", TrackerCategory.ADVERTISING, "Magnite"),
    TrackerRule("sharethrough.com", TrackerCategory.ADVERTISING, "Sharethrough"),
    TrackerRule("smartadserver.com", TrackerCategory.ADVERTISING, "Equativ"),
    TrackerRule("taboola.com", TrackerCategory.ADVERTISING, "Taboola"),
    TrackerRule("outbrain.com", TrackerCategory.ADVERTISING, "Outbrain"),
    TrackerRule("yieldmo.com", TrackerCategory.ADVERTISING, "Yieldmo"),
    TrackerRule("zeotap.com", TrackerCategory.ADVERTISING, "Zeotap"),
    TrackerRule("360yield.com", TrackerCategory.ADVERTISING, "Improve Digital"),
    TrackerRule("newrelic.com", TrackerCategory.TRACKING, "New Relic Browser"),
    TrackerRule("nr-data.net", TrackerCategory.TRACKING, "New Relic Browser"),
    TrackerRule("captcha-delivery.com", TrackerCategory.FRAUD_DETECTION, "DataDome Challenge"),
    TrackerRule("datadome.co", TrackerCategory.FRAUD_DETECTION, "DataDome"),
    TrackerRule("cloudflare.com", TrackerCategory.CDN, "Cloudflare"),
    TrackerRule("cloudflareinsights.com", TrackerCategory.ANALYTICS, "Cloudflare Web Analytics"),
    TrackerRule("jsdelivr.net", TrackerCategory.CDN, "jsDelivr"),
    TrackerRule("unpkg.com", TrackerCategory.CDN, "unpkg"),
    TrackerRule("akamaihd.net", TrackerCategory.CDN, "Akamai"),
    TrackerRule("hcaptcha.com", TrackerCategory.FRAUD_DETECTION, "hCaptcha"),
    TrackerRule("recaptcha.net", TrackerCategory.FRAUD_DETECTION, "reCAPTCHA"),
    TrackerRule("arkoselabs.com", TrackerCategory.FRAUD_DETECTION, "Arkose Labs"),
    TrackerRule("rover.ebay.com", TrackerCategory.TRACKING, "eBay Rover"),
    TrackerRule("sherlock-events-sampler.ebay.com", TrackerCategory.ANALYTICS, "eBay Sherlock Events"),
    TrackerRule("backstory.ebay.it", TrackerCategory.ANALYTICS, "eBay Backstory"),
    TrackerRule("devicebind.ebay.it", TrackerCategory.FRAUD_DETECTION, "eBay DeviceBind"),
    TrackerRule("sink.gw.booking.com", TrackerCategory.ANALYTICS, "Booking Event Sink"),
    TrackerRule("fls-na.amazon.com", TrackerCategory.ANALYTICS, "Amazon FLS"),
)


class TrackerClassifier:
    def __init__(self, rules: tuple[TrackerRule, ...] = TRACKER_RULES) -> None:
        self.rules = rules

    def classify_domain(self, domain: str) -> TrackerClassification:
        normalized = normalize_hostname(domain)
        for rule in self.rules:
            suffix = normalize_hostname(rule.domain_suffix)
            if normalized == suffix or normalized.endswith(f".{suffix}"):
                return TrackerClassification(
                    domain=normalized,
                    category=rule.category,
                    name=rule.name,
                    matched_rule=rule.domain_suffix,
                    is_known_tracker=True,
                )
        return TrackerClassification(domain=normalized)

    def classify_domains(self, domains: list[str] | set[str] | tuple[str, ...]) -> list[TrackerClassification]:
        unique_domains = sorted({normalize_hostname(domain) for domain in domains if domain})
        return [self.classify_domain(domain) for domain in unique_domains]
