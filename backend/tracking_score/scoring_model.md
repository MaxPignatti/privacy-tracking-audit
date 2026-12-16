# Tracking Score Model

`tracking_score.v2` converts a `tracking_audit.v4` report into a privacy score from
`0` to `100`. The model is deterministic and rule-based.

## Formula

```text
raw_score = round(100 - sum(component.penalty))
privacy_score = apply_reliability_caps(raw_score)
```

The score is clamped to the `0-100` range. Higher is better.
Reliability caps are applied conservatively when the audit likely observed a
challenge/interstitial instead of the real page, or when a CMP is clearly present
but accept/reject behavior could not be exercised.

## Bands

| Score range | Band |
| --- | --- |
| 90-100 | `excellent` |
| 75-89 | `good` |
| 60-74 | `fair` |
| 40-59 | `poor` |
| 0-39 | `critical` |

## Components

| Component | Max penalty | Main signals |
| --- | ---: | --- |
| Consent & phase behavior | 25 | pre-consent known trackers, post-reject added trackers, post-reject non-consent cookies, CMP present but not exercised |
| Third-party/tracker exposure | 20 | known tracker domains, sensitive tracker categories, telemetry-like collection endpoints |
| Identifiability & data leakage | 20 | trusted PII patterns with source-aware weights, high/medium fingerprinting APIs, session replay, sensitive permissions |
| Storage/cookie practices | 15 | third-party cookies, persistent third-party cookies, weak cookie attributes |
| Security/privacy safeguards | 10 | missing CSP/referrer-policy on reachable pages, weak CSP directives, permissive referrer policy |
| Background/script behavior | 10 | third-party/background mechanisms, risky script patterns (`eval`, `Function`, `document.write`) |

The component caps are part of the public scoring contract. Individual finding penalties
are applied until the component cap is reached.

The component breakdown represents the raw technical penalties. The final `privacy_score`
may still be lower than `100 - sum(component.penalty)` because reliability caps are
applied after the component penalties have been computed.

The scorer intentionally filters common browser/runtime noise before applying penalties:
standard browser headers such as `User-Agent`, generic third-party/CDN surface, storage
usage by itself, first-party `sendBeacon`, and low-signal fingerprinting properties are
not treated as scored findings. Security/session headers such as CSRF or session IDs are
weighted more conservatively than query-string tokens or direct identifiers. Repeated
fingerprint/background/permission events are read through their compact `count` values.

## Confidence

Confidence is separate from the privacy score. It estimates whether the input report is
complete enough to support the score.

The confidence starts at `1.0` and is reduced for:

- missing consent phases
- failed automated accept/reject interactions, excluding explicit `not_found` no-banner results
- CMP signals present while automated accept/reject interactions were `not_found`
- no network requests
- unavailable security headers
- non-blocking tracking audit errors
- main-document status codes that suggest a challenge/WAF or blocked view
- strong challenge/captcha indicators in URLs, network domains, or thin blocked observations

Single-phase scans do not receive an automatic score penalty. They reduce confidence
because accept/reject behavior cannot be observed.

Low confidence does not automatically reduce the score in every case. The scorer instead
applies targeted score caps for situations where the observed page is likely not a faithful
representation of the site's normal tracking behavior.

## Limits

The model does not know the site's purpose, legal basis, user notices, contractual roles,
or jurisdiction-specific exceptions. It should be treated as a technical risk and review
prioritization layer over the tracking audit output, not as a legal assessment.
