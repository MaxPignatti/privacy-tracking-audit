# Privacy & Tracking Audit Engine — Project Specification

Note: this document is the original design specification for the module. The current
runtime contract for the implemented scanner is the compact `tracking_audit.v4` output
documented in `backend/tracking_audit/README.md`. Some implementation details were
intentionally reduced or normalized in the shipped JSON schema.

## Project objective

Create a Python module that can be integrated into the application backend and, given a URL, runs an automated browser session through Playwright and produces structured output containing all technical signals related to tracking, user identification, and data collection present on the site.

The system must simulate a normal user visit and collect all technical information emitted by the page and by the loaded scripts.

This component must NOT:

* assign scores
* generate privacy scores
* determine GDPR compliance
* perform final qualitative assessments

The module must exclusively:

* scan
* collect data
* normalize output
* classify technical events

Qualitative analysis, score calculation, and comparison with the privacy policy will be handled by another separate module that will consume the output produced by this scanner.

This project must therefore be designed as an independent and reusable “data collection engine”.

---

# Module responsibilities

The module must:

* visit a website through browser automation
* monitor browser and network activity
* detect tracking techniques
* intercept the use of fingerprinting APIs
* collect cookies and browser storage
* classify third-party domains
* produce a structured JSON report

The module must NOT:

* decide whether a site is compliant
* assign risk levels
* calculate severity
* produce judgments
* compare behavior and privacy policy
* implement a policy engine

---

# General architecture

The project must be implemented as a submodule inside the backend folder.

Recommended structure:

```text id="c2k6nr"
backend/
└── tracking_audit/
    ├── scanner.py
    ├── orchestrator.py
    ├── models/
    ├── collectors/
    ├── detectors/
    ├── classifiers/
    ├── playwright/
    ├── reports/
    ├── utils/
    └── tests/
```

The architecture must be divided into independent components:

* collectors → raw data collection
* detectors → technical pattern detection
* classifiers → tracker/domain categorization
* reports → output serialization
* playwright → browser management and JS hooks
* orchestrator → scan coordination

The design must be easily extensible.

---

# Execution flow

The engine must perform the following phases:

1. Start Playwright browser
2. Inject JavaScript hooks before page load
3. Navigate to the target site
4. Collection:

   * cookies
   * localStorage
   * sessionStorage
   * IndexedDB
   * CacheStorage
   * network requests
   * loaded scripts
   * browser APIs used
5. Technical tracker classification
6. Structured JSON output generation

The system must not interpret the legal meaning of the results.

---

# Browser Automation

Use Playwright Python.

Support:

* Chromium

The browser must:

* intercept all requests
* intercept responses
* monitor storage changes
* intercept sensitive browser APIs
* allow initial JavaScript hooks

Use `page.add_init_script()` to install hooks before the page loads.

---

# Cookie Collection

Implement a dedicated cookie collector.

Collect:

* name
* value
* domain
* path
* expiration
* secure
* httpOnly
* sameSite

Classify each cookie as:

* first-party
* third-party
* session
* persistent

Do NOT assign risk levels.

The system must simply report:

* which cookies were created
* when they were created
* in which scan phase

---

# Browser Storage Collection

Monitor:

* localStorage
* sessionStorage
* IndexedDB
* CacheStorage

Collect:

* keys
* values
* created databases
* object stores
* registered caches

The module must limit itself to collecting and normalizing data.

---

# Network Monitoring

Intercept all network requests.

For each request, collect:

* URL
* domain
* HTTP method
* query params
* request headers
* response headers
* content type
* initiator
* timestamp

Classify third-party domains using an internal category database.

Possible categories:

* analytics
* advertising
* social
* session replay
* CDN
* tag manager
* tracking
* fraud detection

Classification must be purely descriptive and not qualitative.

---

# Fingerprinting Detection

Implement JavaScript hooks to detect the use of APIs commonly associated with fingerprinting.

Use monkeypatching through `page.add_init_script()`.

Monitor:

## Canvas APIs

* toDataURL
* getImageData

## WebGL APIs

* getParameter

## Audio APIs

* AudioContext
* OfflineAudioContext

## Hardware APIs

* hardwareConcurrency
* deviceMemory
* platform
* userAgentData

## Screen APIs

* width
* height
* colorDepth
* timezone

## WebRTC

* RTCPeerConnection

The system must record:

* which API was used
* when
* by which script
* any relevant parameters

The module must not decide whether the behavior is “malicious” or “non-compliant”.

---

# Consent Banner Interaction

The system must support multi-phase scans:

## Required phases

1. pre-consent
2. post-accept
3. post-reject

The engine must:

* attempt to identify cookie banners
* automatically interact with buttons
* record differences in the loaded trackers

Support:

* OneTrust
* Cookiebot
* IAB TCF CMP
* common custom banners

The module must simply report:

* what changes between phases
* which cookies/trackers appear
* which requests are made

It must not assess the correctness of the behavior.

---

# Session Replay Detection

Detect session replay technologies through:

* known domains
* script signatures
* network patterns

Technologies to identify:

* Hotjar
* FullStory
* Microsoft Clarity
* Smartlook
* LogRocket

The result must be purely descriptive.

---

# Script Analysis

Analyze:

* inline scripts
* external scripts
* dynamic scripts

Collect:

* script URL
* optional hash
* presence of eval()
* obfuscation patterns

The system must report technical data without making judgments.

---

# Beacon & Background Tracking

Monitor:

* navigator.sendBeacon
* fetch keepalive
* hidden iframes
* tracking pixels

Record:

* endpoint
* payload size
* timestamp

---

# Permissions Monitoring

Detect requests for:

* geolocation
* notifications
* camera
* microphone
* clipboard
* sensors

Record:

* permission type
* request time
* browser state

---

# PII Leakage Detection

Analyze requests and payloads to identify possible personal data.

Patterns to look for:

* email
* phone number
* session token
* auth token
* persistent UUIDs
* user identifiers

The module must only report detected patterns without classifying severity or compliance.

---

# Security & Privacy Headers

Collect and serialize:

* Content-Security-Policy
* Referrer-Policy
* Permissions-Policy
* X-Frame-Options

Do not assign qualitative assessments.

---

# Final output

The system must generate structured JSON output that is easy for other modules to consume.

The output must be:

* consistent
* serializable
* typed
* easily extensible

---

# Testing

Implement essential tests for the core components.

## Cookie collector

Verify parsing and first/third-party classification.

## Tracker classifier

Verify recognition of known domains.

## Fingerprinting hooks

Verify interception of browser APIs.

## Consent flow

Verify differences between:

* pre-consent
* accept
* reject

---
