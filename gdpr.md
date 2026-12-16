# Privacy Compliance Scoring Engine

## Objective

Evaluate a website's privacy compliance by comparing:

1. Actual technical behavior of the website
2. Privacy-related declarations contained in:
   - Privacy Policy
   - Cookie Policy
   - Consent Banner
   - Terms of Service (optional)

The system must identify discrepancies between declared and observed data processing practices and compute a Privacy Compliance Score.

---

# GDPR Principles To Evaluate

## 1. Transparency

Question:
Does the website clearly disclose what it actually does?

Checks:

- All observed trackers are disclosed
- All third-party services are disclosed
- Cookies are described correctly
- Purposes are explained
- Retention periods are declared
- Data sharing partners are listed

Risk Indicators:

- Undisclosed trackers
- Undisclosed third-party requests
- Generic or vague policy language
- Missing retention information

Weight: HIGH

GDPR References:
- Art. 5(1)(a)
- Art. 13
- Art. 14

---

## 2. Purpose Limitation

Question:
Are collected data used only for declared purposes?

Checks:

Observed Purpose → Declared Purpose mapping

Examples:

Observed:
- Google Analytics
- Meta Pixel
- Hotjar
- Fingerprinting scripts

Declared:
- Analytics
- Marketing
- Security
- Personalization

Flag when:

- Tracking purpose not declared
- Additional processing purposes inferred from scripts

Weight: HIGH

GDPR References:
- Art. 5(1)(b)

---

## 3. Data Minimization

Question:
Is the website collecting more data than necessary?

Checks:

- Number of trackers
- Number of cookies
- Presence of fingerprinting
- Collection of excessive identifiers
- Multiple analytics systems

Examples:

Low Risk:
- Essential cookies only

High Risk:
- Analytics + marketing + session replay + fingerprinting

Weight: HIGH

GDPR References:
- Art. 5(1)(c)

---

## 4. Lawfulness of Processing

Question:
Is there a valid legal basis for observed processing?

Checks:

Observed processing category:

- Necessary cookies
- Analytics
- Advertising
- Profiling
- Personalization

Compare against:

- Consent requirement
- Legitimate interest claims
- Contractual necessity

Flags:

- Marketing cookies before consent
- Analytics before consent
- Consent banner bypass

Weight: CRITICAL

GDPR References:
- Art. 6
- Art. 7

---

## 5. Profiling Detection

Question:
Is the site performing profiling or behavioral analysis?

Detect:

- Meta Pixel
- Google Ads
- Remarketing tags
- Session replay tools
- Customer Data Platforms (CDPs)
- Behavioral analytics tools

Evaluate:

- Is profiling declared?
- Is profiling explained?
- Is user informed of consequences?

Weight: CRITICAL

GDPR References:
- Art. 4(4)
- Art. 22

---

## 6. Automated Decision Making Risk

Question:
Could collected data support automated decisions?

Indicators:

- Credit scoring services
- Fraud scoring
- Recommendation engines
- Personalized pricing
- Behavioral segmentation

Evaluate:

- Disclosure present?
- Logic explained?
- User rights described?

Weight: HIGH

GDPR References:
- Art. 22

---

## 7. Third-Party Data Sharing

Question:
Who receives user data?

Detect:

- Analytics providers
- Advertising networks
- Social media integrations
- CDN providers
- Embedded content

Compare against policy declarations.

Flags:

- Undisclosed recipients
- Undisclosed data transfers

Weight: HIGH

GDPR References:
- Art. 13
- Art. 14

---

## 8. International Data Transfers

Question:
Are personal data transferred outside the EU?

Detect:

- US-based services
- Third-country endpoints

Evaluate:

- Mention of international transfers
- Adequacy mechanisms
- SCC references

Weight: MEDIUM-HIGH

GDPR References:
- Chapter V GDPR

---

## 9. Consent Quality

Question:
Is consent valid?

Checks:

- Consent collected before tracking
- Reject button available
- Granular consent
- Equal prominence of Accept/Reject
- Consent revocation mechanism

Risk Indicators:

- Dark patterns
- Pre-selected options
- Forced consent

Weight: CRITICAL

GDPR References:
- Art. 7

---

## 10. User Rights Coverage

Question:
Does the policy explain user rights?

Required Rights:

- Access
- Rectification
- Erasure
- Restriction
- Portability
- Objection
- Withdraw consent

Weight: MEDIUM

GDPR References:
- Art. 15-21

---

# AI/Profiling Risk Layer

Inspired by GDPR + AI risk analysis.

## Profiling Risk Score

Detect technologies associated with:

- Behavioral advertising
- Audience segmentation
- Retargeting
- Customer profiling

Output:

LOW
MEDIUM
HIGH
VERY_HIGH

---

## Manipulation Risk Score

Indicators:

- Retargeting pixels
- Personalized persuasion mechanisms
- Behavioral tracking across pages
- Extensive user profiling

Based on concepts:

- Influence
- Manipulation
- Surveillance capitalism

From course material.

Output:

0-100

---

## Surveillance Score

Measure:

- Number of trackers
- Number of third parties
- Fingerprinting
- Session replay
- Persistent identifiers

Output:

0-100

Interpretation:

0-20   Minimal tracking
20-40  Moderate tracking
40-60  Extensive tracking
60-80  Aggressive tracking
80-100 Surveillance-oriented architecture

---

# Technical Analysis Module

Collect:

## Cookies

For each cookie:

- Name
- Domain
- Category
- Expiration
- First/Third Party

---

## Scripts

For each script:

- URL
- Vendor
- Purpose
- Privacy risk

Examples:

- Google Analytics
- Google Tag Manager
- Meta Pixel
- TikTok Pixel
- Hotjar
- FullStory
- Hubspot

---

## Network Requests

Capture:

- Endpoints
- Countries
- Third parties

---

## Browser Storage

Inspect:

- localStorage
- sessionStorage
- IndexedDB

---

# Policy Analysis Module

Extract from policy:

## Declared Data Categories

- Contact data
- Device data
- Location
- Behavioral data
- Marketing data

---

## Declared Purposes

- Analytics
- Marketing
- Security
- Personalization
- Legal obligations

---

## Declared Third Parties

List all recipients.

---

## Declared Rights

List GDPR rights.

---

# Compliance Matching Engine

For every detected activity:

Observed Activity
↔
Declared Activity

Status:

- MATCH
- PARTIAL_MATCH
- NOT_DECLARED
- CONTRADICTS_POLICY

Examples:

Meta Pixel detected
Policy mentions advertising cookies
→ MATCH

Hotjar detected
No mention in policy
→ NOT_DECLARED

Policy says "no third-party tracking"
Meta Pixel detected
→ CONTRADICTS_POLICY

---

# Final Privacy Score

Privacy Score =

40% Transparency
20% Consent Compliance
15% Data Minimization
10% Profiling Risk
10% Third-Party Sharing
5% User Rights

Output:

90-100 Excellent
75-89 Good
60-74 Moderate Risk
40-59 High Risk
0-39 Critical Risk

Also generate:

- Compliance Findings
- GDPR Articles Potentially Impacted
- Technical Evidence
- Recommended Fixes