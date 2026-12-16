from legal.validation import validate_legal_page


def test_validate_legal_page_accepts_valid_content() -> None:
    text = (
        "Terms of Service. By using this service you agree to these terms. "
        "Governing law applies and limitation of liability is described. "
        "Last updated date is present. Privacy policy and data processing consent rights. "
        * 12
    )
    result = validate_legal_page(text, "Terms of Service")
    assert result.ok
    assert result.reason == "accepted"


def test_validate_legal_page_rejects_too_short() -> None:
    result = validate_legal_page("tiny page", "Terms")
    assert not result.ok
    assert result.reason == "too_short"


def test_reject_too_short_minimal_error_page() -> None:
    """Very short pages (e.g. localized error shells) must not pass as policies."""
    words = [f"w{i}" for i in range(28)]
    body = " ".join(words)
    result = validate_legal_page(body, "Accidenti!", url="https://example.com/legal/terms-of-use")
    assert not result.ok
    assert result.reason == "too_short"


def test_validate_legal_page_accepts_italian_policy_vocabulary() -> None:
    """Italian legal pages must not fail density solely because stems are not English."""
    segment = (
        "Termini e condizioni d'uso. Utilizzando il servizio accetti queste condizioni. "
        "Trattamento dei dati personali, diritti degli utenti, responsabilità e garanzie. "
        "Sospensione o risarcimento secondo il contratto e la legale informativa privacy. "
        "Regolamento sul consenso e obblighi di servizio. "
    )
    text = segment * 35
    result = validate_legal_page(text, "Termini e condizioni", url="https://example.com/it/termini")
    assert result.ok
    assert result.reason == "accepted"


def test_reject_low_density() -> None:
    """Generic long copy without legal vocabulary should fail the density floor."""
    segment = (
        "This album blends analog warmth with crisp percussion and layered synth pads. "
        "Each track builds tension through harmonic motion before resolving into a wide chorus. "
        "Listeners will notice subtle field recordings tucked beneath the rhythm section. "
    )
    text = segment * 20
    assert validate_legal_page(text, "New release").word_count >= 300
    result = validate_legal_page(text, "New release")
    assert not result.ok
    assert result.reason == "low_legal_density"


def test_accept_real_policy() -> None:
    """A realistic policy excerpt clears length and keyword-density gates."""
    segment = (
        "This privacy policy explains how we collect and use personal information about you. "
        "We describe our data processing purposes, your rights to access and rectify data, "
        "and how consent works when we rely on legitimate interests. "
        "We also cover cookies, service providers, international transfers, and liability limits "
        "under applicable governing law. "
        "You may terminate your use of the service and we explain retention of information. "
    )
    text = segment * 25
    result = validate_legal_page(text, "Privacy Policy")
    assert result.ok
    assert result.reason == "accepted"


def test_validate_legal_page_rejects_weak_or_error_signals() -> None:
    text = "404 not found. please sign in to continue."
    result = validate_legal_page(text, "Not Found")
    assert not result.ok
    assert result.reason in ("too_short", "weak_signals")


def test_validate_legal_page_accepts_short_cookie_settings_when_signals_present() -> None:
    core = (
        "Cookie policy: we use cookies and similar technologies to run the service, measure analytics, "
        "and show advertising from third parties. You can adjust consent and privacy settings; "
        "this policy explains your rights, our data processing, and liability disclaimers. "
        "We describe information collected, terms of storage, and how to terminate cookie consent. "
    )
    text = core * 18
    result = validate_legal_page(
        text,
        "Cookie Settings",
        url="https://www.instagram.com/privacy/cookie_settings/",
    )
    assert result.ok
    assert result.reason == "accepted"


def test_validate_legal_page_rejects_job_listing_paths() -> None:
    body = "Legal jobs and careers content " * 120
    result = validate_legal_page(
        body,
        "Legal jobs",
        url="https://example.com/jobs/legal-jobs-123",
    )
    assert not result.ok
    assert result.reason == "non_policy_path"


def test_reject_job_listing_long_body_without_jobs_path() -> None:
    """Long job-style copy without legal vocabulary must fail density, not only /jobs/ URLs."""
    segment = (
        "We are hiring a senior backend engineer to join our platform team in San Lazzaro di Savena. "
        "You will design APIs, improve reliability, and collaborate with product and design. "
        "Requirements include distributed systems experience and strong communication skills. "
    )
    text = segment * 60
    result = validate_legal_page(
        text,
        "Engineering roles",
        url="https://example.com/careers/backend-engineer",
    )
    assert not result.ok
    assert result.reason == "low_legal_density"


def test_validate_legal_page_rejects_instagram_profile_pages() -> None:
    text = "Profile shell text with almost no legal content."
    result = validate_legal_page(
        text,
        "policy (@policy) • Instagram photos and videos",
        url="https://www.instagram.com/policy/terms",
    )
    assert not result.ok
    assert result.reason == "profile_page"


def test_validate_legal_page_rejects_unavailable_template_pages() -> None:
    text = (
        "Page isn't available. Sorry, this page isn't available right now. "
        "Something went wrong while loading this content."
    )
    result = validate_legal_page(
        text,
        "Page isn't available • Example",
        url="https://example.com/terms",
    )
    assert not result.ok
    assert result.reason == "unavailable_page"
