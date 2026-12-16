from __future__ import annotations

from typing import Any

from backend.tracking_audit.models import ConsentInteraction, ScanPhase
from backend.tracking_audit.utils import utc_now_iso


CONSENT_SELECTORS: dict[str, list[tuple[str, str]]] = {
    "accept": [
        ("OneTrust", "#onetrust-accept-btn-handler"),
        ("OneTrust", "[id*='onetrust-accept' i]"),
        ("OneTrust", "[class*='onetrust-accept' i]"),
        ("Cookiebot", "#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowAll"),
        ("Cookiebot", "#CybotCookiebotDialogBodyLevelButtonLevelOptinAllowallSelection"),
        ("Cookiebot", "[id*='CybotCookiebotDialogBodyLevelButtonLevelOptin' i]"),
        ("IAB TCF", "[id*='accept'][id*='cookie' i]"),
        ("IAB TCF", "[aria-label*='accept' i]"),
        ("IAB TCF", "[data-testid*='accept' i]"),
        ("Custom", "button:has-text('Accept')"),
        ("Custom", "button:has-text('Accept all')"),
        ("Custom", "button:has-text('Accetta')"),
        ("Custom", "button:has-text('Accetta tutto')"),
        ("Custom", "button:has-text('Accetta tutti')"),
        ("Custom", "button:has-text('Allow all')"),
        ("Custom", "button:has-text('Consenti')"),
        ("Custom", "button:has-text('Consenti tutti')"),
        ("Custom", "button:has-text('I agree')"),
        ("Custom", "button:has-text('Agree')"),
    ],
    "reject": [
        ("OneTrust", "#onetrust-reject-all-handler"),
        ("OneTrust", "[id*='onetrust-reject' i]"),
        ("OneTrust", "[class*='onetrust-reject' i]"),
        ("Cookiebot", "#CybotCookiebotDialogBodyButtonDecline"),
        ("Cookiebot", "[id*='CybotCookiebotDialogBodyButtonDecline' i]"),
        ("IAB TCF", "[id*='reject'][id*='cookie' i]"),
        ("IAB TCF", "[aria-label*='reject' i]"),
        ("IAB TCF", "[data-testid*='reject' i]"),
        ("Custom", "button:has-text('Reject')"),
        ("Custom", "button:has-text('Reject all')"),
        ("Custom", "button:has-text('Rifiuta')"),
        ("Custom", "button:has-text('Rifiuta tutto')"),
        ("Custom", "button:has-text('Rifiuta tutti')"),
        ("Custom", "button:has-text('Decline')"),
        ("Custom", "button:has-text('Deny')"),
        ("Custom", "button:has-text('Necessary only')"),
        ("Custom", "button:has-text('Only necessary')"),
        ("Custom", "button:has-text('Solo necessari')"),
        ("Custom", "button:has-text('Solo essenziali')"),
        ("Custom", "button:has-text('Continua senza accettare')"),
        ("Custom", "button:has-text('Continue without accepting')"),
    ],
}


class ConsentInteractor:
    async def interact(
        self,
        page: Any,
        *,
        action: str,
        phase: ScanPhase,
    ) -> ConsentInteraction:
        last_error: str | None = None
        for scope_name, scope in _interaction_scopes(page):
            for provider, selector in CONSENT_SELECTORS.get(action, []):
                try:
                    locator = scope.locator(selector).first
                    if await locator.count() == 0:
                        continue
                    if not await locator.is_visible():
                        continue
                    button_text = await locator.inner_text(timeout=1_000)
                    await locator.click(timeout=2_000)
                    resolved_selector = selector if scope_name == "page" else f"{scope_name}:{selector}"
                    return ConsentInteraction(
                        provider=provider,
                        action=action,
                        success=True,
                        status="success",
                        selector=resolved_selector,
                        button_text=button_text.strip() or None,
                        timestamp=utc_now_iso(),
                        phase=phase,
                    )
                except Exception as exc:
                    last_error = str(exc)
                    continue

        fallback = await _click_by_text(page, action)
        status = str(fallback.get("status") or "")
        if not status:
            status = "success" if fallback.get("success") else "not_found"
        if status == "not_found" and last_error:
            status = "failed"
        return ConsentInteraction(
            provider=fallback.get("provider"),
            action=action,
            success=bool(fallback.get("success")),
            status=status,
            selector=fallback.get("selector"),
            button_text=fallback.get("button_text"),
            timestamp=utc_now_iso(),
            error=fallback.get("error") or last_error,
            phase=phase,
        )


async def _click_by_text(page: Any, action: str) -> dict[str, Any]:
    words = {
        "accept": [
            "accept",
            "accept all",
            "accetta",
            "accetta tutto",
            "accetta tutti",
            "allow all",
            "agree",
            "consent",
            "consenti",
            "consenti tutti",
        ],
        "reject": [
            "reject",
            "reject all",
            "rifiuta",
            "rifiuta tutto",
            "rifiuta tutti",
            "decline",
            "deny",
            "necessary",
            "only necessary",
            "solo necessari",
            "solo essenziali",
            "continua senza accettare",
            "continue without accepting",
        ],
    }[action]
    last_error: str | None = None
    for scope_name, scope in _interaction_scopes(page):
        try:
            result = await scope.evaluate(
                """
                (words) => {
                  function visible(element) {
                    const style = window.getComputedStyle(element);
                    const rect = element.getBoundingClientRect();
                    return style.display !== "none" &&
                      style.visibility !== "hidden" &&
                      rect.width > 0 &&
                      rect.height > 0;
                  }
                  const elements = Array.from(document.querySelectorAll("button, [role='button'], input[type='button'], input[type='submit'], a"));
                  for (const element of elements) {
                    const text = (element.innerText || element.value || element.getAttribute("aria-label") || "").trim();
                    const lower = text.toLowerCase();
                    if (visible(element) && words.some((word) => lower.includes(word))) {
                      element.click();
                      return {
                        success: true,
                        provider: "Custom",
                        selector: element.tagName.toLowerCase(),
                        button_text: text
                      };
                    }
                  }
                  return { success: false, status: "not_found", error: "no matching consent control found" };
                }
                """,
                words,
            )
        except Exception as exc:
            last_error = str(exc)
            continue
        if result.get("success"):
            if scope_name != "page":
                result["selector"] = f"{scope_name}:{result.get('selector') or 'element'}"
            return result
    return {
        "success": False,
        "status": "not_found",
        "error": last_error or "no matching consent control found",
    }


def _interaction_scopes(page: Any) -> list[tuple[str, Any]]:
    scopes: list[tuple[str, Any]] = [("page", page)]
    try:
        frames = list(page.frames)
    except Exception:
        return scopes
    main_frame = getattr(page, "main_frame", None)
    for index, frame in enumerate(frames):
        if frame is main_frame:
            continue
        scopes.append((f"frame[{index}]", frame))
    return scopes
