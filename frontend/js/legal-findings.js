/** Minimum confidence to show unverified regex hits as "potentially present". */
export const LEGAL_POTENTIAL_MIN_CONFIDENCE = 0.85;

/** @typedef {'confirmed' | 'potential' | 'hidden'} LegalFindingTier */

const CONFIRMED_DETECTORS = new Set(["verified", "llm"]);

/**
 * Confirmed = LLM or LLM-verified (`verified`, `llm`).
 * Potential = high-confidence regex only (pattern match, not AI-checked).
 *
 * @param {Record<string, unknown>} finding
 * @returns {LegalFindingTier}
 */
export function legalFindingTier(finding) {
  const confidence = Number(finding?.confidence ?? 0);
  const detector = String(finding?.detector ?? "regex").toLowerCase();

  if (CONFIRMED_DETECTORS.has(detector)) return "confirmed";

  if (detector === "regex" && confidence >= LEGAL_POTENTIAL_MIN_CONFIDENCE) {
    return "potential";
  }

  return "hidden";
}

/**
 * @param {Record<string, unknown>[]} findings
 */
export function splitLegalFindings(findings) {
  /** @type {Record<string, unknown>[]} */
  const confirmed = [];
  /** @type {Record<string, unknown>[]} */
  const potential = [];

  for (const f of findings ?? []) {
    const tier = legalFindingTier(f);
    if (tier === "confirmed") confirmed.push(f);
    else if (tier === "potential") potential.push(f);
  }

  return { confirmed, potential };
}

/**
 * @param {Record<string, unknown>} finding
 * @param {LegalFindingTier} tier
 */
export function detectorBadge(finding, tier) {
  if (tier === "confirmed") {
    const detector = String(finding.detector ?? "").toLowerCase();
    if (detector === "llm") {
      return { label: "Found by AI", className: "chip-ok" };
    }
    return { label: "Verified in policy", className: "chip-ok" };
  }
  return { label: "Pattern match · unverified", className: "chip-potential" };
}
