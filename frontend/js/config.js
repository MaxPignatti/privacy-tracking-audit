/** @typedef {{ label: string, title?: string, description?: string }} SiteEntry */

/** @type {string} Remote scan API origin, or "" for same-origin (dev_server.py). */
let apiBase = "";

export function getApiBase() {
  return apiBase;
}

export function setApiBase(url) {
  apiBase = (url || "").replace(/\/+$/, "");
}

/** Load /api-config.json (written at Vercel build from SCAN_API_URL). */
export async function loadRuntimeConfig() {
  try {
    const res = await fetch("/api-config.json", { cache: "no-cache" });
    if (!res.ok) return;
    const data = await res.json();
    setApiBase(data.apiBase || "");
  } catch {
    /* static default — same origin or no scan API */
  }
}

/** Root-relative so fetches work from any URL path on static hosts. */
export const DATA_ROOT = "/data";
/** Files written by scripts/generate_site_outputs.sh per site label. */
export const OUTPUT_FILES = {
  runMeta: "run_meta.json",
  legalCompact: "legal_compact.json",
  legalFull: "legal_full.json",
  trackingAudit: "tracking_audit.json",
  trackingScore: "tracking_score.json",
  policyScore: "policy_compliance_score.json",
};

export const MANIFEST_URL = "/sites.json";
