const BAND_STYLES = {
  excellent: { label: "Excellent", class: "band-excellent" },
  good: { label: "Good", class: "band-good" },
  fair: { label: "Fair", class: "band-fair" },
  poor: { label: "Poor", class: "band-poor" },
  critical: { label: "Critical", class: "band-critical" },
};

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export function escapeHtml(value) {
  return String(value ?? "")
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;");
}

export function formatDate(iso) {
  if (!iso) return "—";
  try {
    return new Intl.DateTimeFormat(undefined, {
      dateStyle: "medium",
      timeStyle: "short",
    }).format(new Date(iso));
  } catch {
    return iso;
  }
}

export function formatDuration(ms) {
  if (ms == null) return "—";
  if (ms < 1000) return `${ms} ms`;
  return `${(ms / 1000).toFixed(1)} s`;
}

export function bandMeta(band) {
  const key = String(band ?? "").toLowerCase();
  return BAND_STYLES[key] ?? { label: band ?? "Unknown", class: "band-unknown" };
}

export function severityClass(severity) {
  const s = String(severity ?? "info").toLowerCase();
  return `severity-${s}`;
}

export function compareSeverity(a, b) {
  return (SEVERITY_ORDER[String(a).toLowerCase()] ?? 9) - (SEVERITY_ORDER[String(b).toLowerCase()] ?? 9);
}

export function scoreColor(score) {
  if (score >= 80) return "var(--score-high)";
  if (score >= 60) return "var(--score-mid)";
  if (score >= 40) return "var(--score-low)";
  return "var(--score-critical)";
}

export function alignmentStatusLabel(status) {
  const map = {
    aligned: "Aligned",
    potential_mismatch: "Potential mismatch",
    mismatch: "Mismatch",
    insufficient_policy: "Insufficient policy",
    insufficient_audit: "Insufficient audit",
  };
  return map[status] ?? status;
}

export function alignmentStatusClass(status) {
  if (status === "aligned") return "status-aligned";
  if (status === "potential_mismatch") return "status-potential";
  if (status === "mismatch") return "status-mismatch";
  return "status-neutral";
}

export function topicLabel(topic) {
  return String(topic ?? "")
    .replaceAll("_", " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

export function phaseLabel(phase) {
  return String(phase ?? "")
    .replaceAll("_", " ")
    .replace(/\b\w/g, (c) => c.toUpperCase());
}

export function uniqueDomains(requests) {
  const counts = new Map();
  for (const r of requests ?? []) {
    const d = r.domain;
    if (!d) continue;
    counts.set(d, (counts.get(d) ?? 0) + 1);
  }
  return [...counts.entries()].sort((a, b) => b[1] - a[1]);
}

export function countByPhase(items, key = "phase") {
  const out = {};
  for (const item of items ?? []) {
    const p = item[key] ?? "unknown";
    out[p] = (out[p] ?? 0) + 1;
  }
  return out;
}
