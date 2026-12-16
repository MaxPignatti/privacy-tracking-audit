import {
  detectorBadge,
  LEGAL_POTENTIAL_MIN_CONFIDENCE,
  splitLegalFindings,
} from "./legal-findings.js";
import {
  alignmentStatusClass,
  alignmentStatusLabel,
  bandMeta,
  compareSeverity,
  escapeHtml,
  formatDate,
  formatDuration,
  phaseLabel,
  scoreColor,
  severityClass,
  topicLabel,
  uniqueDomains,
} from "./utils.js";

export function scoreRing(score, { label, sublabel, size = 120 } = {}) {
  const value = Math.max(0, Math.min(100, Number(score) || 0));
  const stroke = 8;
  const center = size / 2;
  const r = center - stroke / 2 - 2;
  const c = 2 * Math.PI * r;
  const offset = c - (value / 100) * c;
  const color = scoreColor(value);
  const band = bandMeta(sublabel);

  return `
    <div class="score-ring" style="--ring-size:${size}px;--ring-color:${color}">
      <svg viewBox="0 0 ${size} ${size}" width="${size}" height="${size}" aria-hidden="true">
        <circle class="ring-bg" cx="${center}" cy="${center}" r="${r}" />
        <circle
          class="ring-fg"
          cx="${center}"
          cy="${center}"
          r="${r}"
          stroke-dasharray="${c}"
          stroke-dashoffset="${offset}"
        />
      </svg>
      <div class="ring-center">
        <span class="ring-value">${value}</span>
        <span class="ring-label">${escapeHtml(label)}</span>
        ${sublabel ? `<span class="ring-band ${band.class}">${escapeHtml(band.label)}</span>` : ""}
      </div>
    </div>
  `;
}

export function badge(text, className = "") {
  return `<span class="badge ${className}">${escapeHtml(text)}</span>`;
}

export function emptyState(message) {
  return `<div class="empty-state"><p>${escapeHtml(message)}</p></div>`;
}

export function renderHeroScores(policy, tracking) {
  const final = policy?.final_score ?? 0;
  const trackingScore = tracking?.privacy_score ?? policy?.tracking_privacy_score ?? 0;
  const alignment = policy?.policy_alignment_score ?? 0;

  return `
    <div class="score-grid">
      ${scoreRing(final, { label: "Overall", sublabel: policy?.band, size: 132 })}
      ${scoreRing(alignment, { label: "Policy fit", sublabel: null, size: 108 })}
      ${scoreRing(trackingScore, { label: "Tracking", sublabel: tracking?.band, size: 108 })}
    </div>
  `;
}

export function renderMetaStrip(meta, legal, audit) {
  const items = [
    ["Generated", formatDate(meta?.generated_at)],
    ["Legal scan", legal?.scan_mode ?? "—"],
    ["Audit duration", formatDuration(audit?.duration_ms)],
    ["Legal status", legal?.status ?? "—"],
    ["Schema", audit?.schema_version ?? "—"],
  ];
  return items
    .map(
      ([k, v]) => `
      <div class="meta-item">
        <span class="meta-key">${escapeHtml(k)}</span>
        <span class="meta-val">${escapeHtml(v)}</span>
      </div>`
    )
    .join("");
}

export function renderOverview(policy, tracking, legal, audit) {
  const gdprComponents = (policy?.components ?? [])
    .filter((c) => Number.isFinite(Number(c?.score)) && Number.isFinite(Number(c?.weight)))
    .map(
      (c) => `
      <div class="bar-row">
        <div class="bar-head">
          <span>${escapeHtml(c.label ?? c.id ?? "Component")}</span>
          <span class="mono">${escapeHtml(String(c.score))}/100 · ${(Number(c.weight) * 100).toFixed(0)}%</span>
        </div>
        <div class="bar-track">
          <div class="bar-fill" style="width:${Math.max(0, Math.min(100, Number(c.score) || 0))}%"></div>
        </div>
      </div>`
    )
    .join("");
  const trackingPenaltyComponents = (tracking?.components ?? [])
    .map(
      (c) => `
      <div class="bar-row">
        <div class="bar-head">
          <span>${escapeHtml(c.label ?? c.id ?? "Component")}</span>
          <span class="mono">${escapeHtml(String(c.penalty ?? 0))}/${escapeHtml(String(c.max_penalty ?? 0))}</span>
        </div>
        <div class="bar-track">
          <div class="bar-fill penalty" style="width:${(100 * (Number(c.penalty) || 0)) / Math.max(Number(c.max_penalty) || 1, 1)}%"></div>
        </div>
      </div>`
    )
    .join("");
  const breakdownTitle = gdprComponents ? "GDPR dimension breakdown" : "Tracking score breakdown";
  const breakdownBody = gdprComponents || trackingPenaltyComponents;

  const coverage = legal?.coverage_summary ?? {};
  const trackers = audit?.tracker_classifications?.length ?? 0;
  const cookies = audit?.cookies?.length ?? 0;
  const concerningSplit = splitLegalFindings([
    ...(legal?.findings_concerning ?? []),
    ...(legal?.findings_low_confidence ?? []),
  ]);
  const protectiveSplit = splitLegalFindings(legal?.findings_protective);
  const concerning = concerningSplit.confirmed.length;
  const protective = protectiveSplit.confirmed.length;
  const concerningPotential = concerningSplit.potential.length;
  const protectivePotential = protectiveSplit.potential.length;

  return `
    <div class="grid-2">
      <article class="panel">
        <h2 class="panel-title">At a glance</h2>
        <div class="stat-cards">
          <div class="stat-card">
            <span class="stat-value">${trackers}</span>
            <span class="stat-label">Tracker domains</span>
          </div>
          <div class="stat-card">
            <span class="stat-value">${cookies}</span>
            <span class="stat-label">Cookies observed</span>
          </div>
          <div class="stat-card warn">
            <span class="stat-value">${concerning}</span>
            <span class="stat-label">Concerning (verified)</span>
            ${
              concerningPotential
                ? `<span class="stat-sub">+${concerningPotential} potential</span>`
                : ""
            }
          </div>
          <div class="stat-card good">
            <span class="stat-value">${protective}</span>
            <span class="stat-label">Protective (verified)</span>
            ${
              protectivePotential
                ? `<span class="stat-sub">+${protectivePotential} potential</span>`
                : ""
            }
          </div>
        </div>
        <p class="panel-note">${escapeHtml(policy?.summary ?? "")}</p>
      </article>

      <article class="panel">
        <h2 class="panel-title">${breakdownTitle}</h2>
        ${breakdownBody || emptyState("No score components recorded.")}
      </article>
    </div>

    <article class="panel">
      <h2 class="panel-title">Legal document coverage</h2>
      <div class="chip-lists">
        <div>
          <h3 class="chip-heading">Found</h3>
          <div class="chips">${(coverage.document_types_found ?? []).map((d) => badge(d, "chip-ok")).join("") || "—"}</div>
        </div>
        <div>
          <h3 class="chip-heading">Missing / blocked</h3>
          <div class="chips">${(coverage.document_types_missing_or_blocked ?? []).map((d) => badge(d, "chip-warn")).join("") || badge("None", "chip-muted")}</div>
        </div>
      </div>
      ${(coverage.risks_unassessed_due_to_coverage ?? []).length ? `<ul class="bullet-list">${coverage.risks_unassessed_due_to_coverage.map((r) => `<li>${escapeHtml(r)}</li>`).join("")}</ul>` : ""}
    </article>
  `;
}

export function renderAlignment(policy) {
  const findings = [...(policy?.findings ?? [])].sort(
    (a, b) => compareSeverity(a.severity, b.severity) || (b.penalty ?? 0) - (a.penalty ?? 0)
  );

  if (!findings.length) {
    return emptyState("No policy alignment findings.");
  }

  return `
    <div class="finding-cards">
      ${findings
        .map(
          (f) => `
        <article class="finding-card ${alignmentStatusClass(f.status)}">
          <header class="finding-head">
            <div>
              <h3>${escapeHtml(topicLabel(f.topic))}</h3>
              <p class="finding-id mono">${escapeHtml(f.id)}</p>
            </div>
            <div class="finding-badges">
              ${badge(alignmentStatusLabel(f.status), alignmentStatusClass(f.status))}
              ${badge(f.severity, severityClass(f.severity))}
              ${f.penalty ? badge(`−${f.penalty} pts`, "chip-penalty") : ""}
            </div>
          </header>
          <div class="compare-grid">
            <div class="compare-col policy">
              <h4>Policy claim</h4>
              <p>${escapeHtml(f.policy_claim)}</p>
            </div>
            <div class="compare-col observed">
              <h4>Observed behavior</h4>
              <p>${escapeHtml(f.observed_behavior)}</p>
            </div>
          </div>
          <p class="finding-rationale">${escapeHtml(f.rationale)}</p>
          ${
            f.legal_finding_ids?.length || f.audit_signal_keys?.length
              ? `<footer class="finding-foot mono">
                  ${f.legal_finding_ids?.length ? `Legal: ${f.legal_finding_ids.join(", ")}` : ""}
                  ${f.audit_signal_keys?.length ? ` · Audit signals: ${f.audit_signal_keys.join(", ")}` : ""}
                </footer>`
              : ""
          }
        </article>`
        )
        .join("")}
    </div>
  `;
}

export function renderTracking(audit, tracking) {
  const trackers = audit?.tracker_classifications ?? [];
  const cookies = audit?.cookies ?? [];
  const phases = audit?.phases ?? [];
  const diffs = audit?.phase_diffs ?? [];
  const domains = uniqueDomains(audit?.network_requests);

  const trackerRows = trackers
    .map(
      (t) => `
      <tr>
        <td class="mono">${escapeHtml(t.domain)}</td>
        <td>${escapeHtml(t.category ?? "—")}</td>
        <td>${t.is_known_tracker ? badge("Known", "chip-warn") : badge("Unknown", "chip-muted")}</td>
      </tr>`
    )
    .join("");

  const cookieRows = cookies
    .map(
      (c) => `
      <tr>
        <td class="mono">${escapeHtml(c.name)}</td>
        <td class="mono">${escapeHtml(c.domain)}</td>
        <td>${badge(c.party, c.party === "third_party" ? "chip-warn" : "chip-ok")}</td>
        <td>${badge(phaseLabel(c.phase), "chip-phase")}</td>
        <td>${escapeHtml(c.lifetime)}</td>
      </tr>`
    )
    .join("");

  const phaseSteps = phases
    .map(
      (p, i) => `
      <li class="phase-step ${i === phases.length - 1 ? "last" : ""}">
        <span class="phase-dot"></span>
        <div>
          <strong>${escapeHtml(phaseLabel(p.phase))}</strong>
          ${
            p.consent_interaction
              ? `<span class="phase-detail">${escapeHtml(p.consent_interaction.status ?? (p.consent_interaction.success ? "ok" : "pending"))}</span>`
              : ""
          }
        </div>
      </li>`
    )
    .join("");

  const scoreFindings = (tracking?.findings ?? [])
    .map(
      (f) => `
      <li class="score-finding ${severityClass(f.severity)}">
        <span class="finding-label">${escapeHtml(f.label)}</span>
        <span class="mono">−${escapeHtml(String(f.penalty))}</span>
      </li>`
    )
    .join("");

  const signals = [
    ["Fingerprint events", audit?.fingerprint_events?.length ?? 0],
    ["Session replay", audit?.session_replay?.length ?? 0],
    ["PII signals", audit?.pii_findings?.length ?? 0],
    ["Background tracking", audit?.background_tracking?.length ?? 0],
  ];

  return `
    <div class="grid-2">
      <article class="panel">
        <h2 class="panel-title">Consent journey</h2>
        <ol class="phase-timeline">${phaseSteps || "<li>No phase data</li>"}</ol>
        ${
          diffs.length
            ? `<div class="diff-box">
                <h3>After reject vs baseline</h3>
                ${diffs
                  .map(
                    (d) => `
                  <p class="mono">+cookies: ${(d.added_cookie_names ?? []).join(", ") || "—"}</p>
                  <p class="mono">+trackers: ${(d.added_tracker_domains ?? []).join(", ") || "—"}</p>`
                  )
                  .join("")}
              </div>`
            : ""
        }
      </article>

      <article class="panel">
        <h2 class="panel-title">Risk signals</h2>
        <ul class="signal-list">
          ${signals.map(([k, v]) => `<li><span>${escapeHtml(k)}</span><strong>${v}</strong></li>`).join("")}
        </ul>
        <h3 class="sub-title">Scoring findings</h3>
        <ul class="score-findings">${scoreFindings || "<li>None</li>"}</ul>
      </article>
    </div>

    <article class="panel">
      <h2 class="panel-title">Classified trackers</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Domain</th><th>Category</th><th>Status</th></tr></thead>
          <tbody>${trackerRows || `<tr><td colspan="3">No trackers classified</td></tr>`}</tbody>
        </table>
      </div>
    </article>

    <article class="panel">
      <h2 class="panel-title">Cookies</h2>
      <div class="table-wrap">
        <table>
          <thead><tr><th>Name</th><th>Domain</th><th>Party</th><th>Phase</th><th>Lifetime</th></tr></thead>
          <tbody>${cookieRows || `<tr><td colspan="5">No cookies</td></tr>`}</tbody>
        </table>
      </div>
    </article>

    <article class="panel">
      <h2 class="panel-title">Network domains (by frequency)</h2>
      <div class="domain-cloud">
        ${domains.slice(0, 16).map(([d, n]) => `<span class="domain-chip"><span class="mono">${escapeHtml(d)}</span><em>${n}</em></span>`).join("") || "—"}
      </div>
    </article>

    ${
      audit?.security_headers
        ? `<article class="panel">
            <h2 class="panel-title">Security headers</h2>
            <dl class="kv-list">
              <div><dt>CSP</dt><dd class="mono">${escapeHtml(audit.security_headers.content_security_policy ?? "—")}</dd></div>
              <div><dt>Referrer-Policy</dt><dd class="mono">${escapeHtml(audit.security_headers.referrer_policy ?? "—")}</dd></div>
            </dl>
          </article>`
        : ""
    }
  `;
}

export function renderLegal(legal) {
  const docs = legal?.accepted_documents ?? [];
  const claims = Object.entries(legal?.data_use_claims ?? {});
  const allConcerning = [
    ...(legal?.findings_concerning ?? []),
    ...(legal?.findings_low_confidence ?? []),
  ];
  const allProtective = legal?.findings_protective ?? [];
  const concerning = splitLegalFindings(allConcerning);
  const protective = splitLegalFindings(allProtective);

  const docCards = docs
    .map(
      (d) => `
      <a class="doc-card" href="${escapeHtml(d.url)}" target="_blank" rel="noopener noreferrer">
        <span class="doc-type">${escapeHtml((d.document_type ?? "").replaceAll("_", " "))}</span>
        <strong>${escapeHtml(d.title ?? d.url)}</strong>
        <span class="doc-meta">${escapeHtml(d.language ?? "?")} · ${escapeHtml(String(d.word_count ?? "—"))} words · ${escapeHtml(d.quality ?? "")}</span>
      </a>`
    )
    .join("");

  const claimCards = claims
    .map(
      ([topic, c]) => `
      <div class="claim-card">
        <h3>${escapeHtml(topicLabel(topic))}</h3>
        <div class="claim-flags">
          ${c.has_protective_clauses ? badge("Protective", "chip-ok") : ""}
          ${c.has_concerning_clauses ? badge("Concerning", "chip-warn") : ""}
          ${badge(`Severity: ${c.strongest_severity}`, severityClass(c.strongest_severity))}
        </div>
        <p class="mono small">Signals: ${(c.audit_signal_keys ?? []).join(", ") || "—"}</p>
      </div>`
    )
    .join("");

  return `
    <article class="panel">
      <h2 class="panel-title">Accepted legal documents</h2>
      <div class="doc-grid">${docCards || emptyState("No documents accepted.")}</div>
    </article>

    <article class="panel">
      <h2 class="panel-title">Data-use claims (for audit comparison)</h2>
      <div class="claim-grid">${claimCards || emptyState("No grouped claims.")}</div>
    </article>

    <article class="panel legal-trust-panel">
      <p class="legal-trust-note">
        <strong>Confirmed</strong> clauses were found by AI (<code>llm</code> / <code>verified</code>).
        <strong>Potentially present</strong> entries are high-confidence regex-only matches
        (≥${Math.round(LEGAL_POTENTIAL_MIN_CONFIDENCE * 100)}%) — treat them as leads, not proof.
      </p>
    </article>

    ${renderFindingSection("Concerning — confirmed in policy", concerning.confirmed, "concerning", "confirmed")}
    ${renderFindingSection("Protective — confirmed in policy", protective.confirmed, "protective", "confirmed")}
    ${renderFindingSection(
      "Concerning — potentially present",
      concerning.potential,
      "concerning",
      "potential"
    )}
    ${renderFindingSection(
      "Protective — potentially present",
      protective.potential,
      "protective",
      "potential"
    )}
  `;
}

function renderFindingSection(title, findings, tone, tier) {
  if (!findings.length) return "";

  const sorted = [...findings].sort((a, b) => compareSeverity(a.severity, b.severity));
  const tierNote =
    tier === "potential"
      ? `<p class="section-tier-note">Regex pattern only — not checked by AI. Review the source document before relying on this.</p>`
      : "";

  return `
    <article class="panel">
      <h2 class="panel-title">${escapeHtml(title)}</h2>
      ${tierNote}
      <div class="legal-findings ${tone} tier-${tier}">
        ${sorted.map((f) => renderLegalFindingCard(f, tier)).join("")}
      </div>
    </article>
  `;
}

function renderLegalFindingCard(f, tier) {
  const det = detectorBadge(f, tier);

  return `
    <details class="legal-finding">
      <summary>
        <span class="finding-title">${escapeHtml(f.label)}</span>
        ${badge(f.severity, severityClass(f.severity))}
        ${badge(`${Math.round((f.confidence ?? 0) * 100)}%`, "chip-muted")}
        ${badge(det.label, det.className)}
      </summary>
      <p class="finding-rationale">${escapeHtml(f.rationale)}</p>
      ${f.user_relevance ? `<p class="finding-relevance">${escapeHtml(f.user_relevance)}</p>` : ""}
      ${
        tier === "confirmed" && f.text
          ? `<blockquote>${escapeHtml(f.text)}</blockquote>`
          : f.text
            ? `<blockquote class="quote-unverified">${escapeHtml(f.text)}</blockquote>`
            : ""
      }
      <footer class="mono small">${escapeHtml(f.url)}${f.section ? ` · ${escapeHtml(f.section)}` : ""}</footer>
    </details>`;
}
