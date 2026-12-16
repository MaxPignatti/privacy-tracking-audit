import { apiAvailable, fetchSitesFromApi, pollJob, resolveSite, startScan } from "./api.js";
import {
  DATA_ROOT,
  getApiBase,
  loadRuntimeConfig,
  MANIFEST_URL,
  OUTPUT_FILES,
} from "./config.js";
import {
  renderAlignment,
  renderHeroScores,
  renderLegal,
  renderMetaStrip,
  renderOverview,
  renderTracking,
} from "./render.js";
import { escapeHtml } from "./utils.js";

/** @type {import('./config.js').SiteEntry[]} */
let siteCatalog = [];

/** @type {Map<string, string>} normalized URL → label (session + disk) */
const urlMemory = new Map();

let scanApiEnabled = false;

const els = {
  app: document.getElementById("app"),
  loading: document.getElementById("loading"),
  loadingMessage: document.getElementById("loading-message"),
  scanLog: document.getElementById("scan-log"),
  error: document.getElementById("error"),
  errorMessage: document.getElementById("error-message"),
  scanForm: document.getElementById("scan-form"),
  scanUrl: document.getElementById("scan-url"),
  scanSubmit: document.getElementById("scan-submit"),
  scanHint: document.getElementById("scan-hint"),
  siteSelect: document.getElementById("site-select"),
  heroTitle: document.getElementById("hero-title"),
  heroUrl: document.getElementById("hero-url"),
  heroSummary: document.getElementById("hero-summary"),
  metaStrip: document.getElementById("meta-strip"),
  heroScores: document.getElementById("hero-scores"),
  panelOverview: document.getElementById("panel-overview"),
  panelAlignment: document.getElementById("panel-alignment"),
  panelTracking: document.getElementById("panel-tracking"),
  panelLegal: document.getElementById("panel-legal"),
};

async function fetchJson(url, { cache } = {}) {
  const res = await fetch(url, cache ? { cache } : undefined);
  if (!res.ok) {
    throw new Error(`${url} → ${res.status} ${res.statusText}`);
  }
  return res.json();
}

function normalizeUrlInput(raw) {
  let url = raw.trim();
  if (!url) throw new Error("Enter a website URL");
  if (!/^https?:\/\//i.test(url)) url = `https://${url}`;
  return url.replace(/\/+$/, "") || url;
}

function rememberUrl(url, label) {
  urlMemory.set(normalizeUrlInput(url), label);
}

function labelFromMemory(url) {
  return urlMemory.get(normalizeUrlInput(url));
}

async function fetchDataFile(label, file) {
  const path = `${DATA_ROOT}/${label}/${file}`;
  const opts = { cache: "no-cache" };
  try {
    return await fetchJson(path, opts);
  } catch (localErr) {
    const remote = getApiBase();
    if (!remote) throw localErr;
    return await fetchJson(`${remote}${path}`, opts);
  }
}

async function loadSiteBundle(label) {
  const [meta, legal, audit, tracking, policy] = await Promise.all([
    fetchDataFile(label, OUTPUT_FILES.runMeta),
    fetchDataFile(label, OUTPUT_FILES.legalCompact),
    fetchDataFile(label, OUTPUT_FILES.trackingAudit),
    fetchDataFile(label, OUTPUT_FILES.trackingScore),
    fetchDataFile(label, OUTPUT_FILES.policyScore),
  ]);
  if (meta.site_url) rememberUrl(meta.site_url, label);
  return { meta, legal, audit, tracking, policy };
}

/** @param {"app" | "loading" | "error"} view */
function setView(view) {
  els.app.hidden = view !== "app";
  els.loading.hidden = view !== "loading";
  els.error.hidden = view !== "error";
}

function setLoading(message, logLines = null) {
  setView("loading");
  els.loadingMessage.textContent = message;
  if (logLines?.length) {
    els.scanLog.hidden = false;
    els.scanLog.textContent = logLines.join("\n");
  } else {
    els.scanLog.hidden = true;
    els.scanLog.textContent = "";
  }
}

function showError(message) {
  setView("error");
  els.errorMessage.textContent = message;
  els.scanSubmit.disabled = false;
}

function showApp() {
  setView("app");
  els.scanSubmit.disabled = false;
}

function setScanHint(text, tone = "muted") {
  if (!text) {
    els.scanHint.hidden = true;
    return;
  }
  els.scanHint.hidden = false;
  els.scanHint.textContent = text;
  els.scanHint.dataset.tone = tone;
}

function populateSiteSelect(sites) {
  els.siteSelect.replaceChildren();
  for (const site of sites) {
    const opt = document.createElement("option");
    opt.value = site.label;
    opt.textContent = site.title ?? site.label;
    if (site.description) opt.title = site.description;
    els.siteSelect.append(opt);
  }
}

function upsertCatalogEntry(entry) {
  const idx = siteCatalog.findIndex((s) => s.label === entry.label);
  if (idx >= 0) siteCatalog[idx] = { ...siteCatalog[idx], ...entry };
  else siteCatalog.push(entry);
  siteCatalog.sort((a, b) => (a.title ?? a.label).localeCompare(b.title ?? b.label));
  populateSiteSelect(siteCatalog);
}

function renderDashboard(bundle, catalogEntry) {
  const { meta, legal, audit, tracking, policy } = bundle;
  const url = meta.site_url ?? legal.site ?? audit.target_url ?? "—";
  let title = catalogEntry?.title ?? meta.label;
  if (!catalogEntry?.title && url.startsWith("http")) {
    try {
      title = new URL(url).hostname || title;
    } catch {
      /* keep label */
    }
  }

  document.title = `${title} — Tracking Audit`;
  els.heroTitle.textContent = title;
  els.heroUrl.innerHTML = `<a href="${escapeHtml(url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(url)}</a>`;
  els.heroSummary.textContent = policy.summary ?? "No summary available.";
  els.metaStrip.innerHTML = renderMetaStrip(meta, legal, audit);
  els.heroScores.innerHTML = renderHeroScores(policy, tracking);

  els.panelOverview.innerHTML = renderOverview(policy, tracking, legal, audit);
  els.panelAlignment.innerHTML = renderAlignment(policy);
  els.panelTracking.innerHTML = renderTracking(audit, tracking);
  els.panelLegal.innerHTML = renderLegal(legal);
}

async function refreshCatalog() {
  if (scanApiEnabled) {
    siteCatalog = await fetchSitesFromApi();
  } else {
    const manifest = await fetchJson(MANIFEST_URL, { cache: "no-cache" }).catch(() => ({
      sites: [],
    }));
    siteCatalog = manifest.sites?.length ? manifest.sites : [{ label: "demo", title: "Demo site" }];
  }
  populateSiteSelect(siteCatalog);
  for (const site of siteCatalog) {
    if (site.url) rememberUrl(site.url, site.label);
  }
}

async function onSiteChange(label) {
  try {
    setLoading("Loading audit data…");
    const bundle = await loadSiteBundle(label);
    const entry = siteCatalog.find((s) => s.label === label);
    renderDashboard(bundle, entry);
    showApp();
    els.siteSelect.value = label;
    history.replaceState({}, "", `?site=${encodeURIComponent(label)}`);
  } catch (err) {
    showError(err instanceof Error ? err.message : String(err));
  }
}

async function requestScan(rawUrl, { force = false } = {}) {
  const url = normalizeUrlInput(rawUrl);
  els.scanUrl.value = url;
  els.scanSubmit.disabled = true;
  setScanHint("");

  const cachedLabel = labelFromMemory(url);
  const catalogHit = siteCatalog.find(
    (s) => s.label === cachedLabel || (s.url && normalizeUrlInput(s.url) === url)
  );

  if (!force && (catalogHit || cachedLabel)) {
    const label = catalogHit?.label ?? cachedLabel;
    setScanHint(`Already scanned — opening ${label}.`, "ok");
    await onSiteChange(label);
    return;
  }

  if (!scanApiEnabled) {
    showError(
      "Live scanning is not available on this deployment. " +
        "Browse saved sites from the dropdown, run scans locally with " +
        "python scripts/dev_server.py, or connect a scan API (see frontend/README.md)."
    );
    return;
  }

  let resolved;
  try {
    resolved = await resolveSite(url);
    rememberUrl(url, resolved.label);
  } catch (err) {
    showError(err instanceof Error ? err.message : String(err));
    return;
  }

  if (resolved.exists && !force) {
    upsertCatalogEntry({
      label: resolved.label,
      title: new URL(url).hostname,
      url,
    });
    setScanHint(`Found saved scan (${resolved.label}).`, "ok");
    await onSiteChange(resolved.label);
    return;
  }

  setLoading(`Scanning ${url}… This can take several minutes.`, [
    "Legal policy scan",
    "Browser tracking audit (Playwright)",
    "Scoring & policy alignment",
  ]);

  try {
    const { status, data } = await startScan(url, { force });

    if (status === 200 && data.cached) {
      await refreshCatalog();
      await onSiteChange(data.label);
      return;
    }

    if (!data.job_id) {
      throw new Error("No job id returned from server");
    }

    await pollJob(data.job_id, {
      onUpdate(job) {
        const lines = job.log?.length ? job.log : [`Stage: ${job.stage ?? job.status}`];
        setLoading(`Scanning ${url}… (${job.stage ?? job.status})`, lines);
      },
    });

    await refreshCatalog();
    const label = data.label;
    upsertCatalogEntry({ label, title: new URL(url).hostname, url });
    setScanHint(`Scan complete — ${label}`, "ok");
    await onSiteChange(label);
  } catch (err) {
    showError(err instanceof Error ? err.message : String(err));
  }
}

function setupTabs() {
  const tabs = document.querySelectorAll(".tab");
  const panels = {
    overview: els.panelOverview,
    alignment: els.panelAlignment,
    tracking: els.panelTracking,
    legal: els.panelLegal,
  };

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const id = tab.dataset.tab;
      tabs.forEach((t) => {
        const active = t === tab;
        t.classList.toggle("active", active);
        t.setAttribute("aria-selected", active ? "true" : "false");
      });
      Object.entries(panels).forEach(([key, panel]) => {
        const active = key === id;
        panel.classList.toggle("active", active);
        panel.hidden = !active;
      });
    });
  });
}

function setupScanForm() {
  els.scanForm.addEventListener("submit", (e) => {
    e.preventDefault();
    requestScan(els.scanUrl.value);
  });

  els.scanUrl.addEventListener("input", () => {
    if (!scanApiEnabled) {
      setScanHint(
        "Live scans need a backend API. Use Saved sites here, or run python scripts/dev_server.py locally.",
        "warn"
      );
    }
  });
}

async function init() {
  setupTabs();
  setupScanForm();

  await loadRuntimeConfig();

  scanApiEnabled = await apiAvailable();
  if (scanApiEnabled) {
    setScanHint("Enter a URL and press Scan to run the full pipeline.", "muted");
    els.scanSubmit.disabled = false;
  } else {
    setScanHint(
      "Read-only — pick a saved site below. To scan new URLs, run dev_server.py locally or deploy the scan API.",
      "warn"
    );
    els.scanSubmit.disabled = true;
    els.scanUrl.placeholder = "Scanning unavailable on static hosting";
  }

  await refreshCatalog();

  const params = new URLSearchParams(location.search);
  const scanUrl = params.get("url");
  const requested = params.get("site");

  if (scanUrl && scanApiEnabled) {
    els.scanUrl.value = scanUrl;
    await requestScan(scanUrl);
    return;
  }

  const initial =
    siteCatalog.find((s) => s.label === requested)?.label ?? siteCatalog[0]?.label;

  if (!initial) {
    showError("No sites yet. Start dev_server.py and scan a website.");
    return;
  }

  els.siteSelect.value = initial;
  els.siteSelect.addEventListener("change", () => onSiteChange(els.siteSelect.value));

  await onSiteChange(initial);
}

init();
