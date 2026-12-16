import { getApiBase } from "./config.js";

export async function apiAvailable() {
  try {
    const res = await fetch(`${getApiBase()}/api/health`);
    if (!res.ok) return false;
    const data = await res.json();
    return Boolean(data.ok && data.scan_api);
  } catch {
    return false;
  }
}

export async function fetchSitesFromApi() {
  const res = await fetch(`${getApiBase()}/api/sites`);
  if (!res.ok) throw new Error(`sites → ${res.status}`);
  const data = await res.json();
  return data.sites ?? [];
}

export async function resolveSite(url) {
  const params = new URLSearchParams({ url });
  const res = await fetch(`${getApiBase()}/api/resolve?${params}`);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error ?? `resolve → ${res.status}`);
  return data;
}

export async function startScan(url, { force = false, label = null } = {}) {
  const res = await fetch(`${getApiBase()}/api/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ url, force, label }),
  });
  const data = await res.json();
  if (!res.ok && res.status !== 202) {
    throw new Error(data.error ?? `scan → ${res.status}`);
  }
  return { status: res.status, data };
}

export async function pollJob(jobId, { intervalMs = 2000, onUpdate, notFoundRetries = 8 } = {}) {
  let missingPolls = 0;
  for (;;) {
    const res = await fetch(`${getApiBase()}/api/jobs/${encodeURIComponent(jobId)}`, {
      cache: "no-cache",
    });
    const job = await res.json();
    if (res.status === 404) {
      missingPolls += 1;
      if (missingPolls <= notFoundRetries) {
        await new Promise((r) => setTimeout(r, intervalMs));
        continue;
      }
      throw new Error(
        job.hint ??
          "Scan job was lost (the server may have restarted). Wait a moment and try again."
      );
    }
    if (!res.ok) throw new Error(job.error ?? `job → ${res.status}`);
    missingPolls = 0;
    onUpdate?.(job);
    if (job.status === "done") return job;
    if (job.status === "error") {
      throw new Error(job.error ?? "Scan failed");
    }
    await new Promise((r) => setTimeout(r, intervalMs));
  }
}
