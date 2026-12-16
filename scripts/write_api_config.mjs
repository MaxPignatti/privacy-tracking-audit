import { writeFileSync } from "node:fs";
import { join } from "node:path";

const apiBase = (process.env.SCAN_API_URL || "").replace(/\/+$/, "");
const out = join("frontend", "api-config.json");

writeFileSync(out, `${JSON.stringify({ apiBase }, null, 2)}\n`);
console.log(`Wrote ${out} (apiBase: ${apiBase || "(same-origin / none)"})`);
