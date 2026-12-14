#!/usr/bin/env node
/**
 * Statistical aggregation of an offline campaign (reads DIR/observations.csv,
 * writes DIR/summary.csv and DIR/report.json). Reproducible: no randomness.
 *
 *   node deploy/offline-bench/aggregate.mjs DIR
 *
 * Per (campaign, point, configuration, level, layer, operation, metric, unit):
 *   count, failed, mean, sd (n-1), median, min, max, p5, p25, p75, p95,
 *   ci95 of the mean (Student t), ci95 of the median (distribution-free,
 *   binomial order statistics; null below 6 observations), deterministic
 *   (every observation equal: a size under a fixed fixture, a count).
 * Only status=ok observations enter the statistics; failures are counted and
 * listed, never dropped silently. Warm-up repetitions (rep < 0) are excluded
 * by the runners. Unsupported configurations appear with status=unsupported.
 */
import {readFileSync, writeFileSync} from "node:fs";
import {join} from "node:path";

const dir = process.argv[2];
if (!dir) { console.error("usage: aggregate.mjs DIR"); process.exit(2); }

function parseCsv(text) {
  const rows = []; let row = [], field = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) { if (c === '"' && text[i + 1] === '"') { field += '"'; i++; } else if (c === '"') q = false; else field += c; }
    else if (c === '"') q = true;
    else if (c === ",") { row.push(field); field = ""; }
    else if (c === "\n") { row.push(field); rows.push(row); row = []; field = ""; }
    else field += c;
  }
  if (field || row.length) { row.push(field); rows.push(row); }
  const [head, ...body] = rows;
  return body.filter(r => r.length === head.length).map(r => Object.fromEntries(r.map((v, i) => [head[i], v])));
}

const quantile = (s, p) => {
  if (!s.length) return null;
  const h = (s.length - 1) * p, lo = Math.floor(h), hi = Math.ceil(h);
  return s[lo] + (s[hi] - s[lo]) * (h - lo);
};
/** Two-sided 97.5% Student t quantile (Cornish-Fisher expansion; exact table for df <= 10). */
function t975(df) {
  const table = [12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228];
  if (df <= 10) return table[df - 1];
  const z = 1.959964, z3 = z ** 3, z5 = z ** 5;
  return z + (z3 + z) / (4 * df) + (5 * z5 + 16 * z3 + 3 * z) / (96 * df * df);
}
/** Distribution-free 95% CI of the median: order statistics (normal approximation of Binomial(n, 1/2)). */
function medianCi(s) {
  const n = s.length;
  if (n < 6) return [null, null];
  const lo = Math.max(1, Math.floor(n / 2 - 0.98 * Math.sqrt(n)));
  const hi = Math.min(n, Math.ceil(n / 2 + 1 + 0.98 * Math.sqrt(n)));
  return [s[lo - 1], s[hi - 1]];
}

const obs = parseCsv(readFileSync(join(dir, "observations.csv"), "utf8"));
const manifest = JSON.parse(readFileSync(join(dir, "manifest.json"), "utf8"));
const KEYS = ["campaign", "point_id", "configuration", "mechanism", "variant", "level", "layer", "operation", "metric", "unit",
  "kind", "n", "k", "d", "a", "g", "r", "p", "h", "b", "chain"];
const groups = new Map();
for (const o of obs) {
  const key = KEYS.map(k => o[k]).join("\u0001");
  if (!groups.has(key)) groups.set(key, {meta: Object.fromEntries(KEYS.map(k => [k, o[k]])), values: [], failed: 0, unsupported: 0, notes: new Set()});
  const g = groups.get(key);
  if (o.status === "ok" && o.value !== "") g.values.push(Number(o.value));
  else if (o.status === "failed") { g.failed++; if (o.note) g.notes.add(o.note); }
  else if (o.status === "unsupported") { g.unsupported++; if (o.note) g.notes.add(o.note); }
}
const COLS = [...KEYS, "count", "failed", "unsupported", "mean", "sd", "median", "min", "max", "p5", "p25", "p75", "p95",
  "ci95_mean_low", "ci95_mean_high", "ci95_median_low", "ci95_median_high", "deterministic", "label", "notes"];
const fmt = v => v === null || v === undefined || Number.isNaN(v) ? "" : (Number.isInteger(v) ? String(v) : v.toFixed(4));
const esc = v => { const s = String(v ?? ""); return /[",\n]/u.test(s) ? `"${s.replace(/"/gu, '""')}"` : s; };
const lines = [COLS.join(",")];
const failures = [];
for (const g of groups.values()) {
  const s = [...g.values].sort((a, b) => a - b), n = s.length;
  const mean = n ? s.reduce((a, b) => a + b, 0) / n : null;
  const sd = n > 1 ? Math.sqrt(s.reduce((a, b) => a + (b - mean) ** 2, 0) / (n - 1)) : null;
  const half = n > 1 ? t975(n - 1) * sd / Math.sqrt(n) : null;
  const [ml, mh] = medianCi(s);
  const deterministic = n > 0 && s[0] === s[n - 1];
  if (g.failed) failures.push({...g.meta, failed: g.failed, notes: [...g.notes]});
  const row = {...g.meta, count: n, failed: g.failed, unsupported: g.unsupported, mean, sd, median: quantile(s, 0.5),
    min: n ? s[0] : null, max: n ? s[n - 1] : null, p5: quantile(s, 0.05), p25: quantile(s, 0.25), p75: quantile(s, 0.75),
    p95: quantile(s, 0.95), ci95_mean_low: half === null ? null : mean - half, ci95_mean_high: half === null ? null : mean + half,
    ci95_median_low: ml, ci95_median_high: mh, deterministic: n ? deterministic : "", label: manifest.label,
    notes: [...g.notes].join(" | ")};
  lines.push(COLS.map(c => esc(typeof row[c] === "number" ? fmt(row[c]) : row[c])).join(","));
}
writeFileSync(join(dir, "summary.csv"), lines.join("\n") + "\n");
const report = {label: manifest.label, warning: manifest.label === "final" ? null : "SMOKE/VALIDATION DATA - NOT RESULTS",
  groups: groups.size, observations: obs.length, failed_groups: failures.length, failures,
  unsupported: obs.filter(o => o.status === "unsupported").map(o => ({point_id: o.point_id, configuration: o.configuration, layer: o.layer, note: o.note}))};
writeFileSync(join(dir, "report.json"), JSON.stringify(report, null, 1));
console.log(`${groups.size} groups, ${failures.length} with failures -> ${join(dir, "summary.csv")}`);
