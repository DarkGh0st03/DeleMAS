#!/usr/bin/env node
/**
 * Offline aggregation of experimental session exports (read-only).
 *
 *   node deploy/analysis/aggregate.mjs OUT_DIR EXPORT.json|EXPORT_DIR...
 *        [--by mechanism,provider,model,repository,requirement,configuration,run_class,outcome_group]
 *
 * Verifies each export's schema and integrity checksums (invalid exports are
 * listed, never silently merged), then writes:
 *   sessions.csv      one row per session (all attempted sessions, failures included)
 *   summary.csv       descriptive statistics per group and metric:
 *                     count, missing, mean, median, sd, min, max, with the unit
 *   pairing.csv       configurations (configuration digest x repository x
 *                     requirement) and how many sessions each mechanism has
 *   report.json       counts, invalid exports, warnings
 *
 * Successful and unsuccessful sessions are grouped separately by default
 * (outcome_group). Only same-unit values are aggregated together; no ratio,
 * test of significance or cross-provider token comparison is computed.
 */
import {mkdirSync, readFileSync, readdirSync, statSync, writeFileSync} from "node:fs";
import {join} from "node:path";
import {verifyExport, validateExportShape, sessionRow, toCsv} from "../../poc/engineer-console/src/experiment/export.mjs";
import {describe} from "../../poc/engineer-console/src/experiment/stats.mjs";

const args = process.argv.slice(2);
const byAt = args.indexOf("--by");
const by = (byAt >= 0 ? args.splice(byAt, 2)[1] : "mechanism,provider,model,repository,requirement,run_class,outcome_group").split(",");
const [outDir, ...inputs] = args;
if (!outDir || !inputs.length) {
  console.error("usage: node aggregate.mjs OUT_DIR EXPORT.json|EXPORT_DIR... [--by keys]");
  process.exit(2);
}
const files = inputs.flatMap(p => statSync(p).isDirectory()
  ? readdirSync(p).filter(f => f.endsWith(".json")).map(f => join(p, f)) : [p]);

/** Metrics aggregated per group: [column, unit]. Tokens are reported per provider group only. */
export const METRICS = [
  ["total_ms_wall", "ms"], ["planning_ms_wall", "ms"], ["approval_wait_ms_wall", "ms (human waiting)"],
  ["execution_ms_wall", "ms"], ["finalization_ms_wall", "ms"], ["planning_ms_monotonic", "ms"],
  ["logical_model_calls", "calls"], ["physical_attempts", "attempts"], ["retries", "retries"],
  ["input_tokens", "provider tokens"], ["output_tokens", "provider tokens"], ["estimated_cost_usd", "USD (estimate)"],
  ["approved_permissions", "permissions"], ["exercised_permissions", "permissions"], ["gateway_decisions", "decisions"],
  ["gateway_denied", "decisions"], ["verification_ms_median", "ms (per-session median)"],
  ["verification_individual_ms_median", "ms (per-session median)"], ["verification_batch_initial_ms_median", "ms (per-session median)"],
  ["opa_ms_median", "ms (per-session median)"],
  ["tasks", "Tasks"], ["repair_tasks", "Tasks"], ["recovery_attempts", "Runner runs"], ["runner_runs", "Runner runs"],
  ["children_issued", "credentials"], ["presentations_created", "presentations"]
];
const SUCCESS = new Set(["completed_draft_pr"]);

/**
 * Coarse outcome group. A session labelled as an expected negative (for
 * example a deliberately unauthorised request) is never mixed with ordinary
 * failures: stopping is its expected result, completing is reported apart.
 */
function outcomeGroup(r) {
  const completed = SUCCESS.has(r.outcome);
  if (r.expected_outcome === "negative") return completed ? "negative_completed_unexpectedly" : "expected_negative";
  return completed ? "completed_draft_pr" : "not_completed";
}

const rows = [], invalid = [];
for (const f of files) {
  let bundle;
  try { bundle = JSON.parse(readFileSync(f, "utf8")); } catch { invalid.push({file: f, reason: "not JSON"}); continue; }
  const shape = validateExportShape(bundle);
  if (shape.length) { invalid.push({file: f, reason: shape.join("; ")}); continue; }
  const integrity = verifyExport(bundle);
  if (!integrity.ok) { invalid.push({file: f, reason: "integrity: " + integrity.reason}); continue; }
  const r = sessionRow(bundle);
  rows.push({...r, configuration: r.configuration_sha256, requirement: r.requirement_id ?? r.requirement_sha256,
    outcome_group: outcomeGroup(r)});
}
const groups = new Map();
for (const r of rows) {
  const key = by.map(k => `${k}=${r[k] ?? ""}`).join("|");
  if (!groups.has(key)) groups.set(key, []);
  groups.get(key).push(r);
}
const summary = [];
for (const [key, members] of [...groups.entries()].sort()) {
  const keyCols = Object.fromEntries(key.split("|").map(kv => [kv.slice(0, kv.indexOf("=")), kv.slice(kv.indexOf("=") + 1)]));
  for (const [metric, unit] of METRICS)
    summary.push({...keyCols, metric, unit, sessions: members.length,
      synthetic_sessions: members.filter(m => m.synthetic).length, ...describe(members.map(m => m[metric]))});
}
const pairing = new Map();
for (const r of rows) {
  const k = `${r.configuration}|${r.repository}|${r.requirement}`;
  const p = pairing.get(k) ?? {configuration_sha256: r.configuration, repository: r.repository, requirement: r.requirement,
    delemas_sessions: 0, capagent_sessions: 0};
  p[(r.mechanism === "capagent" ? "capagent" : "delemas") + "_sessions"]++;
  pairing.set(k, p);
}
mkdirSync(outDir, {recursive: true});
writeFileSync(join(outDir, "sessions.csv"), toCsv(rows));
writeFileSync(join(outDir, "summary.csv"), toCsv(summary));
writeFileSync(join(outDir, "pairing.csv"), toCsv([...pairing.values()]));
const warnings = [];
if (rows.some(r => r.synthetic)) warnings.push("synthetic (scripted or mocked) sessions present: not real model usage");
if (rows.some(r => !r.measurement_complete)) warnings.push("some sessions have incomplete measurements (see sessions.csv)");
if ([...groups.values()].some(g => g.length < 5)) warnings.push("groups with fewer than 5 sessions: descriptive only, no inference");
const report = {exports_read: files.length, sessions: rows.length, invalid_exports: invalid, groups: groups.size, group_by: by, warnings};
writeFileSync(join(outDir, "report.json"), JSON.stringify(report, null, 1) + "\n");
console.log(JSON.stringify(report));
