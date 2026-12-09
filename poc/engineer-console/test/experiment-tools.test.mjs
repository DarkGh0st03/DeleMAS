/**
 * Offline experiment tools: state-directory export (with container-log
 * ingestion) and multi-session aggregation. SYNTHETIC data, temp dirs only.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {mkdtempSync, mkdirSync, writeFileSync, readFileSync, readdirSync} from "node:fs";
import {tmpdir} from "node:os";
import {join, dirname} from "node:path";
import {fileURLToPath} from "node:url";
import {execFileSync} from "node:child_process";
import {buildManifest, validateExperimentLabels} from "../src/experiment/manifest.mjs";
import {parseLogLines, attributeToSessions} from "../src/experiment/ingest.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const run = (script, ...args) => execFileSync(process.execPath, [join(root, "deploy/analysis", script), ...args], {encoding: "utf8"});

function writeSession(dir, id, {mechanism, phase = "completed", pr = 3, verification = 40, created = "2026-12-09T10:00:00.000Z", expected}) {
  const session = {id, phase, mode: "scripted", created_at: created, delegation_mechanism: mechanism,
    repository: {owner: "thesis", name: "campus-library"}, base_sha: "a".repeat(40), requirement: "secret-free requirement text",
    proposal: {permissions: [{id: "permission-1", operation: "read_file", resource: "r"}]},
    approval: {at: "2026-12-09T10:00:30.000Z", permission_ids: ["permission-1"], permission_count: 1},
    log: [{at: "2026-12-09T10:00:10.000Z", text: "Proposal ready: 1 permissions to review"},
      {at: "2026-12-09T10:00:31.000Z", text: "Starting execution"},
      {at: "2026-12-09T10:00:50.000Z", text: phase === "completed" ? "Completed: Draft PR created." : "Error: Execution stopped: Gitea request failed: timeout"},
      {at: "2026-12-09T10:00:52.000Z", text: "Operational Root revoked at the end of execution"}],
    gateway_decisions: [{at: "2026-12-09T10:00:40.000Z", tool: "read_file", decision: "allow", resource: "r", verification_ms: verification, opa_ms: 2}],
    ...(pr && phase === "completed" ? {pull_request: {number: pr}} : {}), ...(phase === "failed" ? {error: "x"} : {})};
  session.experiment_manifest = buildManifest({session, request: {id: "req", requirement: session.requirement},
    labels: validateExperimentLabels({campaign_id: "synthetic", run_class: "validation", ...(expected ? {expected_outcome: expected} : {})}), limits: {}, envVars: {}});
  mkdirSync(join(dir, "sessions", id), {recursive: true});
  writeFileSync(join(dir, "sessions", id, "session.json"), JSON.stringify(session));
  writeFileSync(join(dir, "sessions", id, "experiment-events.json"), JSON.stringify({collected: true, dropped_events: 0,
    ambiguous_events: 0, events: [{event: "credential_lifecycle_timing", op: "issue_root", ms: 5, ok: true, mechanism}]}));
}

test("container-log ingestion: only non-collected streams, attributed by session window, overlaps not attributed", () => {
  const vc = JSON.stringify({event: "vc_verification_timing", ok: true, total_us: 900, did_resolution: {calls: 1, us: 300}});
  const text = [`app-1  | 2026-12-09T10:00:40.000000000Z ${vc}`,
    `2026-12-09T10:05:00.000Z ${vc}`,
    `app-1  | 2026-12-09T10:00:41.000Z {"event":"credential_lifecycle_timing","ms":1}`,
    "garbage line"].join("\n");
  const events = parseLogLines(text);
  assert.equal(events.length, 2, "credential_lifecycle_timing is collected in-process, not ingested again");
  const a = attributeToSessions(events, [{id: "s-a", start: "2026-12-09T10:00:00Z", end: "2026-12-09T10:01:00Z"}]);
  assert.equal(a.byId.get("s-a").length, 1);
  assert.equal(a.unattributed, 1);
  const overlap = attributeToSessions(events.slice(0, 1), [{id: "x", start: "2026-12-09T10:00:00Z", end: null},
    {id: "y", start: "2026-12-09T10:00:30Z", end: null}]);
  assert.equal(overlap.ambiguous, 1);
});

test("state-directory export and aggregation: bundles, CSVs, integrity, grouping, failures kept", () => {
  const state = mkdtempSync(join(tmpdir(), "exp-state-"));
  writeSession(state, "s-00000000000a", {mechanism: "delemas", verification: 40});
  writeSession(state, "s-00000000000b", {mechanism: "capagent", verification: 10});
  writeSession(state, "s-00000000000c", {mechanism: "capagent", phase: "failed", verification: 12});
  const log = join(state, "app.log");
  writeFileSync(log, `app-1  | 2026-12-09T10:00:40.500Z ${JSON.stringify({event: "vc_verification_timing", ok: true, total_us: 900})}\n`);
  const out = mkdtempSync(join(tmpdir(), "exp-out-"));
  const report = JSON.parse(run("experiment-export.mjs", state, out, "--log", log).trim());
  assert.equal(report.sessions_exported, 3);
  assert.equal(report.log_lines_ambiguous, 1, "three sessions share the same window in this fixture");
  assert.deepEqual(readdirSync(join(out, "sessions")).sort(), ["s-00000000000a.json", "s-00000000000b.json", "s-00000000000c.json"]);
  const sessionsCsv = readFileSync(join(out, "sessions.csv"), "utf8");
  assert.match(sessionsCsv.split("\n")[0], /^session_id,campaign_id,repetition,run_class,synthetic,mechanism/u);
  assert.equal(sessionsCsv.includes("secret-free requirement text"), false);
  for (const t of ["model_invocations", "authorization_decisions", "credential_operations", "tasks", "runner_runs", "failure_events", "timing_events"])
    assert.ok(readFileSync(join(out, t + ".csv"), "utf8").length > 0, t);
  // Tamper with one export: the aggregation lists it as invalid instead of merging it.
  const tamperedPath = join(out, "sessions", "s-00000000000c.json");
  const tampered = JSON.parse(readFileSync(tamperedPath, "utf8")); tampered.summary.tasks.count = 42;
  writeFileSync(tamperedPath, JSON.stringify(tampered));
  const agg = mkdtempSync(join(tmpdir(), "exp-agg-"));
  const r = JSON.parse(run("aggregate.mjs", agg, join(out, "sessions")).trim());
  assert.equal(r.sessions, 2);
  assert.equal(r.invalid_exports.length, 1);
  assert.match(r.invalid_exports[0].reason, /integrity/u);
  assert.ok(r.warnings.some(w => /synthetic/u.test(w)));
  const summary = readFileSync(join(agg, "summary.csv"), "utf8").trim().split("\n");
  const header = summary[0].split(",");
  const row = metric => summary.map(l => l.split(",")).find(c => c[header.indexOf("mechanism")] === "capagent" &&
    c[header.indexOf("metric")] === metric);
  assert.equal(row("verification_ms_median")[header.indexOf("mean")], "10");
  assert.equal(row("verification_ms_median")[header.indexOf("unit")], "ms (per-session median)");
  const pairing = readFileSync(join(agg, "pairing.csv"), "utf8");
  assert.match(pairing, /,1,1\n/u, "one configuration with one session per mechanism");
  // Failures stay visible: include the failed session again (untampered) and group by outcome.
  writeSession(state, "s-00000000000c", {mechanism: "capagent", phase: "failed"});
  const out2 = mkdtempSync(join(tmpdir(), "exp-out2-"));
  run("experiment-export.mjs", state, out2);
  const agg2 = mkdtempSync(join(tmpdir(), "exp-agg2-"));
  JSON.parse(run("aggregate.mjs", agg2, join(out2, "sessions")).trim());
  const rows = readFileSync(join(agg2, "sessions.csv"), "utf8");
  assert.match(rows, /infrastructure_failure/u);
  assert.match(readFileSync(join(agg2, "summary.csv"), "utf8"), /outcome_group/u);
  // A session labelled as an expected negative is grouped apart from ordinary failures.
  writeSession(state, "s-00000000000c", {mechanism: "capagent", phase: "failed", expected: "negative"});
  const out3 = mkdtempSync(join(tmpdir(), "exp-out3-"));
  run("experiment-export.mjs", state, out3);
  const agg3 = mkdtempSync(join(tmpdir(), "exp-agg3-"));
  JSON.parse(run("aggregate.mjs", agg3, join(out3, "sessions")).trim());
  const rows3 = readFileSync(join(agg3, "sessions.csv"), "utf8");
  assert.match(rows3, /,negative,/u);
  assert.match(rows3, /expected_negative/u);
  assert.equal(/expected_negative/u.test(rows), false);
});

test("benchmark normalisation: units follow the measured quantity, native and integration layers stay apart", () => {
  const dir = mkdtempSync(join(tmpdir(), "bench-"));
  writeFileSync(join(dir, "raw.csv"), ["op,n,k,depth,iter,us,extra",
    "issue_root,4,4,0,0,240.5,4", "cap_verify_c,4,4,0,0,53.1,4", "credential_bytes,4,4,0,0,0,2900"].join("\n"));
  const out = join(dir, "normalized.csv");
  JSON.parse(run("bench-normalize.mjs", out, "--capagent", dir).trim());
  const [head, ...lines] = readFileSync(out, "utf8").trim().split("\n");
  const cols = head.split(",");
  const rows = lines.map(l => Object.fromEntries(l.match(/("[^"]*"|[^,]*)(,|$)/gu).map((v, i) => [cols[i], v.replace(/,$/u, "").replace(/"/gu, "")])));
  const byOp = Object.fromEntries(rows.map(r => [r.operation, r]));
  assert.equal(byOp.credential_bytes.unit, "bytes");
  assert.equal(byOp.credential_bytes.value, "2900");
  assert.equal(byOp.issue_root.unit, "us");
  assert.equal(byOp.cap_verify_c.level, "0");
  assert.match(byOp.cap_verify_c.layer, /native/u);
  assert.match(byOp.issue_root.layer, /integration/u);
});
