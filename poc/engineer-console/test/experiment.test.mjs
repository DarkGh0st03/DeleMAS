/**
 * Experimental measurement infrastructure (Phase 5): manifest, collector,
 * outcome classification, metric derivation, cost, export integrity, CSV.
 * Offline; all data below is SYNTHETIC.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {ExperimentCollector, parseTimingLine, sanitizeEvent} from "../src/experiment/collector.mjs";
import {buildManifest, canonicalJson, implementationDigest, validateExperimentLabels, effectiveSwitches,
  snapshotCharacterization} from "../src/experiment/manifest.mjs";
import {classifyOutcome, validateAcceptance, runnerRuns} from "../src/experiment/outcome.mjs";
import {summarizeSession, modelInvocations, phaseDurations} from "../src/experiment/metrics.mjs";
import {buildExport, verifyExport, validateExportShape, toCsv, sessionRow, configurationDigest}
  from "../src/experiment/export.mjs";
import {describe as stats} from "../src/experiment/stats.mjs";

const T = s => `2026-12-09T10:${s}Z`;
function fixture(overrides = {}) {
  const session = {
    id: "s-0123456789ab", phase: "completed", mode: "scripted", created_at: T("00:00.000"),
    delegation_mechanism: "capagent", delegation_mechanism_revision: "b".repeat(40),
    scripted_provider: "anthropic-adapter-offline",
    model_config: {provider: "anthropic", model: "claude-sonnet-5-5", reasoning: {parameter: "effort", value: "low"},
      roles: {planning: {max_output_tokens: 12288, effort: "low"}}},
    repository: {owner: "thesis", name: "campus-library"}, base_sha: "a".repeat(40), work_branch: "feature/s-0123456789ab",
    requirement: "Add a genre filter",
    proposal: {permissions: [
      {id: "permission-1", operation: "read_file", resource: "gitea://gitea.local/thesis/campus-library/branches/feature%2Fs-0123456789ab/files/data/books.json"},
      {id: "permission-2", operation: "update_file", resource: "gitea://gitea.local/thesis/campus-library/branches/feature%2Fs-0123456789ab/files/data/books.json"},
      {id: "permission-3", operation: "create_branch", resource: "gitea://gitea.local/thesis/campus-library"}]},
    approval: {at: T("01:30.000"), permission_ids: ["permission-1", "permission-2", "permission-3"], permission_count: 3},
    log: [
      {at: T("00:00.100"), text: "Planner: SIMULATED"},
      {at: T("00:20.000"), text: "Proposal ready: 3 permissions to review"},
      {at: T("01:31.000"), text: "Starting execution: the operational Root will carry only the signed permissions"},
      {at: T("01:40.000"), text: "Orchestrator → data: edit", assignment: {agent: "data", task_id: "t1", operations: "read_file, update_file"}},
      {at: T("01:50.000"), text: "Runner result: FAIL (first failed phase: tests)"},
      {at: T("01:55.000"), text: "Orchestrator → data: repair", assignment: {agent: "data", task_id: "t2", operations: "update_file"}},
      {at: T("02:05.000"), text: "Runner result: PASS"},
      {at: T("02:10.000"), text: "Completed: Draft PR created. The merge remains a human decision."},
      {at: T("02:14.000"), text: "Operational Root revoked at the end of execution"}],
    gateway_decisions: [
      {at: T("00:05.000"), agent: "orchestrator", tool: "read_file", decision: "allow", phase: "planning", resource: "r0", verification_ms: 40, opa_ms: 3},
      {at: T("01:41.000"), agent: "data", tool: "update_file", decision: "allow", resource: "r1", verification_ms: 50, opa_ms: 4,
        reverification_ms: 20, gateway_timing: {vp_size_bytes: 9000, disclosed_permission_count: 2, total_ms: 80}},
      {at: T("01:42.000"), agent: "data", tool: "update_file", decision: "deny", resource: "r2", verification_ms: null, opa_ms: 2}],
    model_calls: [
      {at: T("00:01.000"), phase: "planning", provider: "anthropic", model: "claude-sonnet-5-5", ok: true, ms: 12,
        input_tokens: 1000, output_tokens: 50, cached_tokens: null, thinking_tokens: null, total_tokens: 1050, finish: "STOP",
        provider_usage: {input_tokens: 1000, output_tokens: 50, cache_read_input_tokens: 0, cache_creation_input_tokens: 0}},
      {at: T("00:02.000"), phase: "planning", provider: "anthropic", model: "claude-sonnet-5-5", ok: false, layer: "provider",
        ms: 5, error: "overloaded", provider_category: "provider_unavailable"},
      {at: T("00:03.000"), phase: "backend", provider: "anthropic", model: "claude-sonnet-5-5", ok: false, layer: "budget",
        ms: 1, error: "Gemini request budget NO-GO"}],
    provider_events: [{at: T("00:02.100"), event: "provider_retry", delay_ms: 2000, category: "provider_unavailable"}],
    model_usage_summary: {calls_started: 2, max_calls: 160, reported_total_tokens: 1050, max_reported_tokens: 1000000,
      provider_attempts: 2},
    runner_runs: [{at: T("01:50.000"), status: "fail", failed_phase: "tests", duration_ms: 1200},
      {at: T("02:05.000"), status: "pass", failed_phase: null, duration_ms: 1100}],
    pull_request: {number: 7}, result: {status: "completed", pr_created: true},
    ...overrides
  };
  session.experiment_manifest = buildManifest({session, request: {id: "req-1", requirement: session.requirement},
    labels: validateExperimentLabels({campaign_id: "pilot-1", repetition: 2, run_class: "validation"}),
    limits: {session: {max_calls: 160}}, envVars: {DELEMAS_EXPERIMENT_TIMING: "1", DELEMAS_SCRIPTED_PROVIDER: "anthropic"}});
  return session;
}
const events = [
  {event: "credential_lifecycle_timing", mechanism: "capagent", op: "issue_root", ms: 30, ok: true, permissions: 3, credential_bytes: 2000},
  // The IPC line at 1004 ms is inside the MCP call that ends at 1009 ms (9 ms long): one operation.
  {event: "native_crypto_ipc_timing", operation: "issue_child", ok: true, round_trip_ms: 5, permissions: 2, credential_bytes: 1500, t_ms: 1004},
  {event: "mcp_crypto_timing", operation: "issue_child", ok: true, total_ms: 9, permissions: 2, t_ms: 1009},
  // An MCP call with no IPC line inside it (worker wallet lines are not collected): its own operation.
  {event: "mcp_crypto_timing", operation: "issue_child", ok: true, total_ms: 7, permissions: 1, credential_bytes: 900, t_ms: 3000},
  // An owner IPC operation outside any MCP call: its own operation.
  {event: "native_crypto_ipc_timing", operation: "create_presentation", ok: true, round_trip_ms: 3, permissions: 2,
    disclosed_permissions: 1, evidence_bytes: 800, t_ms: 2000},
  {event: "credential_lifecycle_timing", mechanism: "capagent", op: "revoke_root", ms: 12, ok: true}];

test("experiment labels: strict, default never 'final', no free-form fields", () => {
  assert.deepEqual(validateExperimentLabels(undefined), {run_class: "unspecified"});
  assert.equal(validateExperimentLabels({run_class: "final", repetition: 0}).run_class, "final");
  for (const bad of [{run_class: "best"}, {campaign_id: "a b"}, {repetition: -1}, {approved: true},
    {note: "x\ny"}, {expected_outcome: "pass"}, "x", []])
    assert.throws(() => validateExperimentLabels(bad), /Invalid experiment/u, JSON.stringify(bad));
});

test("manifest records the effective configuration and no secrets", () => {
  const s = fixture();
  const m = s.experiment_manifest;
  assert.equal(m.schema, "delemas-experiment-manifest/v1");
  assert.equal(m.mechanism.id, "capagent");
  assert.equal(m.mechanism.capagent_upstream_revision, "b".repeat(40));
  assert.equal(m.model.responses, "scripted-through-provider-adapter");
  assert.equal(m.requirement.sha256.length, 64);
  assert.equal(JSON.stringify(m).includes("Add a genre filter"), false, "requirement text not copied");
  assert.equal(m.instrumentation.experiment_timing, true);
  assert.deepEqual(m.scripted_overrides, {DELEMAS_SCRIPTED_PROVIDER: "anthropic"});
  assert.match(m.implementation.digest.sha256, /^[a-f0-9]{64}$/u);
  const sw = effectiveSwitches({ANTHROPIC_API_KEY: "sk-ant-secret-value", DELEMAS_BATCH_WRITES: "0"});
  assert.equal(JSON.stringify(sw).includes("sk-ant"), false);
  assert.equal(sw.optimizations.batch_writes, false);
  assert.equal(implementationDigest().sha256, implementationDigest().sha256, "deterministic");
  assert.equal(canonicalJson({b: 1, a: [2, {d: 1, c: 2}]}), '{"a":[2,{"c":2,"d":1}],"b":1}');
  const ch = snapshotCharacterization({files: ["a.js", "b/c.js", "d.md"], directories: ["", "b"]}, {size: 12});
  assert.deepEqual([ch.tracked_files, ch.directories, ch.files_by_extension.js, ch.repository_size_kib], [3, 1, 2, 12]);
  assert.equal(ch.lines_of_code, null);
});

test("collector: allowlisted events only, sanitised, attributed to the single live session", () => {
  assert.equal(parseTimingLine('{"event":"something_else","ms":1}'), null);
  assert.equal(parseTimingLine("not json"), null);
  const e = parseTimingLine(JSON.stringify({event: "native_crypto_ipc_timing", operation: "issue_child", round_trip_ms: 4.2,
    presentation: "eyJhbGciOiJ.secret.value with spaces and ~", nested: {us: 3, token: "x".repeat(500)}}));
  assert.equal(e.round_trip_ms, 4.2);
  assert.equal("presentation" in e, false, "free text with unusual characters dropped");
  assert.deepEqual(e.nested, {us: 3});
  assert.deepEqual(sanitizeEvent({A: 1, ok_key: true}), {ok_key: true});
  const c = new ExperimentCollector();
  c.begin("s-1");
  c.observeLine(JSON.stringify({event: "credential_lifecycle_timing", op: "issue_root", ms: 3}));
  c.begin("s-2");
  c.observeLine(JSON.stringify({event: "credential_lifecycle_timing", op: "issue_root", ms: 4}));
  const one = c.end("s-1"), two = c.end("s-2");
  assert.equal(one.events.length, 1);
  assert.equal(one.ambiguous_events, 1, "a line seen while two sessions were live is not attributed");
  assert.equal(two.events.length, 0);
  assert.equal(c.end("s-3").collected, false);
  assert.equal(one.collected, false, "streams not hooked (timing off): nothing was collected, whatever was observed");
});

test("collector stream hook passes output through unchanged", () => {
  const written = [];
  const stream = {write(chunk) { written.push(String(chunk)); return true; }};
  const c = new ExperimentCollector();
  c.install([stream]);
  c.begin("s-x");
  stream.write('{"event":"a2a_timing","wall_ms":5}\n{"event":"a2a');
  stream.write('_timing","wall_ms":6}\n');
  assert.deepEqual(written, ['{"event":"a2a_timing","wall_ms":5}\n{"event":"a2a', '_timing","wall_ms":6}\n']);
  assert.deepEqual(c.end("s-x").events.map(x => x.wall_ms), [5, 6]);
  c.uninstall();
});

test("outcome: workflow, failures and interruptions classified; acceptance kept separate", () => {
  assert.equal(classifyOutcome(fixture()).category, "completed_draft_pr");
  const cases = [
    [{phase: "failed", provider_failure: {category: "provider_unavailable", phase: "planning"}}, "provider_failure"],
    [{phase: "failed", error: "Execution stopped: the tests still fail after 3 repair attempts, the session limit."}, "recovery_exhaustion"],
    [{phase: "failed", error: "Execution stopped: Gitea request failed: The operation was aborted due to timeout"}, "infrastructure_failure"],
    [{phase: "failed", error: "The proposal has expired"}, "credential_expiry"],
    [{phase: "failed", error: "an agent ended its Task without completing it"}, "model_failure"],
    [{phase: "failed", approval: undefined, proposal: null, error: "planner refused", log: []}, "planning_failure"],
    [{phase: "stopped"}, "user_interruption"],
    [{phase: "stopped", approval: undefined}, "user_rejected_proposal"],
    [{phase: "interrupted"}, "console_restart"],
    [{phase: "executing"}, "in_progress"],
    [{phase: "completed", pull_request: null}, "completed_without_draft_pr"],
    // Real stop message of a verified Runner FAIL (scripted validation battery).
    [{phase: "failed", error: "Execution stopped: the tests did not complete successfully, so the Draft PR was not created — Cause: Gateway: run_tests by test authorized, tests did not pass (verified Runner FAIL)",
      runner_runs: [0, 1, 2].map(i => ({at: `2026-12-09T10:0${i}:00.000Z`, status: "fail", failed_phase: "tests"}))}, "recovery_exhaustion"],
    [{phase: "failed", error: "Execution stopped: the tests did not complete successfully — Cause: verified Runner FAIL",
      runner_runs: undefined, log: [{at: "2026-12-09T10:00:00.000Z", text: "Runner result: FAIL (first failed phase: tests)"}]}, "runner_failure"]];
  for (const [o, expected] of cases) assert.equal(classifyOutcome(fixture(o)).category, expected, expected);
  const truncated = fixture({phase: "failed", error: "Gemini request budget NO-GO",
    model_calls: [{phase: "backend", ok: true, finish: "MAX_TOKENS"}]});
  assert.equal(classifyOutcome(truncated).category, "model_failure");
  const exhausted = fixture({phase: "failed", error: "Gemini request budget NO-GO", model_calls: [],
    model_usage_summary: {calls_started: 160, max_calls: 160, reported_total_tokens: 5, max_reported_tokens: 1000000}});
  assert.equal(classifyOutcome(exhausted).category, "budget_exhaustion");
  const w = classifyOutcome(fixture()).workflow;
  assert.deepEqual([w.draft_pr, w.runner_runs, w.runner_final_status, w.runner_fail_count], [true, 2, "pass", 1]);
  assert.equal(runnerRuns({log: [{at: "x", text: "Runner result: FAIL (first failed phase: build)"}]})[0].failed_phase, "build");
  assert.deepEqual(validateAcceptance({verdict: "accepted", method: "independent_tests", spec: "AS-1"}, new Date(0)),
    {verdict: "accepted", method: "independent_tests", spec: "AS-1", note: null, recorded_at: "1970-01-01T00:00:00.000Z"});
  for (const bad of [{verdict: "pass", method: "engineer_review"}, {verdict: "accepted", method: "model"}, {verdict: "accepted", method: "engineer_review", x: 1}])
    assert.throws(() => validateAcceptance(bad), /Invalid acceptance/u);
});

test("outcome: the gate's recorded stop names the limit; older records are inferred or left open", () => {
  const stopped = (cause, extra = {}) => fixture({phase: "failed", error: "an agent ended its Task without completing it",
    model_usage_summary: {calls_started: 90, max_calls: 160, reported_total_tokens: 1240000, max_reported_tokens: 1250000,
      stop: {cause, phase: "backend", calls_started: 90}}, ...extra});
  const expected = {session_calls: "budget_exhaustion", session_tokens: "budget_exhaustion", phase_calls: "budget_exhaustion",
    phase_tokens: "budget_exhaustion", call_tokens: "budget_exhaustion", response_size: "budget_exhaustion",
    answer_truncated: "model_failure", answer_blocked: "model_failure", write_proposal_refused: "model_failure",
    call_timeout: "provider_failure", provider_error: "provider_failure", usage_missing_or_invalid: "provider_failure"};
  for (const [cause, category] of Object.entries(expected)) {
    const o = classifyOutcome(stopped(cause));
    assert.deepEqual([o.category, o.cause, o.cause_source], [category, cause, "recorded"], cause);
  }
  // Other calls started after the refusal: the session ended for another reason.
  const later = stopped("phase_tokens");
  later.model_usage_summary.calls_started = 95;
  assert.equal(classifyOutcome(later).cause, undefined);
  // A provider failure and an Orchestrator blockage keep their own class.
  assert.equal(classifyOutcome(stopped("provider_error", {provider_failure: {category: "provider_unavailable", phase: "backend"}})).category,
    "provider_failure");
  assert.equal(classifyOutcome(stopped("session_tokens", {execution_stop: {kind: "orchestrator_blocked"}})).category, "orchestrator_blocked");

  // Older records: the answer that crossed a ceiling is not in the counters.
  const limits = {session: {max_calls: 160, max_reported_tokens: 1250000},
    phases: {"adaptive-execution": {maxCalls: 27, maxReportedTokens: 650000, maxPerCallTokens: 48000}}};
  const old = (calls, extra = {}) => Object.assign(fixture({phase: "failed", error: "Gemini request budget NO-GO", provider_events: [],
    model_usage_summary: undefined, model_calls: calls.map(([phase, total_tokens]) => ({phase, ok: true, finish: "STOP", total_tokens})),
    ...extra}), {experiment_manifest: {limits}});
  const of = s => { const o = classifyOutcome(s); return [o.category, o.cause_source, /: (.*)$/u.exec(o.evidence)?.[1]]; };
  assert.deepEqual(of(old([["backend", 1240000], ["backend", 20000]])), ["budget_exhaustion", "inferred", "session_tokens"]);
  assert.deepEqual(of(old(Array(21).fill(["adaptive-execution", 31000]))), ["budget_exhaustion", "inferred", "phase_tokens"]);
  assert.deepEqual(of(old([["adaptive-execution", 49000]])), ["budget_exhaustion", "inferred", "call_tokens"]);
  assert.deepEqual(of(old(Array(27).fill(["adaptive-execution", 10]))), ["budget_exhaustion", "inferred", "phase_calls"]);
  // Nothing in the record establishes the cause: it is not guessed.
  assert.deepEqual(of(old([["adaptive-execution", 20000]])).slice(0, 2), ["other", "undetermined"]);
  // A per-Task turn limit is known only from the role event.
  const task = fixture({phase: "failed", error: "an agent ended its Task without completing it"});
  const role = failure_category => [{event: "adk_role_timing", role: "backend", outcome: "failed", failure_category}];
  assert.equal(classifyOutcome(task, role("model_turn_budget")).category, "budget_exhaustion");
  assert.equal(classifyOutcome(task, role("controlled_tool_failures")).category, "model_failure");
});

test("metrics: durations by clock, attempts vs logical calls, synthetic usage never priced, no double counting", () => {
  const s = fixture();
  const d = phaseDurations(s).wall;
  assert.deepEqual([d.total_ms, d.planning_ms, d.approval_wait_ms, d.execution_ms, d.finalization_ms],
    [134000, 20000, 70000, 39000, 4000]);
  assert.equal(phaseDurations(s).monotonic, null, "no timeline: monotonic values unavailable, not zero");
  const sum = summarizeSession(s, {events, collected: true});
  assert.equal(sum.model.logical_calls, 2);
  assert.equal(sum.model.physical_attempts, 2);
  assert.equal(sum.model.failed_attempts, 1);
  assert.equal(sum.model.budget_refusals, 1);
  assert.equal(sum.model.retries, 1);
  assert.equal(sum.model.retry_delay_ms, 2000);
  assert.equal(sum.model.cost.estimated_cost_usd, null, "scripted usage is synthetic");
  assert.equal(sum.model.cost.attempts_synthetic, 2);
  assert.deepEqual(sum.model.thinking_tokens, {sum: null, known: 0, unknown: 1}, "Claude thinking unknown, never 0");
  const rows = modelInvocations(s);
  assert.equal(rows[0].thinking_included_in_output, true);
  assert.equal(sum.authorization.approved_permissions, 3);
  assert.equal(sum.authorization.denied, 1);
  assert.equal(sum.authorization.exercised_permissions_distinct, 1, "the Planning read (preliminary Root) is not an exercised approved permission");
  assert.equal(sum.authorization.planning_decisions, 1);
  // Timing off: no phase tag on the Planning decision; the approval time still identifies it.
  const untagged = fixture({gateway_decisions: s.gateway_decisions.map(({phase, ...d}) => d)});
  const sumOff = summarizeSession(untagged, {events: [], collected: false});
  assert.equal(sumOff.authorization.planning_decisions, 1);
  assert.equal(sumOff.authorization.exercised_permissions_distinct, 1);
  assert.equal(sumOff.completeness.timing_events, false);
  assert.equal(sumOff.credentials.children_issued, null, "nothing collected: unknown, not zero");
  // An older event file says collected, but the manifest records timing off: not complete.
  const off = fixture(); off.experiment_manifest = {...off.experiment_manifest,
    instrumentation: {...(off.experiment_manifest?.instrumentation ?? {}), experiment_timing: false}};
  const sumOld = summarizeSession(off, {events: [], collected: true});
  assert.equal(sumOld.completeness.timing_events, false);
  assert.equal(sumOld.completeness.complete, false);
  assert.equal(sum.authorization.verification_ms.count, 2);
  assert.equal(sum.authorization.revalidations, 1);
  assert.equal(sum.credentials.children_issued, 2, "an MCP call and the IPC line it encloses are one operation; a lone MCP call counts");
  assert.deepEqual([sum.credentials.child_credential_bytes.min, sum.credentials.child_credential_bytes.max], [900, 1500],
    "the enclosed IPC line supplies the size its MCP call lacks");
  assert.equal(sum.credentials.presentations_created, 1);
  assert.equal(sum.credentials.roots_issued, 1);
  assert.equal(sum.credentials.capagent.root_bundles, 1);
  assert.equal(sum.credentials.capagent.root_individual_capabilities, 3, "one bundle, three capability groups");
  assert.equal(sum.tasks.count, 2);
  assert.equal(sum.tasks.repair_tasks, 1);
  assert.equal(sum.tasks.recovery_attempts, 1);
  const real = fixture({scripted_provider: undefined, mode: "live"});
  const realSum = summarizeSession(real, {events: [], collected: false});
  assert.equal(realSum.model.cost.estimated_cost_usd, (1000 * 2 + 50 * 10) / 1e6);
  assert.equal(realSum.model.cost.attempts_unknown_usage, 1, "the failed attempt has unknown usage, not zero cost");
  assert.equal(realSum.model.cost.estimate_complete, false);
  assert.equal(realSum.credentials.children_issued, null, "not collected is null, not zero");
  assert.equal(realSum.completeness.complete, false);
});

test("export: versioned bundle, integrity verified, tampering detected, secrets refused, CSV keyed", () => {
  const s = fixture();
  const bundle = buildExport({session: s, eventsBundle: {events, collected: true}, generatedAt: new Date(0)});
  assert.deepEqual(validateExportShape(bundle), []);
  assert.equal(bundle.synthetic, true);
  assert.match(bundle.synthetic_note, /SYNTHETIC/u);
  assert.deepEqual(verifyExport(bundle), {ok: true});
  const tampered = structuredClone(bundle); tampered.summary.model.logical_calls = 99;
  assert.equal(verifyExport(tampered).ok, false);
  assert.equal(JSON.stringify(bundle).includes("Add a genre filter"), false, "no requirement text");
  assert.equal(JSON.stringify(bundle).includes("Proposal ready"), false, "no log text");
  // Error text is never exported; a secret in an exported field refuses the whole export.
  const quiet = fixture({model_calls: [{at: T("00:01.000"), ok: false, layer: "provider", error: "AIza" + "x".repeat(35)}]});
  assert.equal(JSON.stringify(buildExport({session: quiet})).includes("AIza"), false);
  const leaky = fixture({model_calls: [{at: T("00:01.000"), ok: true, tools: ["sk-ant-" + "y".repeat(20)]}]});
  assert.throws(() => buildExport({session: leaky}), /secret/u);
  const csv = toCsv(bundle.model_invocations, {session_id: s.id, mechanism: "capagent"});
  const [header, first] = csv.trim().split("\n");
  assert.ok(header.startsWith("session_id,mechanism,index"));
  assert.ok(first.startsWith("s-0123456789ab,capagent,0"));
  assert.equal(toCsv([{a: 'x,"y"', b: null}]), 'a,b\n"x,""y""",\n');
  const row = sessionRow(bundle);
  assert.equal(row.mechanism, "capagent");
  assert.equal(row.run_class, "validation");
  assert.equal(row.campaign_id, "pilot-1");
  assert.equal(row.estimated_cost_usd, null);
  assert.equal(row.model, s.model_config.model, "the model id, not the usage summary");
  // The configuration digest ignores the mechanism (for paired comparisons) but not the model.
  const other = fixture({delegation_mechanism: "delemas", delegation_mechanism_revision: undefined});
  assert.equal(configurationDigest(other.experiment_manifest), configurationDigest(s.experiment_manifest));
  const otherModel = fixture({model_config: {...s.model_config, model: "claude-opus-5-5"}});
  assert.notEqual(configurationDigest(otherModel.experiment_manifest), configurationDigest(s.experiment_manifest));
});

test("descriptive statistics: missing values are reported, not zero", () => {
  assert.deepEqual(stats([1, 2, 3, null, 4]), {count: 4, missing: 1, mean: 2.5, median: 2.5, sd: 1.291, min: 1, max: 4, sum: 10,
    p90: null, p95: null});
  assert.deepEqual(stats([null]), {count: 0, missing: 1, mean: null, median: null, sd: null, min: null, max: null, sum: null,
    p90: null, p95: null});
  // Nearest-rank percentiles from 10 samples on.
  const twenty = stats(Array.from({length: 20}, (_, i) => i + 1));
  assert.equal(twenty.p90, 18); assert.equal(twenty.p95, 19);
});

test("session manager: manifest at start, failed Planning still finalized, exported and acceptable", async () => {
  const {mkdtempSync, rmSync, existsSync, readFileSync} = await import("node:fs");
  const {join} = await import("node:path");
  const {tmpdir} = await import("node:os");
  const {EngineerSessions} = await import("../src/sessions.mjs");
  const stateDir = mkdtempSync(join(tmpdir(), "exp-sess-"));
  const collector = new ExperimentCollector();
  const s = new EngineerSessions({config: {stateDir, configDir: stateDir},
    core: {engineer: {ok: true}, verifierInstance: {}, credentials: {}},
    gitea: {repositoryDetail: async () => { throw Error("Gitea request failed: offline test"); }}, store: {}, opa: {},
    experimentCollector: collector});
  const request = {id: "00000000-0000-4000-8000-000000000001", requirement: "Add a filter to the list view.",
    repository: {owner: "acme", name: "app"}, base_sha: "a".repeat(40)};
  try {
    assert.throws(() => s.start({request, mode: "scripted", username: "u", userRecord: {}, experiment: {run_class: "best"}}),
      /Invalid experiment/u, "invalid labels refuse the start");
    const session = s.start({request, mode: "scripted", username: "u", userRecord: {},
      experiment: {campaign_id: "synthetic-check", run_class: "validation", repetition: 1}});
    assert.equal(session.experiment_manifest.experiment.campaign_id, "synthetic-check");
    assert.equal(session.experiment_manifest.model.responses, "scripted");
    assert.equal(collector.isCollecting(session.id), true);
    for (let i = 0; i < 50 && !existsSync(join(stateDir, "sessions", session.id, "experiment-events.json")); i++)
      await new Promise(r => setTimeout(r, 20));
    assert.equal(collector.isCollecting(session.id), false, "collection ended with the failed Planning");
    const summary = s.experimentSummary(session.id);
    assert.equal(summary.outcome.category, "infrastructure_failure");
    assert.equal(summary.outcome.stage, "planning");
    const bundle = s.exportSession(session.id);
    assert.equal(bundle.schema, "delemas-session-export/v2");
    assert.equal(bundle.synthetic, true);
    assert.equal(JSON.stringify(bundle).includes("Add a filter"), false);
    const acc = s.setAcceptance(session.id, {verdict: "not_assessed", method: "engineer_review"});
    assert.equal(acc.verdict, "not_assessed");
    assert.equal(JSON.parse(readFileSync(join(stateDir, "sessions", session.id, "session.json"), "utf8")).acceptance.verdict,
      "not_assessed");
    assert.equal(s.get(session.id).experiment_manifest.experiment.campaign_id, "synthetic-check", "manifest unchanged");
  } finally { await new Promise(r => setTimeout(r, 80)); rmSync(stateDir, {recursive: true, force: true}); }
});

test("export v2: DeleMAS evidence metrics reported, null for CapAgent, v1 bundles still readable", () => {
  const T0 = "2026-12-09T10:01:41.000Z";
  const events = [
    {event: "native_crypto_ipc_timing", at: T0, operation: "create_presentation", ok: true, round_trip_ms: 3, t_ms: 10,
      disclosed_permissions: 2, evidence_bytes: 4500, depth: 1, metadata_witnesses: 2, permission_witnesses_leaf: 2,
      ancestor_permissions: 1, permission_witnesses_ancestor: 1},
    {event: "vc_verification_timing", at: T0, ok: true, permissions: 2, crypto: {ancestor_coverage: {calls: 1, us: 6.5}},
      membership_checks: {total: 6, metadata: 2, leaf_permission: 2, ancestor_permission: 2}},
    {event: "credential_op_timing", at: T0, op: "issue_child_phases", ancestor_selection_ms: 0.012}];
  const delemas = summarizeSession(fixture({delegation_mechanism: "delemas"}), {events, collected: true}).credentials;
  assert.equal(delemas.presentation_evidence.ancestor_permissions.median, 1);
  assert.equal(delemas.presentation_evidence.metadata_witnesses.median, 2);
  assert.equal(delemas.verification_membership_checks.total.median, 6);
  assert.equal(delemas.verification_membership_checks.ancestor_permission.median, 2);
  assert.equal(delemas.verification_membership_checks.ancestor_coverage_us.median, 6.5);
  assert.equal(delemas.issuance_ancestor_selection_ms.median, 0.012);
  const capagent = summarizeSession(fixture(), {events, collected: true}).credentials;
  assert.equal(capagent.presentation_evidence, null);
  assert.equal(capagent.verification_membership_checks, null);
  assert.equal(capagent.issuance_ancestor_selection_ms, null);
  const row = sessionRow(buildExport({session: fixture(), eventsBundle: {events, collected: true}, generatedAt: new Date(0)}));
  for (const k of ["ancestor_permissions_median", "membership_checks_median", "ancestor_coverage_us_median", "ancestor_selection_ms_median"])
    assert.equal(row[k], null, k);
  // A historical v1 bundle keeps verifying and validating.
  const v2 = buildExport({session: fixture({delegation_mechanism: "delemas"}), eventsBundle: {events, collected: true}, generatedAt: new Date(0)});
  assert.equal(v2.schema, "delemas-session-export/v2");
  assert.equal(verifyExport(v2).ok, true);
  const v1 = structuredClone(v2);
  v1.schema = "delemas-session-export/v1";
  assert.deepEqual(validateExportShape(v1), []);
  assert.equal(verifyExport(v1).ok, false, "bundle digest covers the schema field");
});

test("outcome: an Orchestrator blockage after a Runner PASS is not a test failure nor 'other'", async () => {
  const {classifyOutcome, OUTCOME_CATEGORIES} = await import("../src/experiment/outcome.mjs");
  for (const c of ["orchestrator_blocked", "readiness_rejected", "root_retirement_failure"]) assert.ok(OUTCOME_CATEGORIES.includes(c));
  const log = [{text: "Tests started in the Runner on commit 63cd6e5b9565"}, {text: "Runner result: PASS"},
    {text: "Error: Execution stopped: the tests did not complete successfully, so the Draft PR was not created and the Root has been revoked"}];
  const base = {phase: "failed", approval: {at: "x"}, proposal: {permissions: []}, log, runner_runs: [{status: "pass"}],
    error: log.at(-1).text.slice(7)};
  // New records: structured stop cause.
  const now = classifyOutcome({...base, execution_stop: {kind: "orchestrator_blocked", last_runner_result: "pass", reason: "no PASS evidence"}});
  assert.equal(now.category, "orchestrator_blocked");
  assert.equal(now.stop.last_runner_result, "pass");
  assert.equal(now.workflow.runner_final_status, "pass");
  // Historical record (like the observed session): inferred from the last decision.
  const old = classifyOutcome({...base, model_calls: [{phase: "adaptive-execution", preview: '{"action":"blocked","reason":"Task-6 (run_tests) completed, but no independently'}]});
  assert.equal(old.category, "orchestrator_blocked");
  assert.equal(old.stop.inferred, true);
  assert.equal(classifyOutcome({...base, execution_stop: {kind: "readiness_rejected"}}).category, "readiness_rejected");
  assert.equal(classifyOutcome({...base, execution_stop: {kind: "root_retirement_unconfirmed"}}).category, "root_retirement_failure");
});

test("execution stop cause distinguishes blockage, readiness rejection and test failure", async () => {
  const {executionStopOf} = await import("../src/sessions.mjs");
  const blocked = Object.assign(Error("PR forbidden without latest independently completed Test (adaptive work ended as owner_adaptive_work_blocked)"),
    {adaptive: {status: "owner_adaptive_work_blocked", reason: "x"}});
  assert.deepEqual(executionStopOf({error: blocked, log: [{text: "Runner result: PASS"}]}),
    {kind: "orchestrator_blocked", last_runner_result: "pass", runner_runs: 1, reason: "x"});
  assert.equal(executionStopOf({error: Error("Authority-only adaptive work loop: independent current Test proof missing"), log: []}).kind,
    "readiness_rejected");
  assert.equal(executionStopOf({error: Error("Test run did not pass after the repair budget of 2 verified Test failures was used"),
    log: [{text: "Runner result: FAIL (first failed phase: unit_tests)"}]}).kind, "test_failure");
  assert.equal(executionStopOf({error: Error("x"), log: [], providerFailure: {category: "overloaded"}}).kind, "provider_failure");
});

test("verification groups keep batch reuse apart from real verifications; Runner phases and completeness per category", async () => {
  const {summarizeSession, runnerPhaseSummary} = await import("../src/experiment/metrics.mjs");
  const at = "2026-12-14T16:05:00.000Z";
  const session = {id: "s-000000000001", phase: "failed", mode: "real", delegation_mechanism: "delemas",
    created_at: "2026-12-14T16:02:00.000Z", approval: {at: "2026-12-14T16:02:52.000Z", permission_count: 3},
    log: [{at, text: "Runner result: PASS"}],
    runner_runs: [{at, status: "pass", tested_commit_sha: "a".repeat(40)}],
    model_calls: [{at, layer: "provider", ok: true, input_tokens: 10, output_tokens: 5, total_tokens: 15, ms: 100},
      {at, layer: "provider", ok: true, input_tokens: 20, output_tokens: 5, total_tokens: 25, ms: 100}],
    gateway_decisions: [
      {at, decision: "allow", tool: "read_file", verification_ms: 120},
      {at, decision: "allow", tool: "update_file", verification_ms: 900, batch_verification: "performed", write_batch_id: "w"},
      {at, decision: "allow", tool: "update_file", verification_ms: 0.1, batch_verification: "reused", write_batch_id: "w"},
      {at, decision: "allow", tool: "update_file", verification_ms: 0.12, batch_verification: "reused", write_batch_id: "w"}],
    experiment_manifest: {instrumentation: {experiment_timing: true}, timestamps: {created_at: "x", ended_at: null}}};
  const events = [{event: "runner_phase_timing", tested_commit_sha: "a".repeat(40), status: "pass", ingested: true,
    phases: [{phase: "dependency_install", command_ms: 6000}, {phase: "unit_tests", command_ms: 2000}], total_ms: 9000}];
  const s = summarizeSession(session, {events, collected: true, dropped_events: 0, ambiguous_events: 0});
  const g = s.authorization.verification_groups;
  assert.equal(g.individual.count, 1); assert.equal(g.individual.median, 120);
  assert.equal(g.batch_initial.count, 1); assert.equal(g.batch_initial.median, 900);
  assert.equal(g.batch_reused.count, 2);
  assert.equal(s.authorization.verification_ms.count, 4, "the historical aggregate is kept");
  assert.equal(s.model.logical_calls, 2); assert.match(s.model.logical_calls_source, /derived/u);
  assert.equal(s.model.reported_total_tokens, 40);
  assert.equal(s.runner_phases.executions, 1);
  assert.equal(s.runner_phases.per_phase_ms.dependency_install.median, 6000);
  assert.equal(s.runner_phases.per_execution[0].matched_run, true);
  const c = s.completeness.categories;
  assert.equal(c.runner_events.status, "collected");
  assert.equal(c.native_verifier_events.status, "not_collected");
  assert.equal(c.repository_change.status, "not_applicable");
  assert.equal(s.completeness.required_available, false, "the native verifier lines are still missing");
  assert.equal(runnerPhaseSummary([], []).executions, 0);
});
