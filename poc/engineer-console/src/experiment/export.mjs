/**
 * Versioned experimental export of one session (delemas-session-export/v2;
 * v1 bundles remain readable and keep their meaning: v2 only adds DeleMAS
 * evidence columns and summaries, null for other mechanisms)
 * and its CSV tables. Pure functions over the stored session record, its
 * collected timing events and optional ingested container-log events.
 *
 * Excluded by construction: the requirement text (only its hash), log text,
 * model previews, resource URIs of Planning reads beyond tool and decision,
 * credential or presentation material, keys and tokens. A final secret
 * screen refuses to produce an export if a known key pattern appears.
 */
import {createHash} from "node:crypto";
import {canonicalJson} from "./manifest.mjs";
import {summarizeSession} from "./metrics.mjs";

export const EXPORT_SCHEMA = "delemas-session-export/v2";
/** Earlier schemas accepted when reading and verifying historical bundles. */
export const READABLE_EXPORT_SCHEMAS = Object.freeze(["delemas-session-export/v1", EXPORT_SCHEMA]);
const SECRET_PATTERNS = [/AIza[0-9A-Za-z_-]{20,}/u, /sk-ant-[0-9A-Za-z_-]{8,}/u, /-----BEGIN [A-Z ]*PRIVATE KEY-----/u,
  /eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]{10,}/u, /gh[pousr]_[0-9A-Za-z]{20,}/u];
const sha = v => createHash("sha256").update(canonicalJson(v)).digest("hex");

/** Session-level facts safe to export (no free text). */
function sessionFacts(session) {
  return {id: session.id, phase: session.phase, mode: session.mode, created_at: session.created_at,
    mechanism: session.delegation_mechanism ?? "delemas", repository: session.repository ?? null,
    base_revision: session.base_sha ?? null, work_branch: session.work_branch ?? null,
    model_config: session.model_config ?? null, scripted_provider: session.scripted_provider ?? null,
    approval: session.approval ? {at: session.approval.at, permission_count: session.approval.permission_count,
      proposal_digest: session.approval.proposal_digest} : null,
    result: session.result ?? null, pull_request: session.pull_request ? {number: session.pull_request.number,
      draft: session.pull_request.draft ?? null} : null,
    provider_failure: session.provider_failure ?? null, acceptance: session.acceptance ?? null,
    error_class: session.error ? "recorded (text not exported)" : null};
}

/** Failure and recovery events (no free text beyond categories). */
function failureEvents(session) {
  const rows = (session.provider_events ?? []).map(e => ({at: e.at, kind: e.event, phase: e.phase ?? null,
    category: e.category ?? null, http_status: e.http_status ?? null, detail: e.reason ?? null}));
  for (const r of session.gateway_rejections ?? []) rows.push({at: r.at, kind: "gateway_rejection", phase: null,
    category: r.reason ?? null, http_status: null, detail: r.tool ?? null});
  if (session.orchestrator_choice_denial) rows.push({at: null, kind: "orchestrator_choice_denial", phase: "execution",
    category: session.orchestrator_choice_denial.check ?? null, http_status: null, detail: null});
  return rows.sort((a, b) => String(a.at).localeCompare(String(b.at)));
}

/** Build the export bundle. Throws if a secret pattern would be exported. */
export function buildExport({session, eventsBundle = {}, ingested = [], generatedAt = new Date()}) {
  const allEvents = [...(eventsBundle.events ?? []), ...ingested.map(e => ({...e, ingested: true}))];
  const summary = summarizeSession(session, {...eventsBundle, events: allEvents});
  const {tables, ...summaryOnly} = summary;
  const sections = {
    manifest: session.experiment_manifest ?? null,
    session: sessionFacts(session),
    summary: summaryOnly,
    model_invocations: tables.model_invocations,
    authorization_decisions: tables.authorization_decisions,
    credential_operations: tables.credential_operations,
    tasks: tables.tasks,
    runner_runs: tables.runner_runs,
    failure_events: failureEvents(session),
    timeline: session.timeline ?? null,
    gateway_prepares: session.gateway_prepares ?? null,
    timing_events: allEvents
  };
  const integrity = {algorithm: "sha256 over canonical JSON (sorted keys)",
    sections: Object.fromEntries(Object.entries(sections).map(([k, v]) => [k, sha(v)]))};
  const bundle = {schema: EXPORT_SCHEMA, generated_at: generatedAt.toISOString(),
    synthetic: summary.responses !== "real",
    synthetic_note: summary.responses !== "real"
      ? "SYNTHETIC VALIDATION DATA: scripted or mocked model responses; token counts are not billable usage" : null,
    ...sections, integrity};
  integrity.bundle_sha256 = sha({...bundle, integrity: {...integrity, bundle_sha256: undefined}});
  const text = JSON.stringify(bundle);
  for (const p of SECRET_PATTERNS) if (p.test(text)) throw Error("Export refused: a secret-like value was found");
  return bundle;
}

/** Verify an export bundle's section and bundle checksums. */
export function verifyExport(bundle) {
  if (!READABLE_EXPORT_SCHEMAS.includes(bundle?.schema) || !bundle.integrity) return {ok: false, reason: "schema"};
  for (const [k, digest] of Object.entries(bundle.integrity.sections))
    if (sha(bundle[k]) !== digest) return {ok: false, reason: `section ${k} changed`};
  const {bundle_sha256, ...rest} = bundle.integrity;
  if (sha({...bundle, integrity: {...rest, bundle_sha256: undefined}}) !== bundle_sha256) return {ok: false, reason: "bundle changed"};
  return {ok: true};
}

/** Minimal structural validation of an export (used by the analysis tool). */
export function validateExportShape(bundle) {
  const errors = [];
  const need = ["manifest", "session", "summary", "model_invocations", "authorization_decisions",
    "credential_operations", "tasks", "runner_runs", "failure_events", "timing_events", "integrity"];
  if (!READABLE_EXPORT_SCHEMAS.includes(bundle?.schema)) errors.push("schema");
  for (const k of need) if (!(k in (bundle ?? {}))) errors.push("missing " + k);
  for (const k of ["model_invocations", "authorization_decisions", "credential_operations", "tasks", "runner_runs", "failure_events", "timing_events"])
    if (bundle && k in bundle && !Array.isArray(bundle[k])) errors.push(k + " not an array");
  if (bundle?.summary && typeof bundle.summary.session_id !== "string") errors.push("summary.session_id");
  return errors;
}

const csvCell = v => {
  if (v === null || v === undefined) return "";
  const s = typeof v === "object" ? JSON.stringify(v) : String(v);
  return /[",\n]/u.test(s) ? `"${s.replace(/"/gu, '""')}"` : s;
};
/** Rows -> CSV with a fixed column order; every row carries the session key columns. */
export function toCsv(rows, keyColumns = {}) {
  const keys = Object.keys(keyColumns);
  const cols = [...keys, ...new Set(rows.flatMap(r => Object.keys(r)))];
  const lines = [cols.join(",")];
  for (const r of rows) lines.push(cols.map(c => csvCell(c in keyColumns ? keyColumns[c] : r[c])).join(","));
  return lines.join("\n") + "\n";
}

/** Flat session row (one per session) for statistical analysis. */
export function sessionRow(bundle) {
  const s = bundle.summary, m = bundle.manifest ?? {};
  const d = s.durations?.wall ?? {}, mo = s.durations?.monotonic ?? {};
  return {
    session_id: s.session_id, campaign_id: m.experiment?.campaign_id ?? null, repetition: m.experiment?.repetition ?? null,
    run_class: s.run_class, synthetic: bundle.synthetic, mechanism: s.mechanism, provider: s.provider, model: s.model_id ?? null,
    reasoning: m.model?.reasoning ? `${m.model.reasoning.parameter}=${m.model.reasoning.value}` : null,
    repository: m.repository ? `${m.repository.owner}/${m.repository.name}` : null,
    base_revision: m.repository?.base_revision ?? null, requirement_id: m.requirement?.external_id ?? null,
    requirement_sha256: m.requirement?.sha256 ?? null, configuration_sha256: configurationDigest(m),
    implementation_digest: m.implementation?.digest?.sha256 ?? null,
    expected_outcome: m.experiment?.expected_outcome ?? null,
    outcome: s.outcome.category, draft_pr: s.outcome.workflow.draft_pr, runner_final: s.outcome.workflow.runner_final_status,
    acceptance: s.acceptance?.verdict ?? "not_assessed",
    total_ms_wall: d.total_ms, planning_ms_wall: d.planning_ms, approval_wait_ms_wall: d.approval_wait_ms,
    execution_ms_wall: d.execution_ms, finalization_ms_wall: d.finalization_ms,
    planning_ms_monotonic: mo?.planning_ms ?? null, execution_handoff_ms_monotonic: mo?.execution_handoff_ms ?? null,
    logical_model_calls: s.model.logical_calls, physical_attempts: s.model.physical_attempts, retries: s.model.retries,
    input_tokens: s.model.input_tokens.sum, output_tokens: s.model.output_tokens.sum,
    cached_tokens: s.model.cached_tokens.sum, thinking_tokens: s.model.thinking_tokens.sum,
    token_usage_source: s.model.usage_source,
    estimated_cost_usd: s.model.cost.estimated_cost_usd, cost_estimate_complete: s.model.cost.estimate_complete,
    approved_permissions: s.authorization.approved_permissions, exercised_permissions: s.authorization.exercised_permissions_distinct,
    gateway_decisions: s.authorization.decisions, gateway_allowed: s.authorization.allowed, gateway_denied: s.authorization.denied,
    verification_ms_median: s.authorization.verification_ms.median, opa_ms_median: s.authorization.opa_ms.median,
    tasks: s.tasks.count, repair_tasks: s.tasks.repair_tasks, recovery_attempts: s.tasks.recovery_attempts,
    runner_runs: s.tasks.runner_runs, children_issued: s.credentials.children_issued,
    presentations_created: s.credentials.presentations_created,
    // v2 (DeleMAS only; null for other mechanisms and for v1 bundles).
    ancestor_permissions_median: s.credentials.presentation_evidence?.ancestor_permissions?.median ?? null,
    membership_checks_median: s.credentials.verification_membership_checks?.total?.median ?? null,
    ancestor_coverage_us_median: s.credentials.verification_membership_checks?.ancestor_coverage_us?.median ?? null,
    ancestor_selection_ms_median: s.credentials.issuance_ancestor_selection_ms?.median ?? null,
    measurement_complete: s.completeness.complete,
    // Trailing columns (same semantic boundaries only; see verification_groups).
    verification_individual_ms_median: s.authorization.verification_groups?.individual?.median ?? null,
    verification_batch_initial_ms_median: s.authorization.verification_groups?.batch_initial?.median ?? null,
    verification_batch_reused: s.authorization.verification_groups?.batch_reused?.count ?? null,
    stop_kind: s.outcome?.stop?.kind ?? null, last_runner_result: s.outcome?.stop?.last_runner_result ?? null,
    runner_total_ms_median: s.runner_phases?.total_ms?.median ?? null,
    required_measurements_available: s.completeness.required_available ?? null
  };
}

/**
 * Digest of the configuration that must match for two sessions to be
 * compared on the mechanism alone: model, reasoning, roles, limits,
 * optimisations, instrumentation, profile and implementation. The mechanism
 * itself is excluded on purpose.
 */
export function configurationDigest(manifest) {
  if (!manifest) return null;
  const {model, limits, optimizations, instrumentation, project_profile, implementation, scripted_overrides} = manifest;
  return createHash("sha256").update(canonicalJson({model: model ? {provider: model.provider, model: model.model,
    reasoning: model.reasoning, roles: model.roles, responses: model.responses} : null, limits, optimizations,
    instrumentation, project_profile, implementation: implementation?.digest?.sha256 ?? null, scripted_overrides}))
    .digest("hex");
}
