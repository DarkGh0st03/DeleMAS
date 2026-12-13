/**
 * Derivation of experimental observations from a stored session record and
 * its collected timing events (Levels 1–3). Pure functions; measurement only.
 *
 * Units: durations in milliseconds (`*_ms`); sizes in bytes (`*_bytes`);
 * tokens as reported (`*_tokens`); costs in USD (`*_usd`). Every derived
 * value says which clock it used: "monotonic" (performance.now() offsets of
 * the session timeline) or "wall" (ISO timestamps, millisecond resolution,
 * subject to clock adjustments). Missing values are null with a reason.
 * Inclusive / nested timings are never added to their parent.
 */
import {groupPermissions} from "../../../packages/capagent-mechanism/src/encoding.mjs";
import {estimateAttemptCost, summarizeCosts, trustedPricing} from "../../../packages/plan-contracts/src/model-pricing.mjs";
import {classifyOutcome, runnerRuns} from "./outcome.mjs";
import {describe, knownSum} from "./stats.mjs";

export const SUMMARY_SCHEMA = "delemas-session-summary/v1";
const ms = (a, b) => (a && b) ? Date.parse(b) - Date.parse(a) : null;
const firstLog = (session, re) => (session.log ?? []).find(l => re.test(l.text ?? ""))?.at ?? null;
const lastLog = (session, re) => [...(session.log ?? [])].reverse().find(l => re.test(l.text ?? ""))?.at ?? null;
const mark = (session, name) => (session.timeline ?? []).find(m => m.mark === name) ?? null;

/** Level 3 phase durations (wall clock always; monotonic when the timeline exists). */
export function phaseDurations(session) {
  const created = session.created_at;
  const proposalReady = firstLog(session, /^Proposal ready:/u);
  const approvalAt = session.approval?.at ?? null;
  const execStart = firstLog(session, /^Starting execution/u);
  const execEnd = lastLog(session, /^(Completed[:,]|Completed without|Error: Execution stopped|Session closed)/u);
  const revoked = lastLog(session, /^Operational Root revoked|^Session closed|^Proposal rejected/u);
  const end = session.log?.at(-1)?.at ?? null;
  const wall = {
    total_ms: ms(created, end), planning_ms: ms(created, proposalReady),
    approval_wait_ms: ms(proposalReady, approvalAt), execution_ms: ms(execStart, execEnd),
    finalization_ms: ms(execEnd, revoked)
  };
  const m = name => mark(session, name)?.t_ms ?? null;
  const d = (a, b) => (a !== null && b !== null) ? Math.round((b - a) * 1000) / 1000 : null;
  const monotonic = session.timeline ? {
    planning_ms: d(m("session_created"), m("proposal_ready")),
    approval_wait_ms: d(m("proposal_ready"), m("approval_received")),
    signature_ms: d(m("approval_received"), m("signature_recorded")),
    execution_handoff_ms: d(m("execution_handoff_started"), m("execution_handoff_returned")),
    revocation_ms: d(m("revocation_started"), m("revocation_done"))
  } : null;
  return {wall, monotonic, notes: [
    "approval_wait_ms is human waiting time (proposal ready -> Engineer submitted the approval)",
    "phase durations are not additive: execution overlaps model calls, Gateway work and Runner runs",
    "wall-clock values derive from ISO timestamps of the activity log; monotonic values need DELEMAS_EXPERIMENT_TIMING=1"]};
}

/** Level 3 model observations: one row per physical attempt (provider layer) or budget-layer refusal. */
export function modelInvocations(session, pricing = trustedPricing()) {
  const synthetic = !!session.scripted_provider;
  const provider = session.model_config?.provider ?? null;
  return (session.model_calls ?? []).map((c, i) => {
    const physical = !c.layer || c.layer === "provider";
    const reported = c.input_tokens !== undefined && c.input_tokens !== null && !c.usage_unavailable;
    const usage_source = synthetic ? "synthetic" : reported ? "provider_reported" : "none";
    const cost = physical ? estimateAttemptCost({provider: c.provider ?? provider, model: c.model, at: c.at, usage_source,
      input_tokens: c.input_tokens ?? null, cached_tokens: c.cached_tokens ?? null, output_tokens: c.output_tokens ?? null,
      thinking_tokens: c.thinking_tokens ?? null, tool_use_prompt_tokens: c.tool_use_prompt_tokens ?? null,
      provider_usage: c.provider_usage ?? null}, pricing) : null;
    return {
      index: i, at: c.at ?? null, layer: physical ? "provider" : "budget", phase: c.phase ?? null, role: c.role ?? null,
      task_id: c.task_id ?? null, provider: c.provider ?? provider, model: c.model ?? null,
      reasoning: c.reasoning ?? (c.thinking_level ? "thinking_level=" + c.thinking_level : null),
      ok: !!c.ok, finish: c.finish ?? null, stop_reason: c.stop_reason ?? null,
      provider_category: c.provider_category ?? null, duration_ms: c.ms ?? null,
      usage_source, input_tokens: c.input_tokens ?? null, cached_tokens: c.cached_tokens ?? null,
      output_tokens: c.output_tokens ?? null, thinking_tokens: c.thinking_tokens ?? null,
      thinking_included_in_output: (c.provider ?? provider) === "anthropic" ? true : (c.provider ?? provider) === "gemini" ? false : null,
      total_tokens: c.total_tokens ?? null,
      cache_read_tokens: c.provider_usage?.cache_read_input_tokens ?? null,
      cache_write_tokens: c.provider_usage?.cache_creation_input_tokens ?? null,
      tools: (c.tools ?? []).join("|") || null,
      cost_status: cost?.status ?? null, estimated_cost_usd: cost?.cost_usd ?? null, price_label: cost?.price_label ?? null
    };
  });
}

function modelSummary(session, rows) {
  const attempts = rows.filter(r => r.layer === "provider");
  const ok = attempts.filter(r => r.ok);
  const retries = (session.provider_events ?? []).filter(e => e.event === "provider_retry");
  const s = session.model_usage_summary ?? null;
  const tokens = k => knownSum(ok.map(r => r[k]));
  return {
    usage_source: session.scripted_provider ? "synthetic" : session.mode === "scripted" ? "none (no model)" : "provider_reported",
    logical_calls: s?.calls_started ?? null,
    physical_attempts: attempts.length, successful_attempts: ok.length, failed_attempts: attempts.length - ok.length,
    budget_refusals: rows.filter(r => r.layer === "budget" && !r.provider_category).length,
    retries: retries.length, retry_delay_ms: knownSum(retries.map(e => e.delay_ms ?? null)).sum,
    records_truncated: s ? (s.provider_attempts ?? attempts.length) > attempts.length : null,
    input_tokens: tokens("input_tokens"), output_tokens: tokens("output_tokens"), cached_tokens: tokens("cached_tokens"),
    thinking_tokens: tokens("thinking_tokens"), reported_total_tokens: s?.reported_total_tokens ?? null,
    model_wait_ms: describe(attempts.map(r => r.duration_ms)),
    cost: summarizeCosts(attempts.map(r => ({status: r.cost_status, cost_usd: r.estimated_cost_usd})))
  };
}

/** Level 2 Gateway decision observations (timings inclusive as recorded by the Gateway). */
export function authorizationRows(session) {
  return (session.gateway_decisions ?? []).map((d, i) => ({
    index: i, at: d.at ?? null, phase: isPlanningDecision(session, d) ? "planning" : "execution", agent: d.agent ?? null,
    tool: d.tool ?? null, decision: d.decision ?? null, reason: d.reason ?? null,
    composite: !!d.composite, permission_count: d.permission_count ?? null,
    verification_ms: d.verification_ms ?? null, opa_ms: d.opa_ms ?? null,
    reverification_ms: d.reverification_ms ?? null, provider_ms: d.provider_ms ?? d.gateway_timing?.provider_ms ?? null,
    total_ms: d.gateway_timing?.total_ms ?? null, batch_verification: d.batch_verification ?? null,
    read_batch: !!d.read_batch_id, write_batch: !!d.write_batch_id,
    vp_size_bytes: d.gateway_timing?.vp_size_bytes ?? null, chain_depth: d.chain_depth ?? d.gateway_timing?.chain_depth ?? null,
    disclosed_permissions: d.gateway_timing?.disclosed_permission_count ?? null
  }));
}

/**
 * A Planning decision runs under the preliminary Root, before the Engineer's approval. The explicit `phase`
 * tag exists only with timing enabled, so the approval time decides otherwise (independent of instrumentation).
 */
export function isPlanningDecision(session, d) {
  if (d.phase === "planning") return true;
  const approvedAt = session.approval?.at;
  if (!approvedAt) return true;
  return typeof d.at === "string" && d.at < approvedAt;
}

function authorizationSummary(session, rows) {
  const allowed = rows.filter(r => r.decision === "allow"), denied = rows.filter(r => r.decision && r.decision !== "allow");
  // Execution only: Planning reads run under the preliminary Root, outside the approved set.
  const exercised = new Set((session.gateway_decisions ?? []).filter(d => d.decision === "allow" && d.resource &&
    !isPlanningDecision(session, d)).map(d => d.tool + " " + d.resource));
  const byTool = {};
  for (const r of rows) byTool[r.tool] = (byTool[r.tool] ?? 0) + 1;
  return {
    proposed_permissions: session.proposal?.permissions?.length ?? null,
    approved_permissions: session.approval?.permission_count ?? null,
    exercised_permissions_distinct: exercised.size,
    exercised_note: "distinct (tool, resource) pairs with an allowed execution decision (Planning reads under the preliminary Root excluded); composite reads count once per decision",
    decisions: rows.length, allowed: allowed.length, denied: denied.length,
    planning_decisions: rows.filter(r => r.phase === "planning").length, decisions_by_tool: byTool,
    rejections_before_decision: (session.gateway_rejections ?? []).length,
    verification_ms: describe(allowed.map(r => r.verification_ms)),
    opa_ms: describe(rows.map(r => r.opa_ms)),
    revalidation_ms: describe(rows.map(r => r.reverification_ms).filter(v => v !== null)),
    revalidations: rows.filter(r => r.reverification_ms !== null).length,
    batch_verifications: rows.filter(r => r.batch_verification).length,
    timing_note: "verification_ms and opa_ms are inclusive Gateway timings per decision; a batch shares one verification"
  };
}

/** Level 1 credential operations from the collected timing events (or ingested logs). */
export function credentialRows(events) {
  const rows = [];
  for (const e of events ?? []) {
    if (e.event === "credential_lifecycle_timing")
      rows.push({at: e.at ?? e.received_at, source: e.event, mechanism: e.mechanism ?? null, operation: e.op ?? null,
        ok: e.ok ?? null, duration_ms: e.ms ?? null, permissions: e.permissions ?? null, disclosed_permissions: null,
        credential_bytes: e.credential_bytes ?? null, evidence_bytes: null,
        depth: null, metadata_witnesses: null, permission_witnesses_leaf: null, ancestor_permissions: null,
        permission_witnesses_ancestor: null, scope: "owner (wallet IPC + chain)"});
    else if (e.event === "native_crypto_ipc_timing" || e.event === "mcp_crypto_timing")
      rows.push({at: e.at ?? e.received_at, source: e.event, mechanism: e.mechanism ?? null, operation: e.operation ?? null,
        ok: e.ok ?? null, duration_ms: e.round_trip_ms ?? e.total_ms ?? null, permissions: e.permissions ?? null,
        disclosed_permissions: e.disclosed_permissions ?? null, credential_bytes: e.credential_bytes ?? null,
        evidence_bytes: e.evidence_bytes ?? null,
        // DeleMAS evidence structure (export v2); null when not reported (other mechanisms, older runs).
        depth: e.depth ?? null, metadata_witnesses: e.metadata_witnesses ?? null,
        permission_witnesses_leaf: e.permission_witnesses_leaf ?? null,
        ancestor_permissions: e.ancestor_permissions ?? null,
        permission_witnesses_ancestor: e.permission_witnesses_ancestor ?? null,
        scope: e.event === "mcp_crypto_timing" ? "MCP worker call, inclusive of the wallet IPC" : "wallet IPC round trip",
        t_ms: Number.isFinite(e.t_ms) ? e.t_ms : null});
  }
  return rows;
}

function credentialSummary(session, events, rows) {
  const mechanism = session.delegation_mechanism ?? "delemas";
  // One operation is counted once. An MCP worker call is inclusive of the wallet operation it performs; an
  // IPC line is the same operation only when an MCP line of the same operation encloses it in time (same
  // monotonic origin). IPC lines outside any MCP call (owner operations) are separate operations.
  const mcp = rows.filter(r => r.source === "mcp_crypto_timing");
  const encloses = (m, r) => m.operation === r.operation && m.t_ms !== null && r.t_ms !== null &&
    m.duration_ms !== null && r.t_ms <= m.t_ms && r.t_ms >= m.t_ms - m.duration_ms;
  const inner = rows.filter(r => r.source === "native_crypto_ipc_timing");
  // An enclosed IPC line adds only the facts its MCP call lacks (sizes, counts); durations stay the MCP ones.
  const merged = mcp.map(m => {
    const r = inner.find(i => encloses(m, i));
    return r ? {...m, ...Object.fromEntries(["permissions", "disclosed_permissions", "credential_bytes", "evidence_bytes",
      "depth", "metadata_witnesses", "permission_witnesses_leaf", "ancestor_permissions", "permission_witnesses_ancestor"]
      .map(k => [k, m[k] ?? r[k]]))} : m;
  });
  const ipc = [...merged, ...inner.filter(r => !mcp.some(m => encloses(m, r)))];
  const collected = (events ?? []).length > 0;
  const count = op => collected ? ipc.filter(r => r.operation === op && r.ok !== false).length : null;
  const lifecycle = rows.filter(r => r.source === "credential_lifecycle_timing");
  const approved = (session.proposal?.permissions ?? []).filter(p => (session.approval?.permission_ids ?? []).includes(p.id));
  let capagent = null;
  if (mechanism === "capagent" && approved.length) {
    try {
      const groups = groupPermissions(approved.map(p => ({operation: p.operation, resource: p.resource})));
      capagent = {root_bundles: 1, root_individual_capabilities: groups.length,
        note: "one bundle (credential) holds one capability per (operation, exact or directory) group, " +
          "up to 15 resource tokens each; a bundle is not one capability"};
    } catch { capagent = {root_bundles: 1, root_individual_capabilities: null, note: "grouping not derivable"}; }
  }
  const verif = (events ?? []).filter(e => e.event === "vc_verification_timing" || e.event === "capagent_verification_timing");
  // DeleMAS-specific evidence metrics (export v2): null, not zero, for other mechanisms.
  const delemas = mechanism === "delemas";
  const only = v => delemas ? v : null;
  const presented = ipc.filter(r => r.operation === "create_presentation");
  const native = verif.filter(e => e.event === "vc_verification_timing" && e.ok !== false);
  const checks = k => describe(native.map(e => e.membership_checks?.[k] ?? null).filter(v => v !== null));
  const phases = (events ?? []).filter(e => e.event === "credential_op_timing" && e.op === "issue_child_phases");
  return {
    mechanism, collected,
    roots_issued: lifecycle.filter(r => r.operation === "issue_root" && r.ok !== false).length || null,
    roots_revoked: lifecycle.filter(r => r.operation === "revoke_root" && r.ok !== false).length || null,
    children_issued: count("issue_child"),
    presentations_created: count("create_presentation"),
    root_credential_bytes: describe(lifecycle.filter(r => r.operation === "issue_root").map(r => r.credential_bytes)),
    child_credential_bytes: describe(ipc.filter(r => r.operation === "issue_child").map(r => r.credential_bytes)),
    presentation_bytes: describe(ipc.filter(r => r.operation === "create_presentation").map(r => r.evidence_bytes)),
    disclosed_permissions: describe(ipc.filter(r => r.operation === "create_presentation").map(r => r.disclosed_permissions)),
    presentation_evidence: only({
      depth: describe(presented.map(r => r.depth)),
      metadata_witnesses: describe(presented.map(r => r.metadata_witnesses)),
      permission_witnesses_leaf: describe(presented.map(r => r.permission_witnesses_leaf)),
      ancestor_permissions: describe(presented.map(r => r.ancestor_permissions)),
      permission_witnesses_ancestor: describe(presented.map(r => r.permission_witnesses_ancestor))
    }),
    verification_membership_checks: only({
      total: checks("total"), metadata: checks("metadata"), leaf_permission: checks("leaf_permission"),
      ancestor_permission: checks("ancestor_permission"),
      ancestor_coverage_us: describe(native.map(e => e.crypto?.ancestor_coverage?.us ?? null).filter(v => v !== null))
    }),
    issuance_ancestor_selection_ms: only(describe(phases.map(e => e.ancestor_selection_ms ?? null).filter(v => v !== null))),
    child_permissions: describe(ipc.filter(r => r.operation === "issue_child").map(r => r.permissions)),
    verifier_internal_samples: verif.length,
    capagent,
    delemas_disclosure_note: delemas
      ? "disclosed_permissions counts the leaf permissions disclosed in a presentation; presentation_evidence counts the distinct ancestor evidence permissions and the metadata and permission witnesses it carries; verification_membership_checks are the membership verifications the native verifier actually performed (export v2)"
      : null,
    counting_note: "counts need DELEMAS_EXPERIMENT_TIMING=1; null means not collected, not zero. Each operation counted once: MCP worker calls plus wallet IPC operations not enclosed by one"
  };
}

/** Tasks assigned by the Orchestrator, with repair Tasks (assigned after a Runner FAIL). */
export function taskRows(session) {
  const runs = runnerRuns(session);
  const firstFail = runs.find(r => r.status === "fail")?.at ?? null;
  return (session.log ?? []).filter(l => l.assignment || /^Orchestrator (?:→|->) [a-z]+: /u.test(l.text ?? ""))
    .map((l, i) => ({index: i, at: l.at, task_id: l.assignment?.task_id ?? null,
      agent: l.assignment?.agent ?? /^Orchestrator (?:→|->) ([a-z]+):/u.exec(l.text)?.[1] ?? null,
      operations: l.assignment?.operations ?? null,
      repair: firstFail !== null && l.at > firstFail}));
}

/** Full summary of one session (Level 3 with Level 1–2 aggregates). */
export function summarizeSession(session, eventsBundle = {}, pricing = trustedPricing()) {
  // Events count as collected only if the collector hooked the streams and the manifest records timing on
  // (event files written before the collector reported its hook state still say collected).
  const timingOff = session.experiment_manifest?.instrumentation?.experiment_timing === false;
  eventsBundle = timingOff ? {...eventsBundle, collected: false} : eventsBundle;
  const events = eventsBundle.events ?? [];
  const models = modelInvocations(session, pricing);
  const auth = authorizationRows(session);
  const creds = credentialRows(events);
  const tasks = taskRows(session);
  const runs = runnerRuns(session);
  const manifest = session.experiment_manifest ?? null;
  return {
    schema: SUMMARY_SCHEMA, session_id: session.id,
    mechanism: session.delegation_mechanism ?? "delemas",
    provider: session.model_config?.provider ?? null, model_id: session.model_config?.model ?? null,
    responses: manifest?.model?.responses ?? (session.mode === "scripted" ? (session.scripted_provider ? "scripted-through-provider-adapter" : "scripted") : "real"),
    run_class: manifest?.experiment?.run_class ?? "unspecified",
    outcome: classifyOutcome(session),
    acceptance: session.acceptance ?? {verdict: "not_assessed"},
    durations: phaseDurations(session),
    model: modelSummary(session, models),
    authorization: authorizationSummary(session, auth),
    credentials: credentialSummary(session, events, creds),
    tasks: {count: tasks.length, repair_tasks: tasks.filter(t => t.repair).length,
      // A recovery attempt is a Runner run that follows a failed run.
      recovery_attempts: runs.filter((r, i) => i > 0 && runs[i - 1].status === "fail").length,
      runner_runs: runs.length, runner_duration_ms: describe(runs.map(r => r.duration_ms ?? null))},
    repository_change: session.repository_change ?? null,
    completeness: {
      manifest: !!manifest, timeline: !!session.timeline, timing_events: eventsBundle.collected ?? false,
      dropped_events: eventsBundle.dropped_events ?? 0, ambiguous_events: eventsBundle.ambiguous_events ?? 0,
      model_records_truncated: modelSummary(session, models).records_truncated,
      complete: !!manifest && (eventsBundle.collected ?? false) && !(eventsBundle.dropped_events || eventsBundle.ambiguous_events)
    },
    tables: {model_invocations: models, authorization_decisions: auth, credential_operations: creds, tasks, runner_runs: runs}
  };
}
