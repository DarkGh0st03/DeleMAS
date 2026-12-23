/**
 * Session-outcome classification for experimental exports. Derived from the
 * stored session record; measurement only.
 *
 * The workflow outcome (did the session reach a Draft PR, and how did the
 * Runner end) is kept separate from requirement acceptance: a Draft PR or a
 * Runner PASS does not establish that the requested functionality is
 * correct. Acceptance is recorded separately by the Engineer or by an
 * independent test (session.acceptance), and is "not_assessed" otherwise.
 */
export const OUTCOME_SCHEMA = "delemas-outcome/v1";
export const OUTCOME_CATEGORIES = Object.freeze([
  "completed_draft_pr", "completed_without_draft_pr", "in_progress",
  "planning_failure", "model_failure", "provider_failure", "authorization_refusal",
  "infrastructure_failure", "budget_exhaustion", "credential_expiry", "recovery_exhaustion", "runner_failure",
  "user_rejected_proposal", "user_interruption", "console_restart",
  // From the structured stop cause (session.execution_stop), when recorded.
  "orchestrator_blocked", "readiness_rejected", "root_retirement_failure", "other"
]);
const LIVE = new Set(["planning", "awaiting_review", "approving", "executing", "stopping"]);

/** Runner runs from the structured record, else from the activity log (older sessions). */
export function runnerRuns(session) {
  if (Array.isArray(session.runner_runs)) return session.runner_runs;
  return (session.log ?? []).filter(l => /^Runner result: (PASS|FAIL)/u.test(l.text ?? ""))
    .map(l => ({at: l.at, status: /^Runner result: PASS/u.test(l.text) ? "pass" : "fail",
      failed_phase: /first failed phase: ([^)]+)\)/u.exec(l.text)?.[1] ?? null, source: "activity log"}));
}

const RULES = [
  ["recovery_exhaustion", /tests still fail after \d+ repair attempts|repair attempts, the session limit/iu],
  ["credential_expiry", /proposal has expired|too close to its expiry|approval .*expired|Root .*expired|credential .*expired/iu],
  ["budget_exhaustion", /budget exhausted|call budget|token budget|maxDecisions|Child credentials? (are )?exhausted|no Child credential left/iu],
  ["model_failure", /ended its Task without completing|Protected A2A task ended without completion|Orchestrator choice denied|proposal contract|did not propose|invalid (planning )?proposal|truncated|blocked response/iu],
  ["authorization_refusal", /verified_policy_denied|authorization (refused|denied)|not authori[sz]ed|permission denied|Gateway refused|denied by (OPA|the Gateway)/iu],
  ["infrastructure_failure", /Gitea request failed|timed? ?out|ECONN|ENOTFOUND|EAI_AGAIN|unreachable|Runner did not (return|give)|not independently actionable|Docker|Revocation not confirmed|not ready/iu]
];

/** First refusal recorded by the budget gate -> outcome category and evidence. */
const GATE_STOPS = Object.freeze({
  session_calls: ["budget_exhaustion", "session call limit reached"],
  session_tokens: ["budget_exhaustion", "session token limit reached"],
  phase_calls: ["budget_exhaustion", "phase call limit reached"],
  phase_tokens: ["budget_exhaustion", "phase token limit reached"],
  call_tokens: ["budget_exhaustion", "token limit of one call exceeded"],
  response_size: ["budget_exhaustion", "size limit of one response exceeded"],
  answer_truncated: ["model_failure", "model answer truncated at its output limit"],
  answer_blocked: ["model_failure", "model answer blocked or not completed"],
  write_proposal_refused: ["model_failure", "model proposed a write outside the approved form"],
  call_timeout: ["provider_failure", "model call reached its time limit"],
  provider_error: ["provider_failure", "model call ended with a provider error"],
  usage_missing_or_invalid: ["provider_failure", "provider answer without valid usage"]
  // concurrent_calls, cancelled, consumer_stopped, session_already_blocked: not a cause by themselves.
});

/**
 * Records without the gate's own reason (sessions before 23/12/2026): the
 * counters exclude the answer that crossed a ceiling, so the recorded provider
 * calls are added up. When they do not establish the cause, it stays open.
 */
function inferGateStop(session) {
  const calls = (session.model_calls ?? []).filter(c => c.layer !== "budget");
  if (calls.some(c => ["MAX_TOKENS", "SAFETY", "OTHER"].includes(c.finish)))
    return {category: "model_failure", evidence: "model answer truncated or blocked (discarded by the budget gate)",
      cause_source: "inferred"};
  const s = session.model_usage_summary, limits = session.experiment_manifest?.limits;
  const maxCalls = s?.max_calls ?? limits?.session?.max_calls ?? Infinity;
  const maxTokens = s?.max_reported_tokens ?? limits?.session?.max_reported_tokens ?? Infinity;
  const retries = (session.provider_events ?? []).filter(e => e.event === "provider_retry").length;
  const started = s?.calls_started ?? calls.length - retries;
  const reached = new Set();
  const spent = {}, count = {};
  let all = 0;
  for (const c of calls) {
    const limit = limits?.phases?.[c.phase] ?? {};
    count[c.phase] = (count[c.phase] ?? 0) + 1;
    if (!Number.isSafeInteger(c.total_tokens)) continue;
    all += c.total_tokens; spent[c.phase] = (spent[c.phase] ?? 0) + c.total_tokens;
    if (c.total_tokens > (limit.maxPerCallTokens ?? Infinity)) reached.add("call_tokens");
    if (spent[c.phase] >= (limit.maxReportedTokens ?? Infinity)) reached.add("phase_tokens");
    if (retries === 0 && count[c.phase] >= (limit.maxCalls ?? Infinity)) reached.add("phase_calls");
  }
  if (started >= maxCalls) reached.add("session_calls");
  if (Math.max(all, s?.reported_total_tokens ?? 0) >= maxTokens) reached.add("session_tokens");
  if (reached.size) return {category: "budget_exhaustion", cause_source: "inferred",
    evidence: "limit reached according to the recorded calls: " + [...reached].join(", ")};
  return {category: "other", cause_source: "undetermined",
    evidence: "the budget gate discarded a model call; the record does not establish why"};
}

/**
 * Classify one session. Returns {schema, category, stage, workflow, evidence}
 * and, for a stop of the budget gate, cause and cause_source (recorded,
 * inferred or undetermined). `events` are the session's timing events.
 */
export function classifyOutcome(session, events = []) {
  const roleEvents = events.filter(e => e?.event === "adk_role_timing");
  const runs = runnerRuns(session);
  const approved = !!session.approval;
  const workflow = {
    draft_pr: !!session.pull_request?.number, pull_request_number: session.pull_request?.number ?? null,
    runner_runs: runs.length, runner_final_status: runs.at(-1)?.status ?? null,
    runner_fail_count: runs.filter(r => r.status === "fail").length
  };
  const base = {schema: OUTCOME_SCHEMA, stage: approved ? "execution" : "planning", workflow};
  const phase = session.phase;
  if (LIVE.has(phase)) return {...base, category: "in_progress", evidence: `phase ${phase}`};
  if (phase === "interrupted") return {...base, category: "console_restart", evidence: "console restarted during the session"};
  if (phase === "stopped")
    return {...base, category: approved ? "user_interruption" : "user_rejected_proposal", evidence: "Engineer stop"};
  if (phase === "completed")
    return {...base, category: workflow.draft_pr ? "completed_draft_pr" : "completed_without_draft_pr",
      evidence: session.result?.reason ? String(session.result.reason).slice(0, 200) : "completed"};
  // failed (or unknown terminal phase)
  if (session.provider_failure)
    return {...base, category: "provider_failure", evidence: `${session.provider_failure.category} (${session.provider_failure.phase})`};
  // Structured stop cause first: an Orchestrator blockage after a Runner PASS
  // is not a test failure and must not fall into "other".
  const stop = session.execution_stop;
  if (stop?.kind === "orchestrator_blocked")
    return {...base, category: "orchestrator_blocked",
      evidence: `Orchestrator declared the work blocked (last Runner result: ${stop.last_runner_result ?? "none"})`,
      stop: {kind: stop.kind, last_runner_result: stop.last_runner_result ?? null, reason: stop.reason ?? null}};
  if (stop?.kind === "readiness_rejected")
    return {...base, category: "readiness_rejected", evidence: "owner readiness proof rejected the PR request",
      stop: {kind: stop.kind, last_runner_result: stop.last_runner_result ?? null}};
  if (stop?.kind === "root_retirement_unconfirmed")
    return {...base, category: "root_retirement_failure", evidence: "operational Root revocation not confirmed",
      stop: {kind: stop.kind}};
  if (stop?.kind === "decision_budget_exhausted")
    return {...base, category: "budget_exhaustion", evidence: "Orchestrator decision budget exhausted", stop: {kind: stop.kind}};
  if (stop?.kind === "choice_denied")
    return {...base, category: "authorization_refusal", evidence: "owner refused an Orchestrator Task choice", stop: {kind: stop.kind}};
  // Records written before execution_stop existed: the last adaptive
  // Orchestrator decision (stored preview) shows a declared blockage.
  if (!stop) {
    const lastDecision = [...(session.model_calls ?? [])].reverse()
      .find(c => c.phase === "adaptive-execution" && typeof c.preview === "string");
    if (lastDecision && /"action"\s*:\s*"blocked"/u.test(lastDecision.preview))
      return {...base, category: "orchestrator_blocked",
        evidence: "inferred from the last stored Orchestrator decision (record without execution_stop)",
        stop: {kind: "orchestrator_blocked", last_runner_result: workflow.runner_final_status, reason: null, inferred: true}};
  }
  // The budget gate records the first refusal; it names the cause unless other
  // model calls started afterwards (then the session ended for another reason).
  const gate = session.model_usage_summary?.stop;
  const known = gate && gate.calls_started === session.model_usage_summary.calls_started ? GATE_STOPS[gate.cause] : null;
  if (known) return {...base, category: known[0], evidence: `${known[1]} (${gate.phase ?? "unknown phase"})`,
    cause: gate.cause, cause_source: "recorded"};
  const text = [session.error ?? "", ...(session.log ?? []).slice(-12).map(l => l.text ?? "")].join("\n");
  const turnLimit = roleEvents.at(-1);
  if (turnLimit?.outcome === "failed" && turnLimit.failure_category === "model_turn_budget")
    return {...base, category: "budget_exhaustion", cause: "task_model_turns", cause_source: "recorded",
      evidence: `model turn limit of one Task reached (${turnLimit.role ?? "unknown role"})`};
  if (/request budget NO-GO|safety limit discarded/u.test(text)) return {...base, ...inferGateStop(session)};
  // Verified Runner FAIL that stopped execution: after repair attempts the recovery is exhausted; a single
  // FAIL without any repair is a Runner failure (the code under test, not the platform).
  if (workflow.runner_final_status === "fail" && /tests did not (complete successfully|pass)|verified Runner FAIL/iu.test(text))
    return {...base, category: workflow.runner_fail_count > 1 ? "recovery_exhaustion" : "runner_failure",
      evidence: `${workflow.runner_fail_count} failed Runner run(s), the last one final`};
  for (const [category, pattern] of RULES)
    if (pattern.test(text)) return {...base, category, evidence: pattern.source.slice(0, 80)};
  if (!approved && !session.proposal) return {...base, category: "planning_failure", evidence: "no proposal produced"};
  return {...base, category: "other", evidence: "no rule matched; see the session error"};
}

/**
 * Engineer-reviewed or independently tested requirement acceptance (separate
 * from the workflow outcome). Strict input; never used by a trusted decision.
 */
export function validateAcceptance(raw, now = new Date()) {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw Error("Invalid acceptance record");
  const allowed = ["verdict", "method", "spec", "note"];
  if (Object.keys(raw).some(k => !allowed.includes(k))) throw Error("Invalid acceptance record");
  if (!["accepted", "rejected", "not_assessed"].includes(raw.verdict)) throw Error("Invalid acceptance verdict");
  if (!["engineer_review", "independent_tests"].includes(raw.method)) throw Error("Invalid acceptance method");
  for (const k of ["spec", "note"])
    if (raw[k] !== undefined && (typeof raw[k] !== "string" || raw[k].length > 200 || /[\u0000-\u001f]/u.test(raw[k])))
      throw Error(`Invalid acceptance ${k}`);
  return {verdict: raw.verdict, method: raw.method, spec: raw.spec ?? null, note: raw.note ?? null,
    recorded_at: now.toISOString()};
}
