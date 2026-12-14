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

/** Classify one session. Returns {schema, category, stage, workflow, evidence}. */
export function classifyOutcome(session) {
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
  const text = [session.error ?? "", ...(session.log ?? []).slice(-12).map(l => l.text ?? "")].join("\n");
  if (/request budget NO-GO|safety limit discarded/u.test(text)) {
    const truncated = (session.model_calls ?? []).some(c => ["MAX_TOKENS", "SAFETY", "OTHER"].includes(c.finish));
    const s = session.model_usage_summary;
    const exhausted = s && (s.calls_started >= s.max_calls || s.reported_total_tokens >= s.max_reported_tokens);
    return {...base, category: truncated ? "model_failure" : exhausted ? "budget_exhaustion" : "model_failure",
      evidence: truncated ? "model answer truncated or blocked (discarded by the budget gate)"
        : exhausted ? "session call or token budget reached" : "budget gate discarded a model call"};
  }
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
