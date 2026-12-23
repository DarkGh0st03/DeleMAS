/**
 * Engineer sessions: Planning (preliminary read-only Root) → review →
 * operational Root. Composes the EXISTING canonical components:
 *  - GatewayRuntime (real HTTP Gateway: prepare/VP/Rust verifier/OPA/Gitea),
 *  - TrustedPlanningRevisions shared by Gateway and Engineer session,
 *  - createTrustedAuthorityOnlyReviewHost (Engineer session, Planner,
 *    signed Planning checkpoint, durable journals, Root transitions).
 * The console itself never builds ResourceURIs or decides permissions.
 */
import {createServer as createNetServer} from "node:net";
import {randomBytes, generateKeyPairSync, createPrivateKey, createPublicKey} from "node:crypto";
import {existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync, renameSync, chmodSync} from "node:fs";
import {writeFile} from "node:fs/promises";
import {join} from "node:path";
import {readEnvFile, projectEnv} from "./env.mjs";
import {MAX_PRELIMINARY_ROOT_SECONDS} from "../../packages/plan-contracts/src/planning-limits.mjs";
import {projectProfileDigest, testSourceProfileOf} from "../../packages/plan-contracts/src/project-profile.mjs";
import {choiceDenialOf} from "../../packages/orchestrator-runtime/src/trusted-authority-only-choice-diagnostic.mjs";
import {monotonicMs, timingEnabled} from "../../mcp-shared/src/experiment-timing.mjs";
import {APPLICATION_ROLES, SPECIALIST_ROLES, TEST_ROLE, roleEnvKey}
  from "../../packages/plan-contracts/src/agent-roles.mjs";
import {repositoryDefaultPolicy, validatePolicy, profileChanges} from "./policy.mjs";
import {ScriptedPlannerModel, selectPlanningFiles, SCRIPTED_SCOPES} from "./scripted-planner-model.mjs";
import {preflightModel, createSessionModels, workerSettingsFor} from "./gemini-models.mjs";
import {ScriptedClaudeClient, ScriptedGeminiProvider, SCRIPTED_USAGE_NOTE} from "./scripted-claude-client.mjs";
import {resolveModelSelection, trustedModelCatalog} from "../../packages/plan-contracts/src/model-catalog.mjs";
import {describeProviderFailure, PROVIDER_RETRY_DELAYS_MS, SESSION_MAX_PROVIDER_RETRIES} from "./provider-retry.mjs";
import {SESSION_MODEL_LIMITS, PRIVATE_GEMINI_SESSION_LIMITS} from "../../apps/orchestrator/src/gemini-session-budget.mjs";
import {ExperimentCollector} from "./experiment/collector.mjs";
import {buildManifest, validateExperimentLabels, profileFacts, snapshotCharacterization, runtimeFacts}
  from "./experiment/manifest.mjs";
import {validateAcceptance} from "./experiment/outcome.mjs";
import {buildExport} from "./experiment/export.mjs";
import {summarizeSession} from "./experiment/metrics.mjs";
import {DEFAULT_DELEGATION_MECHANISM, assertDelegationMechanism}
  from "../../packages/plan-contracts/src/delegation-mechanisms.mjs";

/** Most permissions one approval may select: the operational Root holds
 * every approved permission, and a delegation credential holds at most 128
 * (DeleMAS credential bound, mirrored by the CapAgent adapter). Unchanged. */
export const MAX_APPROVED_PERMISSIONS = 128;

/**
 * Paid mode: a real model of the trusted catalog, chosen before Planning.
 * "gemini" is the earlier name of the same mode (Gemini only); it stays
 * accepted for existing clients and stored sessions.
 */
const LIVE_MODES = new Set(["live", "gemini"]);
export const isLiveMode = mode => LIVE_MODES.has(mode);
/**
 * Free scripted sessions of a TEST installation can route every scripted
 * answer through the real Claude adapter and model stack (no key, no
 * network): DELEMAS_SCRIPTED_PROVIDER=anthropic, optional
 * DELEMAS_SCRIPTED_MODEL (a Claude model of the catalog).
 */
// Scripted-session options of Campaign 2 (free modes only; ignored by real models).
const scriptedFileLimit = () => /^(1[0-5]|[1-9])$/u.test(projectEnv("SCRIPTED_PLAN_FILES") ?? "")
  ? Number(projectEnv("SCRIPTED_PLAN_FILES")) : 12;
const scriptedScope = () => {
  const v = projectEnv("SCRIPTED_SCOPE") || "exact";
  if (!SCRIPTED_SCOPES.includes(v)) throw Error("Invalid DELEMAS_SCRIPTED_SCOPE");
  return v;
};
const scriptedThroughClaude = session => ["anthropic-adapter-offline", "gemini-stack-offline"].includes(session?.scripted_provider);
const SCRIPTED_PROVIDERS = {anthropic: {marker: "anthropic-adapter-offline", model: "claude-sonnet-5-6"},
  gemini: {marker: "gemini-stack-offline", model: "gemini-3.8-flash"}};
const PROVIDER_LABELS = {gemini: "Gemini", anthropic: "Claude"};
const providerLabel = session => PROVIDER_LABELS[session?.model_config?.provider] ?? "Gemini";

/**
 * The session's effective model configuration, from the Engineer's choice
 * and the trusted catalog. Legacy "gemini" requests select Gemini with the
 * operator's GEMINI_MODEL (or the catalog default). No fallback: an unknown
 * provider, model or reasoning setting, or a missing key, refuses the start.
 */
export function sessionModelConfig({mode, modelSelection, env = process.env, catalog = trustedModelCatalog()}) {
  const selection = mode === "gemini"
    ? {provider: "gemini", model: env.GEMINI_MODEL ||
        (catalog.default.provider === "gemini" ? catalog.default.model
          : catalog.models.find(m => m.provider === "gemini")?.id)}
    : modelSelection ?? {};
  const config = resolveModelSelection(catalog, selection);
  if (!env[config.credential_env]?.trim())
    throw Error(`${config.credential_env} is not set in the .env file: ${config.provider_display_name} ` +
      "sessions cannot start");
  return config;
}
/** Free modes: no AI provider is ever called. */
const FREE_MODES = new Set(["scripted"]);
import {simulatedExecutionPlan, ScriptedWorkerModel, ScriptedTestModel, ScriptedTestFileWorker,
  ScriptedDecisionModel, ScriptedRootTaskModel, repairTarget} from "./scripted-execution-models.mjs";

const SESSION_ID = /^s-[a-f0-9]{12}$/u;
/** How long the Engineer may review a proposal (canonical maximum is 1 h). */
const PROPOSAL_REVIEW_MS = 25 * 60 * 1000;
const PERMISSION_ID = /^permission-[1-9][0-9]{0,2}$/u;
// Phases that only exist while this process holds the session's host. After
// an app restart the chain is new and every earlier Root is gone with it.
const LIVE_PHASES = new Set(["planning", "awaiting_review", "approving", "executing", "stopping"]);
const AUTHORITY = "gitea.local";
const STATUS_LIST = "https://status.delemas.local/engineer/revocation";
/** Delegation mechanism of a stored session; sessions created before the
 * selector existed are DeleMAS sessions. */
export const mechanismOf = session => session?.delegation_mechanism ?? DEFAULT_DELEGATION_MECHANISM;
const verifierModeOf = mechanism => mechanism === "capagent" ? "capagent" : "core-rust";

/**
 * Distinct free ports: every listener stays open until all ports are known,
 * so the kernel cannot hand the same ephemeral port out twice. (Sequential
 * listen/close calls could return a port that was just released; the owner
 * deployment then fail-closes on the duplicate worker ports.)
 */
export async function freePorts(count) {
  const servers = [];
  try {
    for (let i = 0; i < count; i++) {
      const server = createNetServer();
      await new Promise((ok, bad) => { server.once("error", bad); server.listen(0, "127.0.0.1", ok); });
      servers.push(server);
    }
    return servers.map(server => server.address().port);
  } finally {
    await Promise.all(servers.map(server => new Promise(ok => server.close(ok))));
  }
}

/** Plain-language reason for the canonical fail-closed stops. */
/** Orchestrator text shown as data: one line, no control characters, bounded. */
const quoteModelText = text => String(text).replace(/[\u0000-\u001f\u007f-\u009f]/gu, " ")
  .replace(/\s+/gu, " ").trim().slice(0, 400);
export function friendlyExecutionError(error) {
  const text = String(error?.message ?? error);
  const adaptive = error?.adaptive;
  if (adaptive?.status === "owner_adaptive_work_blocked")
    return "the Orchestrator declared the work blocked before the pull request, so no Draft PR was " +
      "created and the Root has been revoked" +
      (adaptive.reason ? ". Orchestrator reason (model text): \"" + quoteModelText(adaptive.reason) + "\"" : "");
  if (adaptive?.status)
    return "the adaptive work ended without verified pull-request readiness (" + quoteModelText(adaptive.status) +
      "), so no Draft PR was created and the Root has been revoked";
  if (/adaptive work loop: independent current Test proof/u.test(text))
    return "the Orchestrator asked for the pull request, but the owner's independent check of the latest " +
      "Test on the current HEAD rejected it, so no Draft PR was created and the Root has been revoked";
  if (/Root retirement unconfirmed/u.test(text))
    return "the execution stopped and the revocation of the operational Root could not be confirmed. " +
      "Treat the Root as possibly still valid until its expiry and check the logs (docker compose logs app)";
  if (/adaptive work loop: bounded decision budget exhausted/u.test(text))
    return "the Orchestrator's decision budget was exhausted before verified pull-request readiness. " +
      "No Draft PR was created and the Root has been revoked";
  const budget = /after the repair budget of (\d+) verified Test failures was used/u.exec(text);
  if (budget)
    return `the tests still fail after ${budget[1]} repair attempts, the session limit. ` +
      "The Root has been revoked and no Draft PR was created. The activity log shows the errors " +
      "of the last test run";
  if (/not independently actionable/u.test(text))
    return "the tests failed because of a problem in the test environment (for example installing " +
      "dependencies without network access), not because of the code. The execution stopped safely and " +
      "the Root has been revoked. Details: docker compose logs runner";
  if (/Protected A2A task ended without completion/u.test(text))
    return "an agent ended its Task without completing it (for example it answered with text " +
      "instead of modifying the file). The Root has been revoked. See the \"Model calls\" table: " +
      "the last call of that role shows what the model answered";
  if (/Gemini request budget NO-GO/u.test(text))
    return "the model safety limit discarded a call (budget exhausted, truncated or blocked " +
      "response, or a provider error). The Root has been revoked. See the session's " +
      "\"Model calls\" table";
  if (/PR forbidden without latest independently completed Test/u.test(text))
    return "the tests did not complete successfully, so the Draft PR was not created " +
      "and the Root has been revoked";
  if (/runner-?fail|runnerFailureReceipts/iu.test(text) && /ENOENT/u.test(text))
    return "the Runner did not return a verifiable result (service unreachable or internal " +
      "error). The execution stopped safely and the Root has been revoked. Details: " +
      "docker compose logs runner";
  return text;
}

const MODEL_PHASE_NAMES = {planning: "Planner", "adaptive-execution": "Orchestrator"};
/**
 * Console text for a session that ended because the model provider failed
 * (recorded by the retry layer). It names the provider failure as the cause,
 * distinct from authorization, budget and test outcomes.
 */
export function providerFailureMessage(failure, stage) {
  const who = MODEL_PHASE_NAMES[failure.phase] ?? `${failure.phase} specialist`;
  return `${stage} stopped: ${describeProviderFailure(failure)} during a model call of the ${who}. ` +
    (failure.category === "cancelled_or_timeout"
      ? "The model call reached its time limit or was cancelled; this is not an authorization or test failure. "
      : "This is a model provider failure, not an authorization, budget or test failure. ") +
    (stage === "Execution" ? "The Root has been revoked and no Draft PR was created; " +
      "the changes already published remain on the work branch. " : "") +
    (failure.category === "provider_unavailable" ? "Start a new session later." :
      "See the session's \"Model calls\" table.");
}

/**
 * Records one retry-layer event of a paid session: bounded diagnostics, an
 * activity-log line and, for a final failure, the session's provider cause.
 * Never stores provider text, prompts or keys.
 */
export function recordProviderEvent(session, entry) {
  session.provider_events ??= [];
  const {event, phase, category, http_status, api_status, attempts, retry, max_retries, delay_ms, reason} = entry;
  const name = PROVIDER_LABELS[entry.provider] ?? "Gemini";
  if (session.provider_events.length < 200)
    session.provider_events.push({at: new Date().toISOString(), event, provider: entry.provider ?? "gemini", phase,
      category: category ?? null,
      http_status: http_status ?? null, api_status: api_status ?? null, attempts: attempts ?? null,
      ...(retry ? {retry, max_retries, delay_ms} : {}), ...(reason ? {reason} : {})});
  const code = [http_status ? "HTTP " + http_status : null, api_status].filter(Boolean).join(" ");
  const text = event === "provider_retry"
    ? `${name} (${phase}): temporarily unavailable${code ? ` (${code})` : ""}; automatic retry ${retry} of ` +
      `${max_retries} in ${Math.round(delay_ms / 1000)} s (the same request; nothing else is repeated)`
    : event === "provider_recovered"
    ? `${name} (${phase}): the request succeeded at attempt ${attempts}`
    : `${name} (${phase}): provider failure, ${describeProviderFailure(entry)} (${reason})`;
  session.log.push({at: new Date().toISOString(), text});
  if (event === "provider_failed")
    session.provider_failure = {at: new Date().toISOString(), provider: entry.provider ?? "gemini", phase, category, http_status: http_status ?? null,
      api_status: api_status ?? null, attempts, retries: entry.retries ?? 0, reason};
}

/**
 * Console message of a failed execution: the provider failure when the model
 * provider ended the session, otherwise the friendly error plus the last
 * Gateway/Runner cause from the activity log. A Runner PASS is never a cause.
 */
/**
 * Structured cause of a stopped execution, for experimental classification.
 * Derived from the error the owner raised and the activity log; never used by
 * a trusted decision. kind: orchestrator_blocked | readiness_rejected |
 * decision_budget_exhausted | root_retirement_unconfirmed | provider_failure |
 * choice_denied | runner_unavailable | test_failure | other.
 */
export function executionStopOf({error, log = [], providerFailure}) {
  const text = String(error?.message ?? error ?? "");
  const lastRunner = [...log].reverse().find(l => /^Runner result: /u.test(l.text ?? ""))?.text ?? null;
  const last_runner_result = !lastRunner ? null : /^Runner result: PASS\b/u.test(lastRunner) ? "pass" : "fail";
  const base = {last_runner_result, runner_runs: log.filter(l => /^Runner result: /u.test(l.text ?? "")).length};
  if (providerFailure) return {kind: "provider_failure", ...base};
  if (error?.adaptive?.status === "owner_adaptive_work_blocked")
    return {kind: "orchestrator_blocked", ...base,
      reason: typeof error.adaptive.reason === "string" ? quoteModelText(error.adaptive.reason) : null};
  if (error?.adaptive?.status) return {kind: "other", adaptive_status: String(error.adaptive.status).slice(0, 80), ...base};
  if (/adaptive work loop: independent current Test proof/u.test(text)) return {kind: "readiness_rejected", ...base};
  if (/adaptive work loop: bounded decision budget exhausted/u.test(text)) return {kind: "decision_budget_exhausted", ...base};
  if (/Root retirement unconfirmed/u.test(text)) return {kind: "root_retirement_unconfirmed", ...base};
  if (choiceDenialOf(error)) return {kind: "choice_denied", ...base};
  if (/not independently actionable|Runner did not (return|give)|runnerFailureReceipts/iu.test(text))
    return {kind: "runner_unavailable", ...base};
  if (/repair budget of \d+ verified Test failures|PR forbidden without latest independently completed Test/u.test(text) &&
      last_runner_result === "fail") return {kind: "test_failure", ...base};
  return {kind: "other", ...base};
}

export function executionFailureMessage({error, log = [], providerFailure}) {
  if (providerFailure) return providerFailureMessage(providerFailure, "Execution");
  // The latest Gateway/Runner line only: after a PASS, an earlier repaired
  // FAIL is not the cause either.
  const latest = [...log].reverse()
    .find(l => /^(Gateway: |The Runner did not|Runner result)/u.test(l.text))?.text;
  const cause = latest && !/^Runner result: PASS\b/u.test(latest) ? latest : undefined;
  // An Orchestrator blockage names the last Runner outcome: after a PASS it is
  // not a test failure; after a FAIL the failed run is the context.
  const lastRunner = [...log].reverse().find(l => /^Runner result: /u.test(l.text))?.text;
  const runnerNote = !error?.adaptive ? ""
    : /^Runner result: PASS\b/u.test(lastRunner ?? "")
      ? " — The last Runner result was PASS on the tested commit: this is the Orchestrator's decision, not a test failure"
      : lastRunner ? "" : " — No test run had taken place";
  return "Execution stopped: " + friendlyExecutionError(error) + (cause ? " — Cause: " + cause : "") + runnerNote;
}

/** Only non-secret status fields of the canonical workflow result. */
/**
 * Activity-log lines for the failed tests of a Runner FAIL: file, test name and
 * the first lines of the error message (already cleaned and bounded by the
 * Runner and the Gateway). Shown to the Engineer as data, never executed.
 */
export function failedTestLines(result) {
  const failures = Array.isArray(result?.test_failures) ? result.test_failures.slice(0, 8) : [];
  const compiler = Array.isArray(result?.typecheck_errors) ? result.typecheck_errors.slice(0, 8) : [];
  return [
    ...compiler.map(e => "Compilation error: " + String(e.file) + ":" + Number(e.line) + " " +
      String(e.code) + " — " + String(e.message).slice(0, 300)),
    ...failures.map(f => "Test failed: " + String(f.file) + " › " + String(f.test) + " — " +
      String(f.message).split("\n").slice(0, 3).join(" · ").slice(0, 400))];
}

function summarizeResult(result) {
  const a = result?.adaptive ?? {};
  return {status: result?.status ?? null, pr_created: !!result?.pr_created,
    executed_tasks: a.executed_tasks ?? result?.executed_tasks ?? null,
    adaptive_status: a.status ?? result?.adaptive_status ?? null,
    reason: typeof a.reason === "string" ? a.reason.slice(0, 300)
      : typeof result?.adaptive_reason === "string" ? result.adaptive_reason.slice(0, 300) : null};
}

function writeJson(path, value, mode = 0o600) {
  const tmp = path + ".tmp";
  writeFileSync(tmp, JSON.stringify(value, null, 2) + "\n", {mode});
  renameSync(tmp, path);
}

/** Measurement only: allow-listed numeric/opaque fields of a Gateway audit event. */
export function gatewayTimingOf(event) {
  const out = {};
  for (const k of ["request_id", "task_id", "operation", "policy_decision", "policy_version", "provider_result",
                   "write_set_digest"])
    if (typeof event[k] === "string" && event[k].length <= 200) out[k] = event[k];
  for (const k of ["total_ms", "provider_ms", "verification_ms", "opa_ms", "vp_size_bytes", "chain_depth",
                   "disclosed_permission_count", "write_set_reverification_ms"])
    if (typeof event[k] === "number" && Number.isFinite(event[k])) out[k] = event[k];
  if (typeof event.write_set_reverified === "boolean") out.write_set_reverified = event.write_set_reverified;
  return out;
}

/**
 * Accountability projection of a Gateway audit event into session.json
 * (owner-only, 0600): who (verified presenter, credential, issuer, Root),
 * which request and Task, the decision, the outcome and the provider
 * evidence. Allow-listed, bounded fields only: never a VP, challenge,
 * permission list or file content. The complete trail is the Gateway's
 * durable audit file of the session.
 */
export function attributionOf(event) {
  const out = {};
  for (const k of ["request_id", "task_id", "plan_task_id", "authority_digest", "attribution",
                   "presenter_id", "credential_id", "issuer_id", "root_credential_id", "policy_version",
                   "execution_outcome", "provider_result", "provider_commit_sha", "provider_revision",
                   "runner_tested_commit_sha", "runner_status", "stage", "channel_role",
                   "claimed_agent_role", "claimed_tool"])
    if (typeof event[k] === "string" && event[k].length <= 200) out[k] = event[k];
  for (const k of ["chain_depth", "provider_pull_request_number", "status"])
    if (typeof event[k] === "number" && Number.isFinite(event[k])) out[k] = event[k];
  if (event.original && typeof event.original === "object") {
    const o = {};
    for (const k of ["presenter_id", "credential_id", "issuer_id", "root_credential_id"])
      if (typeof event.original[k] === "string" && event.original[k].length <= 200) o[k] = event.original[k];
    out.original = o;
  }
  return out;
}

/**
 * Projection of a composite Planning read (one request, one VP, 2-12 reads)
 * for the decisions table: the outcome record, or the refusal before any
 * read. Only Gateway-derived operations and resources, never content.
 */
export function compositeDecisionOf(event) {
  if (event?.event !== "composite_read_executed" &&
      !(event?.event === "composite_authorization_verified" && event.decision === "deny")) return undefined;
  const operations = Array.isArray(event.operations) ? event.operations.slice(0, 12)
    .filter(o => o && typeof o.operation === "string" && typeof o.resource_uri === "string")
    .map(o => ({operation: o.operation, resource: o.resource_uri})) : [];
  const counts = {};
  for (const k of ["started_operations", "completed_operations", "failed_operation_index", "permission_count"])
    if (Number.isSafeInteger(event[k])) counts[k] = event[k];
  // Gateway timings of the composite (14/12/2026; absent in older records):
  // one verification for all the reads; never added to total_ms.
  for (const k of ["verification_ms", "opa_ms", "provider_ms", "total_ms", "vp_size_bytes"])
    if (typeof event[k] === "number" && Number.isFinite(event[k])) counts[k] = event[k];
  return {at: event.timestamp, agent: event.agent_role, tool: "read_files", resource: null,
    decision: event.decision, reason: event.reason ?? null, composite: true, operations, ...counts,
    ...(typeof event.pinned_revision === "string" ? {pinned_revision: event.pinned_revision} : {}),
    ...attributionOf(event)};
}

export class EngineerSessions {
  #config; #core; #gitea; #store; #opa; #staging; #dir; #live = new Map(); #owned = new Set(); #nextStatus;
  /** Durable Gateway audit sinks of each session (Planning, Execution), closed when it ends. */
  #audits = new Map();
  // Measurement only (DELEMAS_EXPERIMENT_TIMING=1): monotonic origin of each session of this process.
  #origin = new Map();
  // Model stacks by session, only to record the counters of a failed one.
  #sessionModels = new Map();

  #preflight; #collector;
  constructor({config, core, gitea, store, opa, staging, modelPreflight = preflightModel,
    experimentCollector = new ExperimentCollector()}) {
    // Measurement only: observes the opt-in timing lines; never part of a decision.
    this.#collector = experimentCollector;
    if (timingEnabled()) this.#collector.install();
    // Runtime facts and the implementation digest once at start, never inside a session's timeline.
    try { runtimeFacts(); } catch { /* measurement never blocks the console */ }
    this.#config = config; this.#core = core; this.#gitea = gitea;
    // Free provider check before Planning (offline tests inject a stand-in).
    this.#preflight = modelPreflight;
    this.#store = store; this.#opa = opa; this.#staging = staging;
    this.#dir = join(config.stateDir, "sessions");
    mkdirSync(this.#dir, {recursive: true, mode: 0o700});
    // Status-list indexes must never repeat on one chain; Anvil restarts
    // empty, so a random start per process is sufficient and simple. The
    // EVM status list holds 16 KiB * 8 = 131072 entries: start low enough
    // to leave room for many sessions (each uses 2 + Child indexes).
    this.#nextStatus = 1000 + randomBytes(2).readUInt16BE(0) % 60000;
  }

  #path(id, ...rest) { return join(this.#dir, id, ...rest); }

  #save(session) { writeJson(this.#path(session.id, "session.json"), session); }

  get(id) {
    if (!SESSION_ID.test(id) || !existsSync(this.#path(id, "session.json"))) return undefined;
    const session = JSON.parse(readFileSync(this.#path(id, "session.json"), "utf8"));
    session.live = this.#live.has(id);
    // Started by an earlier process: its Roots died with that chain.
    if (!this.#owned.has(id) && LIVE_PHASES.has(session.phase)) {
      session.phase = "interrupted";
      session.error = session.error ?? "The console was restarted: the session is no longer active " +
        "(the local blockchain starts from scratch at every start). Start a new Planning.";
    }
    return session;
  }

  /** Most recent sessions first (live or finished). */
  list(limit = 20) {
    let ids = [];
    try { ids = readdirSync(this.#dir).filter(id => SESSION_ID.test(id)); } catch { /* none */ }
    return ids.map(id => this.get(id)).filter(Boolean)
      .sort((a, b) => b.created_at.localeCompare(a.created_at)).slice(0, limit);
  }

  #requireLive(id, phases) {
    const session = this.get(id);
    if (!session) throw Error("Session not found");
    const live = this.#live.get(id);
    if (!live || !phases.includes(session.phase))
      throw Error(`Operation not allowed in phase "${session.phase}"`);
    return {session, live};
  }

  /**
   * Engineer decision on the proposal. The console never signs by itself:
   * it opens the canonical password-protected Engineer approval server of
   * this session's review host (loopback only) and submits the selected
   * permission IDs with the password the Engineer has just re-entered.
   * That server re-checks the scrypt verifier, signs the subset with the
   * Engineer Ed25519 key and writes the receipt. Then the host re-verifies
   * the receipt, revokes the preliminary Root and issues the operational one.
   */
  async approve({id, password, permissionIds}) {
    const {session, live} = this.#requireLive(id, ["awaiting_review"]);
    if (Array.isArray(permissionIds) && permissionIds.length > MAX_APPROVED_PERMISSIONS)
      throw Error(`At most ${MAX_APPROVED_PERMISSIONS} permissions can be approved in one session ` +
        `(${permissionIds.length} selected): the operational Root holds every approved permission and a ` +
        "delegation credential holds at most " + MAX_APPROVED_PERMISSIONS);
    if (!Array.isArray(permissionIds) || !permissionIds.length ||
        permissionIds.some(x => !PERMISSION_ID.test(x)) ||
        new Set(permissionIds).size !== permissionIds.length)
      throw Error("Select at least one valid permission");
    const known = new Set(session.proposal.permissions.map(p => p.id));
    if (permissionIds.some(x => !known.has(x))) throw Error("Permission not in the proposal");
    if (typeof password !== "string" || !password) throw Error("Password required");
    if (session.proposal.expires_at && Date.parse(session.proposal.expires_at) <= Date.now() + 5000)
      throw Error("The proposal has expired (it can be signed for " + PROPOSAL_REVIEW_MS / 60000 +
        " minutes after Planning): press \"Reject the proposal\" and start a new Planning");

    session.phase = "approving"; this.#save(session); this.#mark(session, "approval_received");
    try {
      const signed = await this.#signViaApprovalServer(live.host.server, password, permissionIds);
      session.approval = {at: new Date().toISOString(), permission_ids: [...permissionIds],
        proposal_digest: signed.proposal_digest, permission_count: signed.permission_count};
      this.#log(session, `Engineer Ed25519 signature recorded for ${signed.permission_count} ` +
        `of ${session.proposal.permissions.length} permissions`);
      if (session.project_profile && session.project_profile_sha256)
        this.#store.saveApprovedProfile?.(session.repository.owner, session.repository.name,
          session.project_profile, session.project_profile_sha256);
    } catch (error) {
      // Nothing was signed: the Engineer can retry (e.g. wrong password).
      session.phase = "awaiting_review"; this.#save(session);
      throw error;
    }
    session.phase = "executing"; this.#save(session); this.#mark(session, "signature_recorded");
    if (live.sessionRef) live.sessionRef.current = session;
    this.#log(session, "Starting execution: the operational Root will carry only the signed permissions");
    this.#runExecution(session, live).catch(error => {
      if (live.stopRequested) return; // the Engineer's stop records the outcome
      session.phase = "failed";
      // Diagnostics only: a denied Orchestrator choice carries the failed
      // check and the redacted proposal; stored with the session, error unchanged.
      const denial = choiceDenialOf(error);
      if (denial) {
        session.orchestrator_choice_denial = denial;
        this.#log(session, "Orchestrator choice denied by the owner check \"" + denial.check + "\"" +
          (denial.detail ? " " + JSON.stringify(denial.detail).slice(0, 300) : "") +
          "; the proposal is recorded in the session data");
      }
      // The canonical launcher's last error can hide the first cause (e.g.
      // "PR forbidden" after a failed test): show the recorded cause too. A
      // model provider failure is reported as such; a PASS is never a cause.
      session.error = executionFailureMessage({error, log: session.log, providerFailure: session.provider_failure});
      this.#recordUsageSummary(session);
      // Structured stop cause for measurement (the error text stays for people).
      session.execution_stop = executionStopOf({error, log: session.log, providerFailure: session.provider_failure});
      this.#log(session, "Error: " + session.error);
      this.#mark(session, "revocation_started");
      // Logged like the successful path, so finalization is measurable and the
      // Engineer sees that the Root was retired after the stop.
      this.#shutdown(session.id).then(() => {
        this.#mark(session, "revocation_done");
        this.#log(session, "Operational Root revoked after the execution stopped");
      }).catch(() => {});
    });
    return session;
  }

  /**
   * Execution through the canonical reviewed handoff of THIS session's host:
   * provision -> operational Root (re-verified signed grant) -> Child DCs per
   * Task -> Gateway (VP/Rust/OPA) -> Gitea CAS / Docker Runner -> Draft PR.
   * The console only assembles owner configuration and chooses the models.
   */
  async #runExecution(session, live) {
    // The mechanism is bound to the live context created at Planning: the
    // execution copy of the session must carry the same one.
    if (live.mechanism !== mechanismOf(session))
      throw Error("The delegation framework of this session cannot change after Planning");
    const local = readEnvFile(join(this.#config.configDir, "local.env"));
    const giteaEnv = readEnvFile(join(this.#config.configDir, "gitea.env"));
    const approvedIds = new Set(session.approval.permission_ids);
    const approved = session.proposal.permissions.filter(p => approvedIds.has(p.id));
    if (!approved.some(p => p.operation === "create_branch"))
      throw Error("The create_branch permission was not approved: without a work branch nothing can run");
    const scripted = FREE_MODES.has(session.mode);
    // Write sets: on by default; DELEMAS_BATCH_WRITES=0 restores the single-write
    // baseline (as DELEMAS_BATCH_READS=0 does for the batch reads).
    const batchWrites = projectEnv("BATCH_WRITES") !== "0";
    const plan = simulatedExecutionPlan(approved, session.id, testSourceProfileOf(session.project_profile),
      {batchWrites: batchWrites && scripted,
       // Hierarchical scopes: the files the scripted Planner selected, which
       // the Root's directory grants cover (same selection as at Planning).
       ...(scripted && scriptedScope() !== "exact" && live.snapshot?.files
         ? {scopeFiles: selectPlanningFiles(live.snapshot.files, session.requirement, scriptedFileLimit())} : {}),
       ...(scripted && ["single_file", "write_set"].includes(projectEnv("SCRIPTED_NO_CHANGE_PROBE"))
         ? {noChangeProbe: projectEnv("SCRIPTED_NO_CHANGE_PROBE")} : {})});
    if (scripted && !plan.tasks.length)
      throw Error("No file approved for both reading and modification: nothing to run");

    // Owner-private files (0600 in 0700 directories), as the canonical
    // assembler requires for every secret it reads.
    const execDir = this.#path(session.id, "execution");
    const sub = [...["gateway-tasks", "issuer-children", "gateway-children", "effect-fences",
      "sequences"].map(d => join("journals", d)), "status-reservations", "secrets",
      "mutationIntent", "giteaReceipts", "runnerIntent", "runnerFailureReceipts",
      "runnerPassReceipts", "createIntent", "createReceipts",
      ...(batchWrites ? ["writeSetIntent", "writeSetReceipts"] : [])];
    for (const d of ["", "journals", ...sub]) {
      mkdirSync(join(execDir, d), {recursive: true, mode: 0o700}); chmodSync(join(execDir, d), 0o700);
    }
    const secret = (name, value) => {
      if (!value) throw Error("Incomplete private configuration: " + name);
      const file = join(execDir, "secrets", name);
      writeFileSync(file, value, {mode: 0o600}); chmodSync(file, 0o600);
      return file;
    };
    const roles = [...SPECIALIST_ROLES];
    // One Child per Task; the free mode also reserves two per repair cycle
    // (repair Task + new test run) within the failure budget.
    const maxVerifiedFailures = scripted ? 3 : 4;
    const childCount = scripted ? Math.min(24, plan.tasks.length + 2 * (maxVerifiedFailures - 1)) : 24;
    const childIndices = Array.from({length: childCount}, () => String(this.#nextStatus++));
    if (session.experiment_manifest) session.experiment_manifest.execution = {
      child_credentials_reserved: childCount, max_verified_failures: maxVerifiedFailures,
      max_decisions: Math.min(childCount + 1, 25)};
    const workerPorts = {};
    const ports = await freePorts(roles.length);
    roles.forEach((role, i) => { workerPorts[role] = ports[i]; });
    const createEnabled = approved.some(p => p.operation === "create_file");

    const {assembleCanonicalOperationalDeployment} = await import(
      "../../apps/orchestrator/src/canonical-owner-deployment.mjs");
    const {createProtectedCanonicalOperationalProvision} = await import(
      "../../apps/orchestrator/src/trusted-authority-only-owner-bootstrap.mjs");
    // Scripted revocation probe only (opt-in, scripted sessions with batch writes):
    // between the verified staging and the strict second verification the
    // Engineer revokes the operational Root on-chain ("revoke"), or does not
    // ("control"); both record what the agent's own Gateway routes do with
    // the isolated staging ref. Never set in a normal session.
    const probeMode = batchWrites && scripted ? projectEnv("SCRIPTED_REVOCATION_PROBE") : undefined;
    let probed = false;
    const experimentWriteSetProbe = probeMode === "revoke" || probeMode === "control"
      ? async ctx => {
        if (probed) return;
        probed = true;
        const record = {mode: probeMode, batch_id: ctx.batch_id, staging_ref: ctx.staging_ref,
          staged_commit_sha: ctx.staged_commit_sha, agent_role: ctx.agent_role,
          root_credential_id: ctx.root_credential_id, child_credential_id: ctx.credential_id,
          paused_at: new Date().toISOString()};
        record.agent_staging_access = await ctx.attemptAgentStagingAccess(ctx.agent_role);
        if (probeMode === "revoke") {
          const t0 = Date.now();
          await this.#credentialsOf(session).revokeRoot(ctx.root_credential_id);
          record.revocation = {revoked_credential_id: ctx.root_credential_id, ms: Date.now() - t0,
            confirmed_at: new Date().toISOString()};
        }
        record.released_at = new Date().toISOString();
        session.w4_probe = record; this.#save(session);
        this.#log(session, "Revocation probe: " + JSON.stringify(record));
      } : undefined;
    // Live Gateway probes (opt-in, scripted sessions only; Campaign 2):
    // adversarial requests through the agents' own Gateway channel right
    // after the Test agent's run_tests; the record is kept with the session.
    const experimentGatewayProbe = scripted && projectEnv("SCRIPTED_GATEWAY_PROBE") === "1"
      ? async record => {
        session.gateway_probe = record; this.#save(session);
        this.#log(session, "Gateway probe: " + JSON.stringify(record.results.map(r =>
          ({probe: r.probe, accepted: r.accepted, ...(r.skipped ? {skipped: r.skipped} : {})}))));
      } : undefined;
    const operational = await assembleCanonicalOperationalDeployment({
      ...(experimentWriteSetProbe ? {experimentWriteSetProbe} : {}),
      ...(experimentGatewayProbe ? {experimentGatewayProbe} : {}),
      pins: {snapshot: live.snapshot, preliminaryRoot: live.preliminaryRoot,
        workBranch: session.work_branch, gateway: {gatewayBaseUrl: live.gatewayBaseUrl}},
      config: {
        directory: execDir,
        giteaUrl: this.#config.giteaUrl, opaUrl: this.#config.opaUrl, runnerUrl: this.#config.runnerUrl,
        internalHttpHosts: [...new Set([this.#config.giteaUrl, this.#config.opaUrl, this.#config.runnerUrl]
          .map(u => new URL(u).hostname).filter(h => /^[a-z][a-z0-9-]*$/u.test(h)))],
        giteaWriterFile: secret("writer.token", giteaEnv.GITEA_GATEWAY_TOKEN),
        giteaReaderFile: secret("reader.token", giteaEnv.GITEA_RUNNER_TOKEN),
        runnerTokenFile: secret("runner.token", local.RUNNER_GATEWAY_TOKEN),
        evidenceKeyFile: secret("evidence.key", local.EXECUTION_EVIDENCE_KEY_HEX),
        orchestratorTokenFile: secret("orchestrator.token", local.ADAPTER_CALLER_ORCHESTRATOR),
        workerTokens: Object.fromEntries(roles.map(role =>
          [role, secret(role + ".token", local[`ADAPTER_CALLER_${role.toUpperCase()}`])])),
        workerPorts, rootIndex: session.operational_status_index, childIndices,
        projectProfile: session.project_profile,
        ...(mechanismOf(session) !== "delemas" ? {delegationMechanism: mechanismOf(session)} : {}),
        baseBranch: session.base_branch ?? "main",
        // Verified test-failure budget (maxVerifiedFailures above): the owner's
        // hard cap applies whatever this value is.
        executionBudget: {maxDecisions: Math.min(childCount + 1, 25), maxVerifiedFailures},
        // Optional A2A polling (owner environment, both backends): absent keeps
        // the runtime defaults. Validated fail-closed by the owner deployment.
        ...(projectEnv("A2A_POLL_INITIAL_MS") || projectEnv("A2A_POLL_MAX_MS")
          ? {a2aPolling: {initialIntervalMs: Number(projectEnv("A2A_POLL_INITIAL_MS")),
                          maxIntervalMs: Number(projectEnv("A2A_POLL_MAX_MS"))}} : {}),
        ...(createEnabled ? {enableNativeCreateFile: true} : {}),
        // Batch reads: one VP for all signed reads of a Task (opt-out for the
        // single-read baseline with DELEMAS_BATCH_READS=0).
        ...(projectEnv("BATCH_READS") === "0" ? {} : {enableBatchReads: true}),
        ...(batchWrites ? {enableBatchWrites: true} : {}),
        // The owner refuses a title with surrounding blanks: trim after cutting.
        draftTitle: ((scripted ? "[SIMULATED] " : "") +
          session.requirement.replace(/\s+/gu, " ").slice(0, 120)).trim(),
        draftBody: `Session ${session.id}, requirement approved by the Engineer.\n\n` +
          `${session.requirement.length > 3000 ? session.requirement.slice(0, 3000).trim() + "…" : session.requirement}\n\n` +
          (scripted
          ? "SIMULATED execution without AI: every authorized file only receives a marked comment; the requirement is NOT implemented.\n"
          : "Changes generated by the agents within the permissions signed by the Engineer.\n") +
          "Agents cannot merge: the decision remains human."
      },
      // Placeholders only: every model is replaced below, per role.
      loadModelFactory: async () => () => new ScriptedRootTaskModel({})
    });
    // The session owns the execution trail from here: any later failure,
    // STOP or completion ends in #shutdown, which closes it.
    this.#trackAudit(session.id, operational.rootGateway.audit);

    // Owner-side diagnostics: the Gateway hides provider errors from agents
    // (by design), but the Engineer must see why a test run failed.
    const runner = operational.nativeEffects.runnerClient;
    const runTests = runner.run.bind(runner);
    runner.run = async (request, signal) => {
      this.#log(session, "Tests started in the Runner on commit " + String(request?.commit_sha).slice(0, 12));
      const started = monotonicMs();
      try {
        const result = await runTests(request, signal);
        const failed = (result.phases ?? []).find(p => p.status === "fail")?.phase;
        // Structured Runner observation (counts and status only).
        (session.runner_runs ??= []).length < 64 && session.runner_runs.push({at: new Date().toISOString(),
          status: result.status === "pass" ? "pass" : "fail", failed_phase: failed ?? null,
          ...(typeof result.tested_commit_sha === "string" && /^[a-f0-9]{40}$/u.test(result.tested_commit_sha)
            ? {tested_commit_sha: result.tested_commit_sha} : {}),
          duration_ms: Math.round((monotonicMs() - started) * 1000) / 1000, clock: "monotonic (console, inclusive of the Runner request)",
          phases: (result.phases ?? []).slice(0, 16).map(p => ({phase: p.phase, status: p.status,
            passed: p.passed ?? null, failed: p.failed ?? null, errors: p.errors ?? null}))});
        this.#log(session, "Runner result: " + result.status.toUpperCase() +
          (failed ? " (first failed phase: " + failed + ")" : ""));
        for (const line of failedTestLines(result)) this.#log(session, line);
        return result;
      } catch (error) {
        this.#log(session, "The Runner did not return a result: " + String(error?.message ?? error).slice(0, 300));
        throw error;
      }
    };

    // Engineer timeline: each Task the Orchestrator assigns (after the owner
    // validated it, before its Child DC is issued). Model text, shown as data.
    const nextChild = operational.workflow.adaptive.nextChildParameters;
    operational.workflow.adaptive.nextChildParameters = async (task) => {
      const role = String(task?.agent_id ?? "");
      const ops = Array.isArray(task?.operations) ? [...new Set(task.operations)].join(", ") : "";
      this.#log(session, "Orchestrator → " + role + ": " + String(task?.instruction ?? "").slice(0, 400),
        {assignment: {agent: role, task_id: String(task?.task_id ?? "").slice(0, 128), operations: ops}});
      return nextChild(task);
    };

    // The operational Root may not outlive the signed approval.
    const receipt = JSON.parse(readFileSync(join(live.dirs.approvals, session.id + ".json"), "utf8"));
    // The Runner may execute only the test phases the Engineer signed.
    if (receipt.authorization?.project_profile_sha256 !== session.project_profile_sha256 ||
        projectProfileDigest(session.project_profile) !== session.project_profile_sha256)
      throw Error("The test profile does not match the one signed by the Engineer: repeat the Planning");
    const validity = Math.floor((Date.parse(receipt.expires_at) - Date.now()) / 1000) - 120;
    if (!(validity >= 300)) throw Error("The signed approval is too close to its expiry: repeat the Planning");
    operational.rootReservation.validitySeconds = Math.min(validity, 7200);
    if (session.experiment_manifest?.execution) {
      session.experiment_manifest.execution.operational_root_validity_seconds = operational.rootReservation.validitySeconds;
      session.experiment_manifest.execution.worker_settings = isLiveMode(session.mode) || session.scripted_provider
        ? workerSettingsFor(live.models?.config ?? session.model_config) : null;
    }

    if (scripted) {
      const files = role => plan.tasks.filter(t => t.agent_id === role && (t.path || t.op === "write_set"))
        .map(t => t.op === "write_set" ? {path: t.writes[0].path, op: "write_set", writes: t.writes, reads: t.reads ?? [],
            ...(t.unchangedReport ? {unchangedReport: true} : {})}
          : {path: t.path, op: t.op, ...(t.reads ? {reads: t.reads} : {}), ...(t.noChange ? {noChange: true} : {})});
      const w = operational.localWorkers.workers, branch = session.work_branch;
      const common = {branch, sessionId: session.id};
      for (const role of APPLICATION_ROLES)
        w[role].adk.model = new ScriptedWorkerModel({role, files: files(role), ...common});
      // Recovery workload (Campaign 2): the test file the repair Task edits.
      const failurePath = process.env.DELEMAS_SCRIPTED_TEST_FAILURE === "first_run"
        ? repairTarget([...plan.tasks].reverse().find(t => repairTarget(t)))?.path : undefined;
      w.test.adk.model = new ScriptedTestModel({branch, worker: new ScriptedTestFileWorker(
        {role: "test", files: files("test"), ...common, failurePath})});
      operational.workflow.createBranch.model = new ScriptedRootTaskModel({task_id: "branch",
        agent_id: "orchestrator", depends_on: [], permissions: [plan.branch],
        instruction: "Crea il branch di lavoro approvato a partire da main"});
      operational.workflow.adaptive.model = new ScriptedDecisionModel({plan, branchTaskId: "branch"});
      if (plan.pullRequest && plan.runsTests)
        operational.workflow.draftPullRequest.model = new ScriptedRootTaskModel({task_id: "draft-pr",
          agent_id: "orchestrator", depends_on: ["t99-test"], permissions: [plan.pullRequest],
          instruction: "Crea la Draft PR sul commit testato; non fare mai merge"});
      else delete operational.workflow.draftPullRequest;
      if (scriptedThroughClaude(session)) {
        if (!live.models) throw Error("The session's models are not available");
        const settings = workerSettingsFor(live.models.config);
        for (const role of SPECIALIST_ROLES)
          w[role].adk = {...w[role].adk, model: live.models.wrapScripted(role, w[role].adk.model), ...settings[role]};
        for (const step of ["createBranch", "adaptive", "draftPullRequest"])
          if (operational.workflow[step])
            operational.workflow[step].model = live.models.wrapScripted("adaptive-execution", operational.workflow[step].model);
      }
    } else {
      if (!live.models) throw Error("The session's models are not available");
      // The stored configuration must still be the one bound at Planning.
      if (JSON.stringify(session.model_config) !== JSON.stringify(live.models.config))
        throw Error("The session's model configuration changed after Planning: repeat the Planning");
      // The models and settings bound at Planning: never re-read from the
      // environment or the catalog for an approved session.
      const m = live.models.execution(), w = operational.localWorkers.workers;
      const settings = workerSettingsFor(live.models.config);
      for (const role of SPECIALIST_ROLES)
        w[role].adk = {...w[role].adk, model: m[role], ...settings[role]};
      // One Orchestrator model: Branch proposal, every Task decision, PR proposal.
      operational.workflow.createBranch.model = m.orchestrator;
      operational.workflow.adaptive.model = m.orchestrator;
      if (operational.workflow.draftPullRequest) operational.workflow.draftPullRequest.model = m.orchestrator;
      if (!approved.some(p => p.operation === "create_pull_request")) delete operational.workflow.draftPullRequest;
    }

    // Live view of every Gateway decision of the agents (VP, Rust, OPA).
    const events = operational.rootGateway.audit.events;
    let seen = 0;
    live.auditTimer = setInterval(() => {
      if (events.length === seen) return;
      for (const event of events.slice(seen)) this.#recordDecision(session, event);
      seen = events.length; this.#save(session);
    }, 1500);

    const authority = {snapshot: live.snapshot, workBranch: session.work_branch,
      preliminaryRoot: live.preliminaryRoot, operationalSessionStore: live.operationalSessionStore,
      trustedAgentRegistry: live.trustedAgentRegistry};
    const provision = await createProtectedCanonicalOperationalProvision(authority, operational);
    live.handoff = live.host.createReviewedCanonicalHandoff({provision});
    this.#log(session, scripted ? "SIMULATED agents (no AI): " + plan.tasks.length + " Tasks planned"
      : `${providerLabel(session)} agents (${session.model_config?.model}): the Orchestrator selects Tasks ` +
        "within the signed permissions");
    let result;
    this.#mark(session, "execution_handoff_started");
    try { result = await live.handoff.runApprovedCanonical(); }
    finally {
      // The handoff ended (completed, failed or stopped): no new Gateway
      // request; operations still in flight record their outcome first.
      operational.rootGateway.audit.close();
      clearInterval(live.auditTimer);
      for (const event of events.slice(seen)) this.#recordDecision(session, event);
    }
    this.#mark(session, "execution_handoff_returned");
    session.result = summarizeResult(result);
    if (live.models) {
      const g = live.models.summary();
      session.model_usage_summary = g;
      this.#log(session, `${providerLabel(session)}: ${g.calls_started} calls, ${g.reported_tokens ?? g.reported_total_tokens ?? "?"} tokens reported in the session` +
        (g.provider_retries ? `, ${g.provider_retries} automatic provider retries (${g.provider_attempts} physical attempts)` : ""));
    }
    if (result?.pr_created) {
      session.pull_request = await this.#gitea.pullRequestFor(session.repository.name, session.work_branch)
        .catch(() => null);
      this.#mark(session, "pr_lookup_done");
      // Preview of the Draft PR before the human merge (isolated container,
      // built by the staging service like main).
      if (session.pull_request?.number && this.#staging) {
        try {
          this.#staging.requestPreview(session.repository.name, {pr_number: session.pull_request.number,
            branch: session.work_branch, session_id: session.id});
          this.#log(session, "Draft PR preview requested from the staging service");
        } catch { /* the PR exists anyway; the preview is a convenience */ }
      }
    }
    session.phase = "completed";
    this.#log(session, result?.pr_created
      ? "Completed: Draft PR created. The merge remains a human decision."
      : "Completed without a Draft PR: " + (session.result.reason
        ? "the Orchestrator ended the work. Orchestrator reason (model text): \"" + quoteModelText(session.result.reason) + "\""
        : session.result.status));
    // Retire the operational Root now: nothing else may run under it.
    this.#mark(session, "revocation_started");
    await this.#shutdown(session.id);
    this.#mark(session, "revocation_done");
    this.#log(session, "Operational Root revoked at the end of execution");
  }

  /**
   * Measurement only: end the session's event collection and persist its
   * events and the final measurement facts in separate files (asynchronous,
   * never blocking or failing a session; session.json is not touched).
   */
  #finalizeExperiment(id) {
    try {
      if (!this.#collector.isCollecting(id)) return;
      const bundle = this.#collector.end(id);
      const final = {schema: "delemas-experiment-final/v1", ended_at: new Date().toISOString(),
        timing_events: bundle.events.length, collected: bundle.collected,
        dropped_events: bundle.dropped_events, ambiguous_events: bundle.ambiguous_events};
      const dir = this.#path(id);
      writeFile(join(dir, "experiment-events.json"), JSON.stringify({...final, events: bundle.events}) + "\n", {mode: 0o600})
        .catch(() => {});
      this.#repositoryChange(id).then(change => writeFile(join(dir, "experiment-final.json"),
        JSON.stringify({...final, repository_change: change}, null, 1) + "\n", {mode: 0o600})).catch(() => {});
    } catch { /* measurement never interferes */ }
  }

  /** Files and lines changed by the session's Draft PR (counts only), when one exists. */
  async #repositoryChange(id) {
    const session = this.get(id);
    if (!session?.pull_request?.number || typeof this.#gitea.pullRequestChange !== "function") return null;
    try { return await this.#gitea.pullRequestChange(session.repository.name, session.pull_request.number); }
    catch { return null; }
  }

  #experimentData(id) {
    const session = this.get(id);
    if (!session) throw Error("Session not found");
    const read = name => { try { return JSON.parse(readFileSync(this.#path(id, name), "utf8")); } catch { return null; } };
    const events = read("experiment-events.json");
    const final = read("experiment-final.json");
    if (final?.repository_change) session.repository_change = final.repository_change;
    // The manifest is written at session start; its end time comes from the
    // final measurement file (a copy: session.json is not modified here).
    const ended = final?.ended_at ?? events?.ended_at ?? null;
    const view = ended && session.experiment_manifest && !session.experiment_manifest.timestamps?.ended_at
      ? {...session, experiment_manifest: {...session.experiment_manifest,
          timestamps: {...session.experiment_manifest.timestamps, ended_at: ended}}} : session;
    return {session: view, eventsBundle: events ?? {events: [], collected: false}};
  }

  /** Session-level experimental summary (console card). */
  experimentSummary(id) {
    const {session, eventsBundle} = this.#experimentData(id);
    const {tables, ...summary} = summarizeSession(session, eventsBundle);
    return summary;
  }

  /** Versioned export bundle of one session (no secrets, integrity checksums). */
  exportSession(id) {
    const {session, eventsBundle} = this.#experimentData(id);
    return buildExport({session, eventsBundle});
  }

  /** Engineer-reviewed or independently tested requirement acceptance (separate from the workflow outcome). */
  setAcceptance(id, body) {
    const session = this.get(id);
    if (!session) throw Error("Session not found");
    if (LIVE_PHASES.has(session.phase)) throw Error("Acceptance can be recorded only after the session has ended");
    const record = validateAcceptance(body);
    const stored = JSON.parse(readFileSync(this.#path(id, "session.json"), "utf8"));
    stored.acceptance = record;
    this.#save(stored);
    return record;
  }

  /** Test installations only: the session's model stack around scripted answers. */
  async #scriptedClaudeStack(session, sessionRef) {
    const config = session.model_config;
    const stack = await createSessionModels({config, apiKey: undefined, workBranch: session.work_branch,
      record: entry => this.#recordModelCall(sessionRef.current, entry),
      createProvider: () => { throw Error("Scripted Claude sessions provide each model explicitly"); }});
    const {AnthropicClaudeModel} = await import("../../packages/agent-runtime/src/anthropic-adk-model.mjs");
    return {...stack, wrapScripted: (phase, scripted) => stack.wrap(phase, config.provider === "gemini"
      ? new ScriptedGeminiProvider({scripted, model: config.model})
      : new AnthropicClaudeModel({model: config.model, effort: config.reasoning.value,
          maxOutputTokens: config.max_output_tokens, client: new ScriptedClaudeClient({scripted, model: config.model})}))};
  }

  /**
   * Measurement only: the budget counters of a session that failed (a completed
   * one records them with its result), with the first refusal of the budget
   * gate, so that the outcome names the limit that was reached.
   */
  #recordUsageSummary(session) {
    try {
      const summary = this.#sessionModels.get(session.id)?.summary();
      if (summary) session.model_usage_summary = summary;
    } catch { /* measurement never interferes */ }
    this.#sessionModels.delete(session.id);
  }

  #recordModelCall(session, entry) {
    // Retry layer events: diagnostics, not model calls (no provider text).
    if (entry.event) {
      recordProviderEvent(session, entry);
      this.#save(session);
      return;
    }
    session.model_calls ??= [];
    if (session.model_calls.length < 400) session.model_calls.push({at: new Date().toISOString(), ...entry});
    const name = providerLabel(session);
    if (!entry.ok) session.log.push({at: new Date().toISOString(),
      text: `${name} (${entry.phase}${entry.layer === "budget" && !entry.provider_category ? ", safety limit" : ""}): ${entry.error}`});
    else if (entry.finish && entry.finish !== "STOP") session.log.push({at: new Date().toISOString(),
      text: `${name} (${entry.phase}): response ended with ${entry.finish} (it will be discarded)`});
    this.#save(session);
  }

  #recordDecision(session, event) {
    // Measurement only (opt-in): the Gateway's Prepare records (timing, no content).
    if (event.event === "authorization_prepared") {
      if (timingEnabled() && (session.gateway_prepares ??= []).length < 4000)
        session.gateway_prepares.push({at: event.timestamp, request_id: event.request_id ?? null,
          task_id: event.task_id ?? null, agent: event.agent_role, tool: event.tool,
          operation: event.operation ?? null, prepare_ms: event.prepare_ms ?? null});
      return;
    }
    // Refused requests (malformed, unknown, replay, Prepare refusals): recorded
    // as unverified attempts, separate from the decisions of verified requests.
    if (event.event === "authorization_rejected") {
      if ((session.gateway_rejections ??= []).length < 2000)
        session.gateway_rejections.push({at: event.timestamp, reason: event.reason ?? null,
          agent: typeof event.agent_role === "string" ? event.agent_role : null,
          tool: typeof event.tool === "string" ? event.tool : null,
          resource: typeof event.resource_uri === "string" ? event.resource_uri : null,
          ...attributionOf(event)});
      return;
    }
    if (event.event !== "authorization_executed" && event.event !== "authorization_denied") return;
    const detail = typeof event.provider_error_detail === "string" ? event.provider_error_detail : null;
    session.gateway_decisions.push({at: event.timestamp, agent: event.agent_role,
      tool: event.tool, resource: event.resource_uri, decision: event.decision,
      reason: event.reason ?? null, detail, verification_ms: event.verification_ms, opa_ms: event.opa_ms,
      ...attributionOf(event),
      // Batch reads: which read batch an item belongs to and whether its VP was
      // verified ("performed") or the batch result reused ("reused").
      ...(typeof event.read_batch_id === "string"
        ? {read_batch_id: event.read_batch_id, batch_verification: event.batch_verification ?? null} : {}),
      // Write sets: write batch, its verification mode and the strict second verification time.
      ...(typeof event.write_batch_id === "string"
        ? {write_batch_id: event.write_batch_id, batch_verification: event.batch_verification ?? null,
           ...(typeof event.write_set_reverification_ms === "number"
             ? {reverification_ms: event.write_set_reverification_ms, provider_ms: event.provider_ms,
                commit_sha: event.provider_commit_sha ?? null} : {})} : {}),
      // Measurement only (opt-in): the remaining Gateway audit metrics (no VP, key or content).
      ...(timingEnabled() ? {gateway_timing: gatewayTimingOf(event)} : {})});
    // Tests that ran and failed are an outcome, not a Gateway error.
    if (event.reason === "tests_failed") session.log.push({at: new Date().toISOString(),
      text: `Gateway: ${event.tool} by ${event.agent_role} authorized, tests did not pass (verified Runner FAIL)`});
    else if (detail) session.log.push({at: new Date().toISOString(),
      text: `Gateway: ${event.tool} by ${event.agent_role} failed: ${detail}`});
  }

  async #signViaApprovalServer(server, password, permissionIds) {
    if (!server.listening)
      await new Promise((ok, bad) => {
        server.once("error", bad);
        server.listen(0, "127.0.0.1", () => { server.off("error", bad); ok(); });
      });
    const origin = "http://127.0.0.1:" + server.address().port;
    const call = async (method, path, body, extra = {}) => {
      const response = await fetch(origin + path, {method, redirect: "error",
        headers: {...(body ? {"content-type": "application/json"} : {}),
          ...(method === "POST" ? {origin} : {}), ...extra},
        ...(body ? {body: JSON.stringify(body)} : {}), signal: AbortSignal.timeout(60_000)});
      const data = await response.json().catch(() => ({}));
      return {response, data};
    };
    const login = await call("POST", "/api/login", {password});
    if (login.response.status === 401) throw Error("Incorrect password");
    if (!login.response.ok) throw Error(login.data.error ?? "Could not open the signing session");
    const cookie = String(login.response.headers.get("set-cookie") ?? "").split(";")[0];
    const review = await call("GET", "/api/authorization", undefined, {cookie});
    if (!review.response.ok) throw Error(review.data.error ?? "The proposal is no longer valid");
    const digest = review.data.proposal_digest;
    const approved = await call("POST", "/api/approve", {proposal_digest: digest,
      approved_permission_ids: permissionIds, confirmation: "APPROVE " + digest},
      {cookie, "x-csrf-token": review.data.csrf_token});
    if (approved.response.status !== 201)
      throw Error(approved.response.status === 500
        ? "The approval server refused the signature (the proposal expired or is no longer valid): repeat the Planning"
        : approved.data.error ?? "Signing failed");
    return approved.data;
  }

  /** Stop: retires the live Root (preliminary or operational) and the Gateway. */
  async stop(id) {
    const {session, live} = this.#requireLive(id, ["awaiting_review", "executing"]);
    live.stopRequested = true;
    const previous = session.phase;
    session.phase = "stopping"; this.#save(session);
    try {
      await this.#shutdown(id);
      session.phase = "stopped";
      this.#log(session, previous !== "awaiting_review"
        ? "Session closed: operational Root revoked, agents stopped"
        : "Proposal rejected: preliminary Root revoked, no operational Root issued");
    } catch (error) {
      session.phase = "failed";
      session.error = "Revocation not confirmed, a manual check is needed: " + (error?.message ?? error);
      this.#log(session, "Error: " + session.error);
      throw Error(session.error);
    }
    return session;
  }

  #trackAudit(id, sink) {
    if (!this.#audits.has(id)) this.#audits.set(id, new Set());
    this.#audits.get(id).add(sink);
  }

  /** Close the session's audit sinks: new requests are refused at once;
   * each file closes when the operations already admitted have recorded
   * their outcome. Idempotent. */
  #closeAudits(id) {
    for (const sink of this.#audits.get(id) ?? []) { try { sink.close(); } catch { /* already closed */ } }
    this.#audits.delete(id);
  }

  async #shutdown(id) {
    const live = this.#live.get(id);
    this.#sessionModels.delete(id);
    if (!live) { this.#closeAudits(id); this.#finalizeExperiment(id); return; }
    this.#live.delete(id);
    clearInterval(live.auditTimer);
    try { live.models?.cancel(); } catch { /* already fenced */ }
    try { await (live.handoff ?? live.host).close(); }
    finally {
      await new Promise(ok => live.gatewayServer.close(() => ok()));
      this.#closeAudits(id);
      this.#finalizeExperiment(id);
    }
  }

  #log(session, text, extra) {
    session.log.push({at: new Date().toISOString(), ...this.#offset(session), text, ...(extra ? extra : {})});
    this.#save(session);
  }

  /** Measurement only (opt-in): monotonic ms since the session was created (this process). */
  #offset(session) {
    if (!timingEnabled()) return {};
    const origin = this.#origin.get(session.id);
    return origin === undefined ? {} : {t_ms: Math.round((monotonicMs() - origin) * 1000) / 1000};
  }

  /** Measurement only (opt-in): a named instant of the session timeline (saved). */
  #mark(session, mark) {
    if (!timingEnabled()) return;
    (session.timeline ??= []).push({mark, at: new Date().toISOString(), ...this.#offset(session)});
    this.#save(session);
  }

  /** Engineer credential port of the session's mechanism (Root issuance and
   * revocation). There is no fallback to the other mechanism. */
  #credentialsOf(session) {
    const mechanism = mechanismOf(session);
    const port = mechanism === "capagent" ? this.#core.capagent?.credentials : this.#core.credentials;
    if (!port) throw Error(`The ${mechanism === "capagent" ? "CapAgent" : "DeleMAS"} credential issuer is not ready`);
    return port;
  }

  /** Verifier of the Planning Gateway of this session: the DeleMAS native
   * verifier, or a CapAgent verifier built by the trusted owner. */
  async #planningVerifier(session) {
    if (mechanismOf(session) === "delemas") return this.#core.verifierInstance;
    const {createMechanismVerifier} = await import("../../apps/gateway/src/trusted-verifier-registry.ts");
    return createMechanismVerifier("capagent", () => { throw Error("unreachable"); });
  }

  /** Start Planning for a saved requirement. Returns immediately. */
  start({request, mode, geminiConsent, costConsent, modelSelection, username, userRecord, delegationMechanism, experiment}) {
    // Experiment labels: metadata only, validated before anything starts.
    const labels = validateExperimentLabels(experiment);
    // Delegation mechanism of the session: chosen by the Engineer before
    // Planning, validated here, persisted with the session and never changed.
    const mechanism = delegationMechanism ?? DEFAULT_DELEGATION_MECHANISM;
    try { assertDelegationMechanism(mechanism); }
    catch { throw Error("Unknown delegation framework: choose DeleMAS or CapAgent"); }
    if (!this.#core.engineer?.ok || !this.#core.verifierInstance || !this.#core.credentials)
      throw Error("The Engineer Rust core or the Gateway verifier is not ready");
    if (mechanism === "capagent" && !this.#core.capagent?.ok)
      throw Error("CapAgent is not available in this installation: " + (this.#core.capagent?.detail ?? "not started"));
    if (!FREE_MODES.has(mode) && !isLiveMode(mode)) throw Error("Invalid Planning mode");
    if (FREE_MODES.has(mode) && modelSelection !== undefined)
      throw Error("A free scripted session does not use a model");
    let modelConfig;
    if (isLiveMode(mode)) {
      // Provider, model and reasoning setting: validated against the trusted
      // catalog, bound to the session now and never changed afterwards.
      modelConfig = sessionModelConfig({mode, modelSelection});
      if (geminiConsent !== true && costConsent !== true)
        throw Error(`Using ${PROVIDER_LABELS[modelConfig.provider]} requires explicit consent to its costs`);
    }
    const scriptedProvider = FREE_MODES.has(mode) ? SCRIPTED_PROVIDERS[projectEnv("SCRIPTED_PROVIDER")] : undefined;
    if (scriptedProvider)
      modelConfig = resolveModelSelection(trustedModelCatalog(), {provider: projectEnv("SCRIPTED_PROVIDER"),
        model: projectEnv("SCRIPTED_MODEL") || scriptedProvider.model});
    const id = "s-" + randomBytes(6).toString("hex");
    this.#origin.set(id, monotonicMs());
    mkdirSync(this.#path(id), {recursive: true, mode: 0o700});
    this.#owned.add(id);
    const session = {
      id, phase: "planning", mode: isLiveMode(mode) ? "live" : mode,
      created_at: new Date().toISOString(), created_by: username,
      ...(modelConfig ? {model_config: modelConfig} : {}),
      ...(modelConfig && !isLiveMode(mode) ? {scripted_provider: scriptedProvider.marker,
        scripted_usage: SCRIPTED_USAGE_NOTE} : {}),
      delegation_mechanism: mechanism,
      ...(mechanism === "capagent" ? {delegation_mechanism_revision: this.#core.capagent.revision,
        // Declared adaptation of the library (absent in sessions before 21/12/2026: unadapted b335d83).
        ...(this.#core.capagent.adaptation ? {delegation_mechanism_adaptation: this.#core.capagent.adaptation} : {}),
        // Adapter request granularity in force for this session (trusted configuration).
        delegation_mechanism_variant: "capagent-" + (this.#core.capagent.requestGranularity ?? "grouped")}
        : {delegation_mechanism_variant: "delemas"}),
      request_id: request.id, requirement: request.requirement,
      repository: request.repository, base_sha: request.base_sha,
      work_branch: "feature/" + id, log: [], gateway_decisions: [], proposal: null, error: null,
      ...(timingEnabled() ? {timeline: [{mark: "session_created", at: new Date().toISOString(), t_ms: 0}]} : {})
    };
    // Experimental manifest (effective configuration; no secrets, no decision input).
    try {
      session.experiment_manifest = buildManifest({session, request, labels, limits: {
        session: SESSION_MODEL_LIMITS, phases: PRIVATE_GEMINI_SESSION_LIMITS,
        provider_retry: {delays_ms: [...PROVIDER_RETRY_DELAYS_MS], max_per_session: SESSION_MAX_PROVIDER_RETRIES,
          retryable: {gemini: "HTTP 503 UNAVAILABLE", anthropic: "HTTP 529 overloaded_error"}},
        proposal_review_ms: PROPOSAL_REVIEW_MS, preliminary_root_seconds: MAX_PRELIMINARY_ROOT_SECONDS,
        max_approved_permissions: MAX_APPROVED_PERMISSIONS}});
    } catch { session.experiment_manifest = null; /* measurement never blocks a session */ }
    this.#collector.begin(id);
    this.#save(session);
    this.#runPlanning(session, userRecord).catch(error => {
      // A Planning that failed before becoming live leaves nothing to shut down.
      if (!this.#live.has(session.id)) { this.#closeAudits(session.id); this.#finalizeExperiment(session.id); }
      session.phase = "failed";
      this.#recordUsageSummary(session);
      session.error = session.provider_failure
        ? providerFailureMessage(session.provider_failure, "Planning")
        : error?.message ?? String(error);
      this.#log(session, "Error: " + session.error);
    });
    return session;
  }

  async #runPlanning(session, userRecord) {
    this.#mark(session, "planning_started");
    // 0. Paid mode: free, read-only check of key and model before anything starts.
    if (isLiveMode(session.mode)) {
      const c = session.model_config;
      this.#log(session, `Free check of the ${providerLabel(session)} key and model (${c.model}, ` +
        `${c.reasoning.parameter} ${c.reasoning.value})...`);
      await this.#preflight(c);
      this.#log(session, `${providerLabel(session)} key and model accepted by ` +
        (c.provider === "anthropic" ? "Anthropic" : "Google"));
    }
    const {owner, name} = session.repository;
    const repo = await this.#gitea.repositoryDetail(name);
    // The repository's base (default) branch: Planning reads it, the work
    // branch starts from its pinned commit and the Draft PR targets it.
    session.base_branch = repo.default_branch;
    if (repo.head_sha !== session.base_sha)
      throw Error(`Branch ${repo.default_branch} changed after the request was saved: create a new request`);

    // 1. Repository policy (saved or default) must be enforced by OPA.
    const stored = this.#store.loadPolicy(owner, name);
    let policy;
    if (stored) {
      const {saved_at: _s, ...raw} = stored;
      try { policy = validatePolicy(raw, repo); } catch (error) {
        throw Error("The saved policy of this repository is no longer valid (" +
          error.message + "): fix it and save it again from the Policy dialog");
      }
    } else {
      // The default (with the test profile the repository declares at the
      // pinned commit, if any) becomes the saved policy, so later
      // re-publications (environment page, OPA restart) keep enforcing it.
      ({policy} = await repositoryDefaultPolicy(repo,
        path => this.#gitea.fileText(name, session.base_sha, path)));
      this.#store.savePolicy(policy);
    }
    await this.#opa.publish(this.#store.listPolicies());
    this.#log(session, "Repository policy enforced by OPA");
    // The project profile (Runner image, test phases, test folders) is pinned
    // to the session: its digest enters the proposal the Engineer signs.
    session.project_profile = policy.project_profile;
    session.project_profile_sha256 = projectProfileDigest(policy.project_profile);
    this.#log(session, `Repository test profile: ${policy.project_profile.phases.length} phases ` +
      `(${policy.project_profile.phases.map(p => p.name).join(", ")}), fingerprint ` +
      session.project_profile_sha256.slice(0, 12));
    // Compare with the profile the Engineer last signed for this repository:
    // a changed profile (e.g. after a merge to .github/test-profile.json)
    // must be looked at, not signed by habit.
    const approved = this.#store.loadApprovedProfile?.(owner, name);
    if (!approved) {
      session.profile_review = {status: "first"};
      this.#log(session, "First test profile for this repository: check it before signing");
    } else if (approved.sha256 === session.project_profile_sha256) {
      session.profile_review = {status: "unchanged"};
    } else {
      session.profile_review = {status: "changed", previous_sha256: approved.sha256,
        changes: profileChanges(approved.profile, policy.project_profile)};
      this.#log(session, "Warning: the test profile has changed since the last approval (" +
        session.profile_review.changes.length + " differences)");
    }

    // 2. Trusted owner snapshot of every path at the pinned commit.
    const tree = await this.#gitea.repositoryTree(name, session.base_sha);
    const snapshot = {
      session_id: session.id,
      repository: {authority: AUTHORITY, owner, repository: name},
      base_revision: session.base_sha,
      ...(session.base_branch && session.base_branch !== "main" ? {planning_branch: session.base_branch} : {}),
      hierarchical_preliminary_read: true,
      directories: tree.directories, files: tree.files
    };
    this.#log(session, `Snapshot of ${tree.files.length} files and ${tree.directories.length} directories at commit ${session.base_sha.slice(0, 12)}`);
    this.#mark(session, "snapshot_ready");
    if (session.experiment_manifest) {
      session.experiment_manifest.repository.characterization = snapshotCharacterization(tree, repo);
    }

    // 3. Real Gateway for this repository (in-process HTTP on loopback).
    const local = readEnvFile(join(this.#config.configDir, "local.env"));
    const giteaEnv = readEnvFile(join(this.#config.configDir, "gitea.env"));
    const {GiteaClient} = await import("../../apps/gateway/src/gitea-client.ts");
    const {TrustedPlanningRevisions} = await import("../../apps/gateway/src/planning-revisions.ts");
    const {GatewayRuntime} = await import("../../apps/gateway/src/runtime.ts");
    const {createGatewayHttpServer} = await import("../../apps/gateway/src/http.ts");
    const repository = {authority: AUTHORITY, owner, repository: name};
    const gatewayConfig = {
      bind_host: "127.0.0.1", bind_port: 0,
      prepare: {audience: "cloud-access-gateway", request_ttl_ms: 120000, repository},
      verifier_mode: verifierModeOf(mechanismOf(session)), opa_url: this.#config.opaUrl, opa_timeout_ms: 5000,
      provider_mode: "gitea", gitea_base_url: this.#config.giteaUrl,
      gitea_gateway_token: giteaEnv.GITEA_GATEWAY_TOKEN, gitea_timeout_ms: 30000
    };
    const revisions = new TrustedPlanningRevisions(new GiteaClient({
      baseUrl: this.#config.giteaUrl, token: giteaEnv.GITEA_GATEWAY_TOKEN,
      owner, repository: name, baseBranch: session.base_branch, timeoutMs: 30000}));
    // Planning Gateway decisions are also written durably (owner-private file
    // in the session directory); the Gateway refuses requests if it cannot.
    const {DurableAuditSink} = await import("../../apps/gateway/src/durable-audit-sink.ts");
    const durableAudit = new DurableAuditSink({directory: this.#path(session.id, "planning-audit"),
      session_id: session.id, retainInMemory: false});
    this.#trackAudit(session.id, durableAudit);
    const audit = {get available() { return durableAudit.available; },
      acquire() { durableAudit.acquire(); }, release() { durableAudit.release(); },
      close() { durableAudit.close(); }, emit: event => {
      durableAudit.emit(event);
      if (event.event === "authorization_rejected") {
        if ((session.gateway_rejections ??= []).length < 2000)
          session.gateway_rejections.push({at: event.timestamp, phase: "planning",
            reason: event.reason ?? null, ...attributionOf(event)});
        this.#save(session);
        return;
      }
      const composite = compositeDecisionOf(event);
      if (composite) { session.gateway_decisions.push(composite); this.#save(session); return; }
      if (event.event !== "authorization_executed") return;
      session.gateway_decisions.push({at: event.timestamp, agent: event.agent_role,
        tool: event.tool, resource: event.resource_uri, decision: event.decision,
        reason: event.reason ?? null, verification_ms: event.verification_ms,
        opa_ms: event.opa_ms, vp_size_bytes: event.vp_size_bytes, ...attributionOf(event),
        // Measurement only (opt-in): same allow-listed Gateway metrics as in Execution.
        ...(timingEnabled() ? {phase: "planning", gateway_timing: gatewayTimingOf(event)} : {})});
      this.#save(session);
    }};
    const runtime = new GatewayRuntime(gatewayConfig, {
      verifier: await this.#planningVerifier(session), planningRevisions: revisions, audit});
    const gatewayServer = createGatewayHttpServer(runtime);
    await new Promise(resolve => gatewayServer.listen(0, "127.0.0.1", resolve));
    const gatewayBaseUrl = `http://127.0.0.1:${gatewayServer.address().port}`;
    this.#log(session, mechanismOf(session) === "capagent"
      ? "Gateway started (CapAgent verification + OPA + Gitea)"
      : "Gateway started (Rust verification + OPA + Gitea)");

    // 4. Keys and durable stores of this session (private directories).
    const dirs = {};
    for (const d of ["checkpoints", "approvals", "activation", "tasks", "recovery", "op-sessions", "keys"]) {
      dirs[d] = this.#path(session.id, d);
      mkdirSync(dirs[d], {recursive: true, mode: 0o700});
      chmodSync(dirs[d], 0o700);
    }
    const engineerKey = createPrivateKey({key: Buffer.from(local.ENGINEER_APPROVAL_PRIVATE_KEY_B64, "base64"),
      format: "der", type: "pkcs8"});
    const engineerKeyFile = join(dirs.keys, "engineer.pem");
    writeFileSync(engineerKeyFile, engineerKey.export({format: "pem", type: "pkcs8"}), {mode: 0o600});
    const engineerPublicPem = createPublicKey(engineerKey).export({format: "pem", type: "spki"}).toString();
    const checkpointKey = generateKeyPairSync("ed25519");

    const {AuthorityPlanningCheckpointStore} = await import(
      "../../packages/orchestrator-runtime/src/trusted-authority-planning-checkpoint.ts");
    const {DurableAuthorityOnlyActivationJournal} = await import(
      "../../packages/orchestrator-runtime/src/authority-only-activation-journal.ts");
    const {DurableAuthorityTaskJournal} = await import(
      "../../packages/orchestrator-runtime/src/trusted-authority-task-journal.ts");
    const {TrustedOperationalRecoveryStore} = await import(
      "../../packages/orchestrator-runtime/src/trusted-operational-recovery-store.ts");
    const {TrustedOperationalSessionStore} = await import(
      "../../apps/gateway/src/trusted-operational-session-store.ts");
    const {createTrustedAuthorityOnlyReviewHost} = await import(
      "../../apps/orchestrator/src/trusted-authority-only-review-host.mjs");

    const checkpointStore = new AuthorityPlanningCheckpointStore({
      directory: dirs.checkpoints, trust: {
        trustedKeys: {owner: {public_key_pem: checkpointKey.publicKey.export({format: "pem", type: "spki"}).toString()}},
        expectedSessionId: session.id, expectedRepository: snapshot.repository,
        expectedBaseRevision: session.base_sha, expectedWorkBranch: session.work_branch,
        expectedRequirement: session.requirement}});

    // 5. Planning model: free scripted stand-in, or the session's model with consent.
    let model;
    // Paid-call records must go to the CURRENT in-memory session object: the
    // Execution phase works on a fresh copy loaded at approval time.
    const sessionRef = {current: session};
    let models;
    if (isLiveMode(session.mode)) {
      const config = session.model_config;
      models = await createSessionModels({config, apiKey: process.env[config.credential_env],
        workBranch: session.work_branch,
        record: entry => this.#recordModelCall(sessionRef.current, entry)});
      this.#sessionModels.set(session.id, models);
      model = models.planning();
      this.#log(session, `Planner: ${providerLabel(session)} (${config.model}, ${config.reasoning.parameter} ` +
        `${config.reasoning.value}), with per-session call and token limits`);
    } else {
      model = new ScriptedPlannerModel({snapshotFiles: tree.files, snapshotDirectories: tree.directories,
        requirement: session.requirement, baseBranch: session.base_branch,
        // Benchmark-only override (batch-read E2E with up to 15 signed reads per Task).
        fileLimit: scriptedFileLimit(),
        // Validation option: Planning reads as one composite Gateway request.
        readMode: projectEnv("SCRIPTED_PLANNER_READS") === "composite" ? "composite" : "single",
        // Campaign 2 workloads: exact, directory, mixed or shared-ancestor grants.
        scope: scriptedScope()});
      this.#log(session, "Planner: SIMULATED (no AI, no cost)");
      if (scriptedThroughClaude(session)) {
        models = await this.#scriptedClaudeStack(session, sessionRef);
        this.#sessionModels.set(session.id, models);
        model = models.wrapScripted("planning", model);
        this.#log(session, `Scripted answers go through the ${providerLabel(session)} model stack ` +
          `(${session.model_config.model}, offline, synthetic token counts)`);
      }
    }

    const roleDid = role => local[`ROLE_DID_${role}`];
    const statusIndex = () => String(this.#nextStatus++);
    const preliminaryRoot = {
      credential_id: `urn:delegation:${session.id}:preliminary`,
      // Canonical maximum: it must outlive Planning plus the review window.
      validity_seconds: MAX_PRELIMINARY_ROOT_SECONDS,
      credential_status: {type: "BitstringStatusListEntry", statusPurpose: "revocation",
        statusListIndex: statusIndex(), statusListCredential: STATUS_LIST}
    };
    session.operational_status_index = statusIndex();
    this.#log(session, "Issuing the read-only preliminary Root...");

    const operationalSessionStore = new TrustedOperationalSessionStore(dirs["op-sessions"]);
    // Every specialist of the shared registry (the Orchestrator chooses
    // among them per Task) plus the Orchestrator itself.
    const trustedAgentRegistry = {
      ...Object.fromEntries(SPECIALIST_ROLES.map(role => [role, {
        did: roleDid(roleEnvKey(role)), card_ref: "trusted:" + role,
        capabilities: role === TEST_ROLE ? ["read_file", "update_file", "create_file", "run_tests"]
          : ["read_file", "update_file", "create_file"]}])),
      orchestrator: {did: roleDid("ORCHESTRATOR"), card_ref: "trusted:orchestrator",
        capabilities: ["create_branch", "create_pull_request"]}
    };
    let host;
    try {
    host = await createTrustedAuthorityOnlyReviewHost({
      snapshot, requirement: session.requirement, workBranch: session.work_branch, preliminaryRoot,
      checkpoint: {store: checkpointStore, backendKeyId: "owner", lifetimeMs: PROPOSAL_REVIEW_MS,
        backendPrivateKeyPem: checkpointKey.privateKey.export({format: "pem", type: "pkcs8"}).toString()},
      activationJournal: new DurableAuthorityOnlyActivationJournal(dirs.activation),
      taskJournal: new DurableAuthorityTaskJournal(dirs.tasks),
      operationalRecoveryStore: new TrustedOperationalRecoveryStore(dirs.recovery),
      operationalSessionStore,
      approval: {engineerDid: roleDid("ENGINEER"), keyId: "engineer-console",
        publicKeyPem: engineerPublicPem, privateKeyFile: engineerKeyFile,
        receiptDirectory: dirs.approvals,
        passwordSaltHex: userRecord.salt, passwordScryptHex: userRecord.hash},
      planner: {...(isLiveMode(session.mode)
        ? {model, planId: session.id, maxModelTurns: 24, maxProposalRevisions: 2,
           ...(session.model_config.provider === "gemini"
             ? {thinkingLevel: session.model_config.reasoning.value} : {}),
           maxModelCallMs: 180000, maxOutputTokens: session.model_config.roles.planning.max_output_tokens,
           maxPlanningMs: 600000}
        : {model, planId: session.id, maxModelTurns: 3, maxProposalRevisions: 0}),
        projectProfileSha256: session.project_profile_sha256},
      projectTestSourceProfile: testSourceProfileOf(session.project_profile),
      baseBranch: session.base_branch,
      ...(projectEnv("BATCH_WRITES") !== "0" ? {batchWritesEnabled: true} : {}),
      trustedAgentRegistry,
      credentials: this.#credentialsOf(session),
      planningRevisions: revisions,
      gateway: {gatewayBaseUrl, adapterToken: local.ADAPTER_CALLER_ORCHESTRATOR,
        fetchFn: fetch, timeoutMs: 60000,
        ...(mechanismOf(session) !== "delemas" ? {delegationMechanism: mechanismOf(session)} : {})}
    });
    } catch (error) {
      // The host retires its own preliminary Root on failure; close the Gateway.
      await new Promise(ok => gatewayServer.close(() => ok()));
      throw error;
    }

    const checkpoint = await checkpointStore.load();
    session.proposal = {
      // Same IDs as the canonical approval server: permission-<n> in order.
      permissions: checkpoint.proposal.requested_permissions
        .map((p, i) => ({id: "permission-" + (i + 1), ...p})),
      assumptions: checkpoint.assumptions ?? [], uncertainties: checkpoint.uncertainties ?? [],
      verified_source_reads: checkpoint.verified_source_reads ?? null,
      // After this instant the signed proposal can no longer be approved.
      expires_at: checkpoint.expires_at
    };
    session.phase = "awaiting_review";
    if (session.experiment_manifest) {
      session.experiment_manifest.project_profile = profileFacts(session.project_profile, session.project_profile_sha256);
      session.experiment_manifest.planner = isLiveMode(session.mode)
        ? {max_model_turns: 24, max_proposal_revisions: 2, max_model_call_ms: 180000,
           max_output_tokens: session.model_config.roles.planning.max_output_tokens, max_planning_ms: 600000,
           reasoning: session.model_config.reasoning}
        : {max_model_turns: 3, max_proposal_revisions: 0, scripted: true};
    }
    this.#mark(session, "proposal_ready");
    this.#live.set(session.id, {mechanism: mechanismOf(session), host, gatewayServer, gatewayBaseUrl, revisions, checkpointStore,
      snapshot, dirs, preliminaryRoot, operationalSessionStore, trustedAgentRegistry, models, sessionRef,
      engineerKeyFile, engineerPublicPem});
    this.#log(session, `Proposal ready: ${session.proposal.permissions.length} permissions to review`);
    if (models) {
      const g = models.summary();
      this.#log(session, `${providerLabel(session)} during Planning: ${g.calls_started} calls, ${g.reported_total_tokens} tokens reported`);
    }
  }
}

export {SESSION_ID};
