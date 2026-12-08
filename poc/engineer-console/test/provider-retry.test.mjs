/**
 * Bounded retry of a transient model-provider unavailability (HTTP 503) and
 * the console's reporting of provider failures. Offline: the provider is a
 * scripted stand-in; waits are recorded, not slept.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {BaseLlm, FunctionTool, LlmAgent, Runner, InMemorySessionService} from "@google/adk";
import {z} from "zod";
import {TransientProviderRetryModel, classifyProviderError, createProviderRetryState, abortableSleep,
  PROVIDER_RETRY_DELAYS_MS} from "../src/provider-retry.mjs";
import {createSessionGeminiModels} from "../src/gemini-models.mjs";
import {recordProviderEvent, executionFailureMessage, providerFailureMessage} from "../src/sessions.mjs";
import {runTrustedAuthorityOnlyAdaptiveWorkLoop} from
  "../../packages/orchestrator-runtime/src/trusted-authority-only-adaptive-work-loop.mjs";
import {SAMPLE_TEST_SOURCES} from "../../packages/plan-contracts/test/fixtures/test-sources.mjs";

/** Same shape as @google/genai ApiError. */
const apiError = (status, apiStatus) => Object.assign(
  Error(JSON.stringify({error: {code: status, message: "provider said no", status: apiStatus}})),
  {name: "ApiError", status});
const UNAVAILABLE = () => apiError(503, "UNAVAILABLE");
const reply = (parts, tokens = 15) => ({content: {role: "model", parts},
  usageMetadata: {promptTokenCount: tokens - 5, candidatesTokenCount: 5, totalTokenCount: tokens}, finishReason: "STOP"});
const text = value => reply([{text: typeof value === "string" ? value : JSON.stringify(value)}]);

/** Scripted provider: each request consumes one step (Error = thrown before any response). */
class ScriptedProvider extends BaseLlm {
  constructor(script, log = []) { super({model: "gemini-3.8-flash"}); this.script = script; this.log = log; }
  async *generateContentAsync(request) {
    const step = this.script.shift();
    this.log.push({contents: request?.contents?.length ?? null});
    if (step === undefined) throw Error("script exhausted");
    if (step instanceof Error) throw step;
    // Like ADK Gemini: the request may be mutated before the attempt fails.
    if (step.appendThenThrow) { request.contents.push({role: "user", parts: [{text: "appended"}]}); throw step.appendThenThrow; }
    if (step.partial) { yield step.partial; throw step.error; }
    yield step.response ?? step;
  }
  connect() { throw Error("offline"); }
}
const drain = async gen => { const out = []; for await (const r of gen) out.push(r); return out; };
function retryModel(script, {state, sleep, record} = {}) {
  const delays = [], events = [];
  const provider = new ScriptedProvider(script);
  const model = new TransientProviderRetryModel({delegate: provider, phase: "adaptive-execution",
    record: e => { events.push(e); record?.(e); }, state: state ?? createProviderRetryState(),
    sleep: sleep ?? (async ms => { delays.push(ms); })});
  return {model, provider, delays, events};
}

test("classification: only HTTP 503 UNAVAILABLE is retryable", () => {
  assert.deepEqual(classifyProviderError(UNAVAILABLE()),
    {category: "provider_unavailable", retryable: true, http_status: 503, api_status: "UNAVAILABLE"});
  for (const [error, category] of [
    [apiError(429, "RESOURCE_EXHAUSTED"), "quota_exhausted"], [apiError(401, "UNAUTHENTICATED"), "authentication"],
    [apiError(403, "PERMISSION_DENIED"), "authentication"], [apiError(400, "INVALID_ARGUMENT"), "invalid_request"],
    [apiError(404, "NOT_FOUND"), "invalid_request"], [apiError(500, "INTERNAL"), "provider_internal"],
    [apiError(504, "DEADLINE_EXCEEDED"), "provider_timeout"], [Error("fetch failed"), "network_or_unknown"],
    [Object.assign(Error("aborted"), {name: "AbortError"}), "cancelled_or_timeout"]]) {
    const c = classifyProviderError(error);
    assert.equal(c.category, category, error.message);
    assert.equal(c.retryable, false, category);
  }
  // A 503 after the caller's signal was aborted is a cancellation, not a retry.
  const aborted = new AbortController(); aborted.abort();
  assert.equal(classifyProviderError(UNAVAILABLE(), aborted.signal).retryable, false);
});

test("HTTP 503 then success: one retry after 2 s, same request, response passed through once", async () => {
  const {model, provider, delays, events} = retryModel([Object.assign(UNAVAILABLE()), text("ok")]);
  const request = {contents: [{role: "user", parts: [{text: "q"}]}]};
  const out = await drain(model.generateContentAsync(request));
  assert.equal(out.length, 1);
  assert.deepEqual(delays, [2000]);
  assert.equal(provider.log.length, 2);
  assert.deepEqual(events.map(e => e.event), ["provider_retry", "provider_recovered"]);
  assert.equal(events[0].delay_ms, 2000);
  assert.equal(events[1].attempts, 2);
});

test("three transient failures then success: waits 2, 4 and 8 s", async () => {
  const {model, provider, delays} = retryModel([UNAVAILABLE(), UNAVAILABLE(), UNAVAILABLE(), text("ok")]);
  assert.equal((await drain(model.generateContentAsync({contents: []}))).length, 1);
  assert.deepEqual(delays, [...PROVIDER_RETRY_DELAYS_MS]);
  assert.deepEqual(delays, [2000, 4000, 8000]);
  assert.equal(provider.log.length, 4);
});

test("retry limit exhausted: the original error propagates, annotated, after 4 attempts", async () => {
  const {model, provider, delays, events} = retryModel([UNAVAILABLE(), UNAVAILABLE(), UNAVAILABLE(), UNAVAILABLE(), text("never")]);
  await assert.rejects(drain(model.generateContentAsync({contents: []})), error => {
    assert.equal(error.status, 503);
    assert.equal(error.providerFailure.reason, "retries_exhausted");
    assert.equal(error.providerFailure.attempts, 4);
    assert.equal(error.providerFailure.retries, 3);
    return true;
  });
  assert.equal(provider.log.length, 4);
  assert.deepEqual(delays, [2000, 4000, 8000]);
  assert.equal(events.at(-1).event, "provider_failed");
});

test("permanent errors are never retried", async () => {
  for (const error of [apiError(429, "RESOURCE_EXHAUSTED"), apiError(401, "UNAUTHENTICATED"),
    apiError(403, "PERMISSION_DENIED"), apiError(400, "INVALID_ARGUMENT"), apiError(500, "INTERNAL"),
    apiError(504, "DEADLINE_EXCEEDED"), Error("fetch failed")]) {
    const {model, provider, delays, events} = retryModel([error, text("never")]);
    await assert.rejects(drain(model.generateContentAsync({contents: []})), e => e === error);
    assert.equal(provider.log.length, 1, error.message);
    assert.deepEqual(delays, []);
    assert.equal(events.length, 1);
    assert.equal(events[0].reason, "not_retryable");
  }
});

test("a failure after part of the response was passed on is never retried", async () => {
  const {model, provider, delays, events} = retryModel([{partial: text("half"), error: UNAVAILABLE()}, text("never")]);
  const seen = [];
  await assert.rejects((async () => { for await (const r of model.generateContentAsync({contents: []})) seen.push(r); })());
  assert.equal(seen.length, 1);
  assert.equal(provider.log.length, 1);
  assert.deepEqual(delays, []);
  assert.equal(events[0].reason, "partial_response");
});

test("each retry re-sends the original request (content appended by a failed attempt removed)", async () => {
  const {model, provider} = retryModel([{appendThenThrow: UNAVAILABLE()}, text("ok")]);
  const request = {contents: [{role: "model", parts: [{text: "previous"}]}]};
  await drain(model.generateContentAsync(request));
  assert.deepEqual(provider.log.map(l => l.contents), [1, 1], "the retry sees the original one-entry request");
});

test("STOP or the call deadline during the wait: no further attempt, cancelled outcome", async () => {
  const controller = new AbortController();
  const {model, provider, events} = retryModel([UNAVAILABLE(), text("never")],
    {sleep: (ms, signal) => { controller.abort(); return abortableSleep(ms, signal); }});
  await assert.rejects(drain(model.generateContentAsync({contents: []}, false, controller.signal)),
    e => e.providerFailure?.reason === "cancelled_during_backoff");
  assert.equal(provider.log.length, 1);
  assert.equal(events.at(-1).category, "cancelled_or_timeout");
  assert.equal(events.at(-1).previous_category, "provider_unavailable");
});

test("session retry limit: retries stop when the session's allowance is used", async () => {
  const state = createProviderRetryState({maxRetries: 1});
  const first = retryModel([UNAVAILABLE(), text("ok")], {state});
  await drain(first.model.generateContentAsync({contents: []}));
  const second = retryModel([UNAVAILABLE(), text("never")], {state});
  await assert.rejects(drain(second.model.generateContentAsync({contents: []})),
    e => e.providerFailure.reason === "session_retry_limit");
  assert.equal(second.provider.log.length, 1);
  assert.equal(state.retries, 1);
});

/** Session model stack (budget -> retry -> provider observer -> provider). */
async function sessionStack(script, {retrySleep} = {}) {
  const records = [], provider = new ScriptedProvider(script), delays = [];
  const gemini = await createSessionGeminiModels({apiKey: "unused", model: "gemini-3.8-flash",
    record: e => records.push(e), createProvider: () => provider, workBranch: "feature/s-retrytest",
    retrySleep: retrySleep ?? (async ms => { delays.push(ms); })});
  return {gemini, records, provider, delays};
}

test("session stack: a retried call is ONE budget call, physical attempts counted separately", async () => {
  const {gemini, records, delays} = await sessionStack([UNAVAILABLE(), text("ok")]);
  const orchestrator = gemini.execution().orchestrator;
  const out = await drain(orchestrator.generateContentAsync({contents: [{role: "user", parts: [{text: "q"}]}]}));
  assert.equal(out.length, 1);
  assert.deepEqual(delays, [2000]);
  const s = gemini.summary();
  assert.equal(s.calls_started, 1);
  assert.equal(s.reported_total_tokens, 15, "tokens only from the successful attempt");
  assert.equal(s.provider_attempts, 2);
  assert.equal(s.provider_retries, 1);
  assert.equal(s.provider_recovered_calls, 1);
  assert.equal(s.blocked, false);
  const providerRows = records.filter(r => r.layer === "provider" || (!r.event && r.ok));
  assert.equal(records.filter(r => !r.event && r.ok === false && r.layer === "provider").length, 1,
    "the failed physical attempt is recorded");
  assert.ok(providerRows.length >= 1);
  assert.ok(!JSON.stringify(records).includes("unused"), "no API key in records");
});

test("session stack: STOP during the wait fences the whole session", async () => {
  let gemini;
  const stack = await sessionStack([UNAVAILABLE(), text("never")],
    {retrySleep: (ms, signal) => { gemini.cancel(); return abortableSleep(ms, signal); }});
  gemini = stack.gemini;
  const orchestrator = gemini.execution().orchestrator;
  await assert.rejects(drain(orchestrator.generateContentAsync({contents: []})));
  assert.equal(stack.provider.log.length, 1);
  assert.equal(gemini.summary().blocked, true);
  assert.equal(stack.records.filter(r => r.event === "provider_failed")[0].reason, "cancelled_during_backoff");
});

test("no duplication: a tool already executed in the Task is not executed again when a later call is retried", async () => {
  let executions = 0;
  const tool = new FunctionTool({name: "record_effect", description: "Records one effect",
    parameters: z.object({value: z.string()}), execute: async () => { executions++; return {ok: true}; }});
  const {gemini, provider} = await sessionStack([
    reply([{functionCall: {name: "record_effect", args: {value: "once"}}}]),
    UNAVAILABLE(), UNAVAILABLE(),
    text("done")]);
  const agent = new LlmAgent({name: "retry_probe", model: gemini.execution().backend, instruction: "x",
    tools: [tool]});
  const sessions = new InMemorySessionService();
  await sessions.createSession({appName: "retry", userId: "u", sessionId: "s"});
  const runner = new Runner({appName: "retry", agent, sessionService: sessions});
  const events = [];
  for await (const event of runner.runAsync({userId: "u", sessionId: "s",
    newMessage: {role: "user", parts: [{text: "go"}]}})) events.push(event);
  assert.equal(executions, 1, "the tool call happened once");
  assert.equal(provider.log.length, 4, "1 call + (2 failed attempts + 1 success) for the second call");
  assert.equal(gemini.summary().calls_started, 2);
  assert.ok(events.some(e => e.content?.parts?.some(p => p.text === "done")));
  assert.ok(!events.some(e => e.errorCode || e.errorMessage));
});

// ---- Reproduction of s-b5598e5d7a91: Runner PASS, then 503 on the next Orchestrator call.
const branch = "feature/sample-change", repo = "gitea://gitea.local/thesis/sample-app";
const grant = role => ({operation: role === "test" ? "run_tests" : "update_file",
  resource: repo + "/branches/feature%2Fsample-change" + (role === "test" ? "" : "/files/apps/" + role + ".ts")});
const candidate = (role, index) => ({action: "delegate", task: {task_id: "task-" + index, agent_id: role,
  depends_on: index ? ["task-" + (index - 1)] : [], permissions: [grant(role)], instruction: "Perform " + role + " approved work"}});
function loopFixture() {
  const verified = [], events = [], log = [];
  let head = "a".repeat(40);
  const hooks = {
    async readContext() { return {requirement: "Implement the approved change", branch,
      rootPermissions: ["backend", "test"].map(grant),
      agents: Object.fromEntries(["backend", "test"].map(agent_id => [agent_id, {capabilities: [grant(agent_id).operation]}])),
      previousTasks: verified.map(p => ({task_id: p.task_id, agent_id: p.agent_id})), nextEpoch: verified.length + 1,
      executionProgress: {current_head_sha: head, completed_work: verified.map(p => ({task_id: p.task_id,
        agent_id: p.agent_id, operation: grant(p.agent_id).operation, instruction: p.instruction}))}}; },
    async beforeDecision() { events.push("decision"); },
    async executeTask(task) {
      events.push("dispatch:" + task.agent_id);
      if (task.agent_id !== "test") head = "b".repeat(40);
      else log.push({text: "Runner result: PASS"});
      verified.push({...task, tested: task.agent_id === "test" ? head : undefined});
    },
    async confirmReady() {
      const last = verified.filter(p => p.agent_id === "test").at(-1);
      if (!last || last.tested !== head) throw Error("no independent current Test");
      return {status: "owner_verified_tested_head_not_pr_authorized", tested_commit_sha: head,
        task_id: last.task_id, runtime_task_id: "runtime-" + last.task_id};
    },
    async retire() { events.push("retire"); }
  };
  return {hooks, events, log, verified};
}
const READY = {action: "ready_for_pr", reason: "Latest independently verified Runner PASS"};

test("reproduction: Runner PASS, 503 on the next Orchestrator call, retry succeeds, session reaches PR readiness", async () => {
  const {gemini, records, delays, provider} = await sessionStack([text(candidate("backend", 0)), text(candidate("test", 1)),
    UNAVAILABLE(), text(READY)]);
  const f = loopFixture();
  const result = await runTrustedAuthorityOnlyAdaptiveWorkLoop({model: gemini.execution().orchestrator, hooks: f.hooks,
    projectTestSourceProfile: SAMPLE_TEST_SOURCES});
  assert.equal(result.status, "owner_adaptive_work_ready_for_pr");
  assert.deepEqual(f.events.filter(e => e.startsWith("dispatch:")), ["dispatch:backend", "dispatch:test"],
    "every Task, Runner execution and write ran exactly once");
  assert.deepEqual(delays, [2000]);
  assert.equal(provider.log.length, 4);
  assert.equal(gemini.summary().calls_started, 3);
  const session = {log: [...f.log]};
  for (const r of records.filter(r => r.event)) recordProviderEvent(session, r);
  assert.equal(session.provider_failure, undefined);
  assert.ok(session.log.some(l => /automatic retry 1 of 3 in 2 s/u.test(l.text)));
  assert.ok(session.log.some(l => /succeeded at attempt 2/u.test(l.text)));
});

test("reproduction, retries exhausted: the console names the provider failure, not the Runner PASS", async () => {
  const {gemini, records, delays} = await sessionStack([text(candidate("backend", 0)), text(candidate("test", 1)),
    UNAVAILABLE(), UNAVAILABLE(), UNAVAILABLE(), UNAVAILABLE()]);
  const f = loopFixture();
  const error = await runTrustedAuthorityOnlyAdaptiveWorkLoop({model: gemini.execution().orchestrator, hooks: f.hooks,
    projectTestSourceProfile: SAMPLE_TEST_SOURCES}).then(() => null, e => e);
  assert.ok(error, "the session stops");
  assert.deepEqual(delays, [2000, 4000, 8000]);
  assert.deepEqual(f.events.filter(e => e.startsWith("dispatch:")), ["dispatch:backend", "dispatch:test"]);
  // Before the correction the console showed the generic denial plus the last Runner line:
  assert.equal(executionFailureMessage({error: Error("Authority-only model Task choice denied"), log: f.log}),
    "Execution stopped: Authority-only model Task choice denied", "a Runner PASS is never a cause");
  const session = {log: [...f.log]};
  for (const r of records.filter(r => r.event)) recordProviderEvent(session, r);
  assert.equal(session.provider_failure.category, "provider_unavailable");
  assert.equal(session.provider_failure.phase, "adaptive-execution");
  assert.equal(session.provider_failure.attempts, 4);
  const message = executionFailureMessage({error, log: session.log, providerFailure: session.provider_failure});
  assert.match(message, /^Execution stopped: Gemini was temporarily unavailable \(HTTP 503 UNAVAILABLE\) after 3 automatic retries during a model call of the Orchestrator\./u);
  assert.match(message, /not an authorization, budget or test failure/u);
  assert.doesNotMatch(message, /Runner result|choice denied/u);
  assert.ok(!JSON.stringify(session).includes("unused"), "no API key in the session record");
});

test("console cause: latest Runner/Gateway line only; a repaired FAIL followed by PASS is not a cause", () => {
  const error = Error("other");
  assert.equal(executionFailureMessage({error, log: [{text: "Runner result: FAIL (first failed phase: tests)"},
    {text: "Runner result: PASS"}]}), "Execution stopped: other");
  assert.equal(executionFailureMessage({error, log: [{text: "Runner result: FAIL (first failed phase: tests)"}]}),
    "Execution stopped: other — Cause: Runner result: FAIL (first failed phase: tests)");
  assert.match(providerFailureMessage({phase: "planning", category: "quota_exhausted", http_status: 429,
    api_status: "RESOURCE_EXHAUSTED", retries: 0}, "Planning"),
  /^Planning stopped: the Gemini quota is exhausted \(HTTP 429 RESOURCE_EXHAUSTED\) during a model call of the Planner\./u);
  assert.match(providerFailureMessage({phase: "backend", category: "cancelled_or_timeout", retries: 1}, "Execution"),
    /time limit or was cancelled; this is not an authorization or test failure/u);
});
