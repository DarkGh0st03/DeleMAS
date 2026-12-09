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

// ---- Claude: provider-specific classification, same bounded retry layer ----
import {APIError, APIUserAbortError, APIConnectionError, APIConnectionTimeoutError} from "@anthropic-ai/sdk";
import {describeProviderFailure} from "../src/provider-retry.mjs";

const claudeError = (status, type, headers = {}) => APIError.generate(status,
  {type: "error", error: {type, message: "provider said no"}, request_id: "req_test"},
  "provider said no", new Headers(headers));

test("Claude classification: only 529 overloaded is retryable, never against x-should-retry false", () => {
  const c = (e, signal) => classifyProviderError(e, signal, "anthropic");
  assert.deepEqual(c(claudeError(529, "overloaded_error")),
    {category: "provider_unavailable", retryable: true, http_status: 529, api_status: "overloaded_error"});
  assert.equal(c(claudeError(529, "overloaded_error", {"x-should-retry": "false"})).retryable, false);
  const cases = [[429, "rate_limit_error", "quota_exhausted"], [402, "billing_error", "quota_exhausted"],
    [401, "authentication_error", "authentication"], [403, "permission_error", "authentication"],
    [400, "invalid_request_error", "invalid_request"], [404, "not_found_error", "invalid_request"],
    [413, "request_too_large", "invalid_request"], [500, "api_error", "provider_internal"],
    [503, "api_error", "provider_internal"], [504, "timeout_error", "provider_timeout"]];
  for (const [status, type, category] of cases) {
    const r = c(claudeError(status, type, {"x-should-retry": "true"}));
    assert.equal(r.category, category, `${status}`);
    assert.equal(r.retryable, false, `${status} must not be retried`);
  }
  assert.equal(c(new APIUserAbortError()).category, "cancelled_or_timeout");
  assert.equal(c(new APIConnectionTimeoutError()).category, "provider_timeout");
  assert.equal(c(new APIConnectionError({message: "reset"})).category, "network_or_unknown");
  const aborted = AbortSignal.abort();
  assert.equal(c(claudeError(529, "overloaded_error"), aborted).retryable, false);
  // Gemini classification is unchanged for the same status codes.
  assert.equal(classifyProviderError(apiError(503, "UNAVAILABLE")).retryable, true);
  assert.equal(classifyProviderError(claudeError(529, "overloaded_error")).retryable, false);
});

test("Claude retry: 529 then success inside the same call; partial or non-retryable answers are never re-sent", async () => {
  class ClaudeScript extends BaseLlm {
    constructor(script) { super({model: "claude-sonnet-5-5"}); this.script = script; this.calls = 0; }
    async *generateContentAsync() {
      this.calls++;
      const step = this.script.shift();
      if (step instanceof Error) throw step;
      if (step.partial) { yield step.partial; throw step.error; }
      yield step;
    }
    connect() { throw Error("offline"); }
  }
  const records = [], waits = [];
  const ok = reply([{text: "done"}]);
  const provider = new ClaudeScript([claudeError(529, "overloaded_error"), claudeError(529, "overloaded_error"), ok]);
  const model = new TransientProviderRetryModel({delegate: provider, phase: "backend", provider: "anthropic",
    record: r => records.push(r), sleep: async ms => { waits.push(ms); }});
  const out = await drain(model.generateContentAsync({contents: []}, false));
  assert.deepEqual(out, [ok]);
  assert.equal(provider.calls, 3);
  assert.deepEqual(waits, PROVIDER_RETRY_DELAYS_MS.slice(0, 2));
  assert.deepEqual(records.map(r => [r.event, r.provider]),
    [["provider_retry", "anthropic"], ["provider_retry", "anthropic"], ["provider_recovered", "anthropic"]]);

  for (const script of [[claudeError(429, "rate_limit_error")], [claudeError(401, "authentication_error")],
    [{partial: ok, error: claudeError(529, "overloaded_error")}]]) {
    const p = new ClaudeScript(script), rec = [];
    const m = new TransientProviderRetryModel({delegate: p, phase: "planning", provider: "anthropic",
      record: r => rec.push(r), sleep: async () => { throw Error("must not wait"); }});
    await assert.rejects(drain(m.generateContentAsync({contents: []}, false)));
    assert.equal(p.calls, 1, "not retried");
    assert.equal(rec.at(-1).event, "provider_failed");
  }
  assert.throws(() => new TransientProviderRetryModel({delegate: provider, phase: "x", provider: "openai"}),
    /known provider/u);
});

test("console wording names the provider of the failure; Gemini wording unchanged", () => {
  assert.equal(describeProviderFailure({category: "authentication", http_status: 401}),
    "Google rejected the Gemini key (HTTP 401)");
  assert.equal(describeProviderFailure({provider: "anthropic", category: "provider_unavailable",
    http_status: 529, api_status: "overloaded_error", retries: 3}),
  "Claude was temporarily unavailable (HTTP 529 overloaded_error) after 3 automatic retries");
  assert.equal(describeProviderFailure({provider: "anthropic", category: "authentication", http_status: 401}),
    "Anthropic rejected the Claude key (HTTP 401)");
});
