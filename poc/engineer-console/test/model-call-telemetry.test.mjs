/** Model-call telemetry: Gemini usage semantics, unavailable fields, cost at the applicable rate. */
import test from "node:test";
import assert from "node:assert/strict";
import {usageRecord, rateFor} from "../src/gemini-models.mjs";

test("cached tokens are part of the prompt; thinking is output; total is not re-added", () => {
  const r = usageRecord({promptTokenCount: 1000, cachedContentTokenCount: 200, candidatesTokenCount: 300,
    thoughtsTokenCount: 100, totalTokenCount: 1400}, "gemini-3.8-flash", new Date("2026-12-10T10:00:00Z"));
  assert.equal(r.input_tokens, 1000); assert.equal(r.cached_tokens, 200);
  assert.equal(r.output_tokens, 300); assert.equal(r.thinking_tokens, 100); assert.equal(r.total_tokens, 1400);
  // (1000-200)*0.75 + 200*0.075 + (300+100)*3.75 per 1M tokens
  assert.equal(r.estimated_cost_usd, 0.002115);
  assert.equal(r.cost_rate, "introductory until 2026-12-31");
  assert.deepEqual(r.cost_fields_missing, []);
});

test("absent fields stay null (never zero) and are listed", () => {
  const r = usageRecord({promptTokenCount: 10, candidatesTokenCount: 5}, "gemini-3.8-flash", new Date("2026-12-10T10:00:00Z"));
  assert.equal(r.thinking_tokens, null); assert.equal(r.cached_tokens, null); assert.equal(r.total_tokens, null);
  assert.deepEqual(r.cost_fields_missing, ["thinking_tokens", "cached_tokens"]);
});

test("no cost without input/output counts or for an unpriced model; rate switches on 2027-01-01", () => {
  assert.equal(usageRecord({candidatesTokenCount: 5}, "gemini-3.8-flash").estimated_cost_usd, null);
  assert.equal(usageRecord({promptTokenCount: 1, candidatesTokenCount: 1}, "other-model").estimated_cost_usd, null);
  assert.equal(rateFor("gemini-3.8-flash", new Date("2026-12-31T23:00:00Z")).input, 0.75);
  assert.equal(rateFor("gemini-3.8-flash", new Date("2027-01-01T01:00:00Z")).input, 1.5);
});

// ---- Provider-independent stack: Claude through the session factory ----
import {BaseLlm} from "@google/adk";
import {APIError} from "@anthropic-ai/sdk";
import {createSessionModels, workerSettingsFor, preflightAnthropic, preflightModel, scrub}
  from "../src/gemini-models.mjs";
import {AnthropicClaudeModel} from "../../packages/agent-runtime/src/anthropic-adk-model.mjs";
import {resolveModelSelection, trustedModelCatalog} from "../../packages/plan-contracts/src/model-catalog.mjs";

const claudeConfig = resolveModelSelection(trustedModelCatalog(), {provider: "anthropic", model: "claude-haiku-5-5"});
const claudeMessage = (text, u) => ({id: "msg", type: "message", role: "assistant", model: "claude-haiku-5-5",
  content: [{type: "text", text}], stop_reason: "end_turn", usage: u});
const fakeAnthropic = replies => ({messages: {create: async () => {
  const next = replies.shift(); if (next instanceof Error) throw next; return structuredClone(next); }}});
const drainAll = async gen => { const out = []; for await (const r of gen) out.push(r); return out; };

test("Claude usage record: thinking not invented, cached from cache reads, no Gemini price", () => {
  const r = usageRecord({promptTokenCount: 1200, cachedContentTokenCount: 200, candidatesTokenCount: 300,
    totalTokenCount: 1500}, "claude-sonnet-5-5", new Date("2026-12-10T10:00:00Z"), "anthropic");
  assert.equal(r.input_tokens, 1200); assert.equal(r.cached_tokens, 200); assert.equal(r.output_tokens, 300);
  assert.equal(r.thinking_tokens, null); assert.equal(r.thinking_included_in_output, true);
  assert.equal(r.estimated_cost_usd, null); assert.equal(r.cost_rate, null);
  assert.match(r.cost_unavailable_reason, /no configured rate/u);
  // Even a Gemini model id with the Claude provider never gets the Gemini rate.
  assert.equal(usageRecord({promptTokenCount: 1, candidatesTokenCount: 1}, "gemini-3.8-flash", new Date(), "anthropic")
    .estimated_cost_usd, null);
});

test("Claude session stack: provider-tagged records per physical attempt, 529 retried, budget shared", async () => {
  const records = [];
  const overloaded = APIError.generate(529, {type: "error", error: {type: "overloaded_error", message: "x"}},
    "x", new Headers());
  const client = fakeAnthropic([overloaded, claudeMessage("plan ok", {input_tokens: 90, output_tokens: 10,
    cache_read_input_tokens: 20, cache_creation_input_tokens: 0})]);
  const models = await createSessionModels({config: claudeConfig, apiKey: "unused", record: e => records.push(e),
    retrySleep: async () => {},
    createProvider: ({model}) => new AnthropicClaudeModel({model, effort: "low", client})});
  const out = await drainAll(models.planning().generateContentAsync(
    {contents: [{role: "user", parts: [{text: "plan"}]}], config: {maxOutputTokens: 12288}}, false));
  assert.equal(out[0].content.parts[0].text, "plan ok");
  const attempts = records.filter(r => !r.event && r.phase === "planning");
  assert.ok(attempts.every(r => r.provider === "anthropic" && r.model === "claude-haiku-5-5"));
  const ok = attempts.find(r => r.ok && r.input_tokens !== undefined);
  assert.equal(ok.input_tokens, 110); assert.equal(ok.cached_tokens, 20); assert.equal(ok.thinking_tokens, null);
  assert.equal(ok.stop_reason, "end_turn");
  assert.deepEqual(ok.provider_usage, {input_tokens: 90, output_tokens: 10, cache_creation_input_tokens: 0,
    cache_read_input_tokens: 20, cache_creation_5m_input_tokens: null, cache_creation_1h_input_tokens: null, service_tier: null});
  assert.equal(ok.reasoning, "effort=low");
  assert.deepEqual(records.filter(r => r.event).map(r => [r.event, r.provider]),
    [["provider_retry", "anthropic"], ["provider_recovered", "anthropic"]]);
  const summary = models.summary();
  assert.equal(summary.provider, "anthropic");
  assert.equal(summary.provider_retries, 1);
  assert.equal(summary.reported_total_tokens, 120);
  assert.equal(summary.max_calls, 160, "session budget unchanged");
});

test("an answer refused by the budget gate stays in the records with its usage, once, and names the limit", async () => {
  const records = [];
  const config = resolveModelSelection(trustedModelCatalog(), {provider: "anthropic", model: "claude-sonnet-5-6", reasoning: "medium"});
  const client = fakeAnthropic([claudeMessage("ok", {input_tokens: 60000, output_tokens: 500}),
    claudeMessage("too large", {input_tokens: 65000, output_tokens: 600})]);
  const models = await createSessionModels({config, apiKey: "unused", record: e => records.push(e),
    createProvider: ({model}) => new AnthropicClaudeModel({model, effort: "medium", client})});
  const call = () => drainAll(models.planning().generateContentAsync(
    {contents: [{role: "user", parts: [{text: "plan"}]}], config: {maxOutputTokens: 12288}}, false));
  await call();
  await assert.rejects(call(), /budget NO-GO/u);
  const summary = models.summary();
  assert.deepEqual([summary.reported_total_tokens, summary.stop.cause, summary.stop.phase, summary.stop.calls_started],
    [60500, "call_tokens", "planning", 2], "the refused answer is not in the gate's counter");
  const billed = records.filter(r => !r.event && Number.isSafeInteger(r.total_tokens));
  assert.deepEqual(billed.map(r => r.total_tokens), [60500, 65600], "each provider answer recorded once");
  assert.ok(billed.every(r => r.model === "claude-sonnet-5-6" && r.reasoning === "effort=medium"));
});

test("Gemini session stack: the session thinking level is bound to every request", async () => {
  const seen = [];
  class Capture extends BaseLlm {
    constructor() { super({model: "gemini-3.8-flash"}); }
    async *generateContentAsync(request) { seen.push(request.config.thinkingConfig);
      yield {content: {role: "model", parts: [{text: "ok"}]}, finishReason: "STOP",
        usageMetadata: {promptTokenCount: 5, candidatesTokenCount: 1, totalTokenCount: 6}}; }
    connect() { throw Error("offline"); }
  }
  const config = resolveModelSelection(trustedModelCatalog());
  const models = await createSessionModels({config, apiKey: "unused", record: () => {},
    createProvider: () => new Capture()});
  await drainAll(models.planning().generateContentAsync(
    {contents: [{role: "user", parts: [{text: "x"}]}], config: {maxOutputTokens: 10, thinkingConfig: {thinkingLevel: "HIGH"}}}, false));
  assert.deepEqual(seen, [{thinkingLevel: "LOW"}]);
  await assert.rejects(createSessionModels({config: {...config}, apiKey: "x", record: () => {}}), /not frozen/u);
});

test("worker settings: same caps for both providers, Gemini thinking only for Gemini", () => {
  const g = workerSettingsFor(resolveModelSelection(trustedModelCatalog()));
  const c = workerSettingsFor(claudeConfig);
  assert.deepEqual(g.backend, {maxModelTurns: 20, maxModelCallMs: 180000,
    generateContentConfig: {maxOutputTokens: 20480, thinkingConfig: {thinkingLevel: "LOW"}}});
  assert.deepEqual(c.backend, {maxModelTurns: 20, maxModelCallMs: 180000, generateContentConfig: {maxOutputTokens: 20480}});
  assert.deepEqual(Object.keys(g), Object.keys(c));
  assert.equal(c.frontend.maxModelTurns, 14); assert.equal(c.test.maxModelTurns, 10);
});

test("Claude preflight: free model lookup, clear failures, key never echoed", async () => {
  const ok = {models: {retrieve: async id => ({id, type: "model"})}};
  assert.deepEqual(await preflightAnthropic({apiKey: "k", model: "claude-opus-5-5", client: ok}), {model: "claude-opus-5-5"});
  const failing = status => ({models: {retrieve: async () => { throw Object.assign(Error("sk-ant-abcdefghijkl nope"), {status}); }}});
  await assert.rejects(preflightAnthropic({apiKey: "k", model: "claude-opus-5-5", client: failing(401)}), /rejected the Claude key \(HTTP 401\)/u);
  await assert.rejects(preflightAnthropic({apiKey: "k", model: "claude-opus-5-5", client: failing(404)}), /not available/u);
  await assert.rejects(preflightAnthropic({apiKey: "k", model: "claude-opus-5-5", client: failing(undefined)}),
    error => !/sk-ant-abcdefghijkl/u.test(error.message));
  await assert.rejects(preflightAnthropic({apiKey: "k", model: "gemini-3.8-flash", client: ok}), /not a Claude model/u);
  await assert.rejects(preflightAnthropic({apiKey: "", model: "claude-opus-5-5"}), /ANTHROPIC_API_KEY is not set/u);
  await assert.rejects(preflightModel(claudeConfig, {}), /ANTHROPIC_API_KEY is not set/u);
  assert.equal(scrub("key sk-ant-api03-AbCdEf_123456 and AIza" + "x".repeat(30)), "key [CHIAVE-OSCURATA] and [CHIAVE-OSCURATA]");
});
