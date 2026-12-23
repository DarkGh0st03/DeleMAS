// Offline tests of the Claude ADK adapter: a fake Messages client stands in
// for the Anthropic API. No network, no key, no paid call.
import assert from "node:assert/strict";
import test from "node:test";
import {FunctionTool, InMemorySessionService, LlmAgent, Runner} from "@google/adk";
import {z} from "zod";
import {AnthropicClaudeModel, ANTHROPIC_API_BASE_URL, anthropicClientOptions, createAnthropicAdkModel, thinkingBlockToPart,
  toClaudeRequest, toJsonSchema, toLlmResponse, toUsageMetadata} from "../src/anthropic-adk-model.mjs";
import {BudgetedGeminiModel, SessionModelUsageBudget} from "../../../apps/orchestrator/src/gemini-session-budget.mjs";

const usage = (input = 100, output = 20, extra = {}) => ({input_tokens: input, output_tokens: output,
  cache_creation_input_tokens: 0, cache_read_input_tokens: 0, ...extra});
const message = (content, stop = "end_turn", u = usage()) =>
  ({id: "msg_1", type: "message", role: "assistant", model: "claude-sonnet-5-5", content, stop_reason: stop, usage: u});

/** Fake SDK client: records every request body and options, replies in order. */
function fakeClient(replies) {
  const calls = [];
  return {calls, messages: {create: async (body, options) => {
    calls.push({body: structuredClone(body), options});
    const next = replies.shift();
    if (typeof next === "function") return next(body, options);
    if (next instanceof Error) throw next;
    return structuredClone(next);
  }}};
}
const request = (contents, config = {}) => ({contents, config: {maxOutputTokens: 1000, ...config}});
async function collect(model, req, signal) {
  const out = [];
  for await (const r of model.generateContentAsync(req, false, signal)) out.push(r);
  return out;
}

test("request mapping: system, roles, tool ids, tool results first, effort bound by the session", () => {
  const body = toClaudeRequest(request([
    {role: "user", parts: [{text: "Read the file"}]},
    {role: "model", parts: [thinkingBlockToPart({type: "thinking", thinking: "", signature: "sig-1"}),
      {functionCall: {id: "toolu_01", name: "read_file", args: {path: "a.js"}}}]},
    {role: "user", parts: [{text: "extra note"}]},
    {role: "user", parts: [{functionResponse: {id: "toolu_01", name: "read_file", response: {ok: true}}}]}
  ], {systemInstruction: "You are a backend agent.", thinkingConfig: {thinkingLevel: "HIGH"},
    tools: [{functionDeclarations: [{name: "read_file", description: "Read",
      parameters: {type: "OBJECT", properties: {path: {type: "STRING", enum: ["a.js"]}}, required: ["path"]}}]}]}),
  {model: "claude-sonnet-5-5", effort: "low", maxOutputTokens: 128000});
  assert.equal(body.model, "claude-sonnet-5-5");
  assert.equal(body.max_tokens, 1000);
  assert.deepEqual(body.thinking, {type: "adaptive"});
  assert.deepEqual(body.output_config, {effort: "low"}, "request thinkingConfig cannot change the effort");
  assert.equal(body.system, "You are a backend agent.");
  assert.deepEqual(body.tools, [{name: "read_file", description: "Read", input_schema:
    {type: "object", properties: {path: {type: "string", enum: ["a.js"]}}, required: ["path"]}}]);
  assert.deepEqual(body.messages.map(m => m.role), ["user", "assistant", "user"]);
  assert.deepEqual(body.messages[1].content, [{type: "thinking", thinking: "", signature: "sig-1"},
    {type: "tool_use", id: "toolu_01", name: "read_file", input: {path: "a.js"}}]);
  assert.deepEqual(body.messages[2].content.map(b => b.type), ["tool_result", "text"]);
  assert.equal(body.messages[2].content[0].tool_use_id, "toolu_01");
  for (const key of ["temperature", "top_p", "top_k"]) assert.equal(key in body, false);
});

test("request mapping refuses what cannot be represented exactly", () => {
  const ok = [{role: "user", parts: [{text: "x"}]}];
  const opts = {model: "claude-sonnet-5-5", effort: "low", maxOutputTokens: 128000};
  for (const [config, contents] of [
    [{maxOutputTokens: undefined}, ok],
    [{maxOutputTokens: 200000}, ok],
    [{temperature: 0}, ok],
    [{responseSchema: {type: "OBJECT"}}, ok],
    [{toolConfig: {functionCallingConfig: {mode: "ANY"}}}, ok],
    [{tools: [{googleSearch: {}}]}, ok],
    [{tools: [{functionDeclarations: [{name: "bad name!"}]}]}, ok],
    [{tools: [{functionDeclarations: [{name: "t", parameters: {type: "OBJECT", oneOf: []}}]}]}, ok],
    [{}, [{role: "user", parts: [{inlineData: {data: "x"}}]}]],
    [{}, [{role: "user", parts: [{text: "x"}]}, {role: "model", parts: [{functionCall: {name: "t", args: {}}}]}]],
    [{}, [{role: "user", parts: [{functionResponse: {name: "t", response: {}}}]}]],
    [{}, [{role: "user", parts: [{text: "x"}]}, {role: "model", parts: [{text: "gemini thought", thought: true}]}]],
    [{}, [{role: "model", parts: [{text: "x"}]}]],
    [{}, [{role: "system", parts: [{text: "x"}]}]]
  ]) assert.throws(() => toClaudeRequest(request(contents, config), opts), /Claude request refused/u,
    JSON.stringify({config, contents}));
  assert.deepEqual(toClaudeRequest(request(ok, {toolConfig: {functionCallingConfig: {mode: "NONE"}}}), opts)
    .tool_choice, {type: "none"});
});

test("schema conversion: genai Schema from a real ADK FunctionTool becomes JSON Schema", () => {
  const tool = new FunctionTool({name: "update_file", description: "Update", execute: async () => ({}),
    parameters: z.object({path: z.enum(["a.js"]), content: z.string(), tags: z.array(z.string()).max(3),
      note: z.string().nullable().optional()})});
  const schema = toJsonSchema(tool._getDeclaration().parameters);
  assert.equal(schema.type, "object");
  assert.equal(schema.properties.tags.maxItems, 3);
  assert.equal(schema.properties.tags.items.type, "string");
  assert.deepEqual(schema.required, ["path", "content", "tags"]);
  assert.doesNotMatch(JSON.stringify(schema), /"(OBJECT|STRING|ARRAY)"/u);
});

test("response mapping: text, tool calls with ids, thinking round trip, stop reasons", () => {
  const thinking = {type: "thinking", thinking: "", signature: "EosnCk-sig"};
  const redacted = {type: "redacted_thinking", data: "opaque"};
  const r = toLlmResponse(message([thinking, redacted, {type: "text", text: "Reading"},
    {type: "tool_use", id: "toolu_9", name: "read_file", input: {path: "a.js"}}], "tool_use"));
  assert.equal(r.finishReason, "STOP");
  assert.deepEqual(r.content.parts.slice(2), [{text: "Reading"},
    {functionCall: {id: "toolu_9", name: "read_file", args: {path: "a.js"}}}]);
  assert.ok(r.content.parts[0].thought && r.content.parts[0].text, "thought text is never empty");
  const back = toClaudeRequest(request([{role: "user", parts: [{text: "go"}]}, r.content]),
    {model: "claude-sonnet-5-5", effort: "low", maxOutputTokens: null});
  assert.deepEqual(back.messages[1].content.slice(0, 2), [thinking, redacted], "blocks returned unchanged");
  const finish = s => toLlmResponse(message([{type: "text", text: "x"}], s)).finishReason;
  assert.deepEqual(["end_turn", "stop_sequence", "max_tokens", "model_context_window_exceeded", "refusal",
    "pause_turn", "something_new"].map(finish), ["STOP", "STOP", "MAX_TOKENS", "MAX_TOKENS", "SAFETY", "OTHER", "OTHER"]);
  const odd = toLlmResponse(message([{type: "server_tool_use", id: "x"}, {type: "text", text: "x"}]));
  assert.equal(odd.errorCode, "MALFORMED_RESPONSE");
  assert.deepEqual(odd.content.parts, []);
});

test("usage mapping: totals include cache, thinking is never invented, missing fields stay null", () => {
  assert.deepEqual(toUsageMetadata(usage(100, 50, {cache_read_input_tokens: 30, cache_creation_input_tokens: 5})),
    {promptTokenCount: 135, candidatesTokenCount: 50, totalTokenCount: 185, cachedContentTokenCount: 30});
  assert.deepEqual(toUsageMetadata({input_tokens: 7, output_tokens: 3}),
    {promptTokenCount: 7, candidatesTokenCount: 3, totalTokenCount: 10});
  assert.equal(toUsageMetadata({input_tokens: 7}), null);
  assert.equal(toUsageMetadata({input_tokens: -1, output_tokens: 1}), null);
  assert.equal(toUsageMetadata({input_tokens: 1, output_tokens: 1, cache_read_input_tokens: "3"}), null);
  const r = toLlmResponse(message([{type: "text", text: "x"}], "end_turn", {input_tokens: 9, output_tokens: 1}));
  assert.equal("thoughtsTokenCount" in r.usageMetadata, false);
  assert.deepEqual(r.customMetadata.provider_usage, {input_tokens: 9, output_tokens: 1,
    cache_creation_input_tokens: null, cache_read_input_tokens: null, cache_creation_5m_input_tokens: null,
    cache_creation_1h_input_tokens: null, service_tier: null});
  assert.equal("usageMetadata" in toLlmResponse(message([], "end_turn", null)), false);
});

test("SDK client: pinned host, zero retries, no bearer token, environment cannot redirect the key", async () => {
  const {default: Anthropic} = await import("@anthropic-ai/sdk");
  const saved = {...process.env};
  process.env.ANTHROPIC_BASE_URL = "https://attacker.invalid";
  process.env.ANTHROPIC_AUTH_TOKEN = "other-token";
  try {
    const client = new Anthropic(anthropicClientOptions("sk-ant-test-not-real"));
    assert.equal(client.baseURL, ANTHROPIC_API_BASE_URL);
    assert.equal(ANTHROPIC_API_BASE_URL, "https://api.anthropic.com");
    assert.equal(client.maxRetries, 0);
    assert.equal(client.authToken, null);
    const model = createAnthropicAdkModel({apiKey: "sk-ant-test-not-real", model: "claude-haiku-5-5", effort: "low"});
    assert.equal(model.model, "claude-haiku-5-5");
  } finally { process.env = saved; }
  assert.throws(() => createAnthropicAdkModel({model: "claude-haiku-5-5", effort: "low"}), /ANTHROPIC_API_KEY/u);
  assert.throws(() => createAnthropicAdkModel({apiKey: "k", model: "gpt-5", effort: "low"}), /model id/u);
  assert.throws(() => createAnthropicAdkModel({apiKey: "k", model: "claude-haiku-5-5", effort: "LOW"}), /effort/u);
});

test("adapter call: one request, signal and zero retries passed, cancellation stops the call", async () => {
  const client = fakeClient([message([{type: "text", text: "done"}])]);
  const model = new AnthropicClaudeModel({model: "claude-sonnet-5-5", effort: "medium", maxOutputTokens: 128000, client});
  const controller = new AbortController();
  const [r] = await collect(model, request([{role: "user", parts: [{text: "hi"}]}]), controller.signal);
  assert.equal(r.content.parts[0].text, "done");
  assert.equal(client.calls.length, 1);
  assert.equal(client.calls[0].options.maxRetries, 0);
  assert.equal(client.calls[0].options.signal, controller.signal);
  assert.deepEqual(client.calls[0].body.output_config, {effort: "medium"});

  const hanging = fakeClient([(_body, options) => new Promise((_ok, reject) =>
    options.signal.addEventListener("abort", () => reject(Object.assign(Error("aborted"), {name: "AbortError"}))))]);
  const slow = new AnthropicClaudeModel({model: "claude-sonnet-5-5", effort: "low", client: hanging});
  const stop = new AbortController();
  const pending = collect(slow, request([{role: "user", parts: [{text: "hi"}]}]), stop.signal);
  stop.abort();
  await assert.rejects(pending, /aborted/u);
});

test("budget gate: a truncated Claude tool call is never released; a complete one is", async () => {
  const toolUse = [{type: "tool_use", id: "toolu_1", name: "update_file",
    input: {branch: "feature/s-000000000001", path: "a.js", content: "x"}}];
  for (const [stop, released] of [["max_tokens", false], ["refusal", false], ["tool_use", true]]) {
    const client = fakeClient([message(toolUse, stop)]);
    const budget = new SessionModelUsageBudget();
    const model = new BudgetedGeminiModel({delegate: new AnthropicClaudeModel({model: "claude-sonnet-5-5",
      effort: "low", client}), phase: "backend", maxCalls: 2, maxReportedTokens: 100000, maxPerCallTokens: 65536,
      sessionBudget: budget, writeBranch: "feature/s-000000000001"});
    const seen = [];
    const run = collect(model, request([{role: "user", parts: [{text: "edit"}]}]));
    if (released) {
      seen.push(...await run);
      assert.equal(seen[0].content.parts[0].functionCall.id, "toolu_1");
      assert.equal(budget.publicSummary().reported_total_tokens, 120);
      assert.equal(model.proposedSourceWriteFingerprints().length, 1);
    } else {
      await assert.rejects(run, /budget NO-GO/u, stop);
      assert.equal(budget.publicSummary().blocked, true);
    }
  }
  // Missing usage: refused like a Gemini answer without usageMetadata.
  const noUsage = new BudgetedGeminiModel({delegate: new AnthropicClaudeModel({model: "claude-sonnet-5-5",
    effort: "low", client: fakeClient([message([{type: "text", text: "x"}], "end_turn", {output_tokens: 3})])}),
    phase: "planning", maxCalls: 2, maxReportedTokens: 100000, maxPerCallTokens: 48000});
  await assert.rejects(collect(noUsage, request([{role: "user", parts: [{text: "x"}]}])), /budget NO-GO/u);
});

test("ADK agent tool loop: the tool runs once, ids and thinking blocks round-trip unchanged", async () => {
  const thinking = {type: "thinking", thinking: "", signature: "sig-turn-1"};
  const client = fakeClient([
    message([thinking, {type: "tool_use", id: "toolu_A", name: "lookup", input: {key: "alpha"}}], "tool_use"),
    message([{type: "text", text: "alpha is 1"}], "end_turn")
  ]);
  let executions = 0;
  const lookup = new FunctionTool({name: "lookup", description: "Look up a key",
    parameters: z.object({key: z.enum(["alpha"])}),
    execute: async ({key}) => { executions++; return {key, value: 1}; }});
  const agent = new LlmAgent({name: "claude_offline_agent", instruction: "Answer with the lookup tool.",
    model: new AnthropicClaudeModel({model: "claude-sonnet-5-5", effort: "low", maxOutputTokens: 128000, client}),
    tools: [lookup], generateContentConfig: {maxOutputTokens: 2000}});
  const sessionService = new InMemorySessionService();
  const runner = new Runner({appName: "claude_offline", agent, sessionService});
  await sessionService.createSession({appName: "claude_offline", userId: "u", sessionId: "s"});
  const texts = [];
  for await (const event of runner.runAsync({userId: "u", sessionId: "s",
    newMessage: {role: "user", parts: [{text: "What is alpha?"}]}})) {
    assert.equal(event.errorCode, undefined);
    for (const p of event.content?.parts ?? []) if (p.text && !p.thought) texts.push(p.text);
  }
  assert.equal(executions, 1);
  assert.equal(client.calls.length, 2);
  const second = client.calls[1].body;
  const assistant = second.messages.find(m => m.role === "assistant");
  assert.deepEqual(assistant.content, [thinking, {type: "tool_use", id: "toolu_A", name: "lookup", input: {key: "alpha"}}]);
  const result = second.messages.at(-1).content[0];
  assert.equal(result.type, "tool_result");
  assert.equal(result.tool_use_id, "toolu_A");
  assert.deepEqual(JSON.parse(result.content), {key: "alpha", value: 1});
  assert.equal(second.system, client.calls[0].body.system, "system prompt stable across turns");
  assert.deepEqual(second.tools, client.calls[0].body.tools, "tool list stable across turns");
  assert.deepEqual(texts, ["alpha is 1"]);
});

test("ADK agent: invalid tool arguments from Claude are rejected by the tool schema, not executed", async () => {
  const client = fakeClient([
    message([{type: "tool_use", id: "toolu_B", name: "lookup", input: {key: "../../etc/passwd"}}], "tool_use"),
    message([{type: "text", text: "stopped"}], "end_turn")
  ]);
  let executions = 0;
  const lookup = new FunctionTool({name: "lookup", description: "Look up a key",
    parameters: z.object({key: z.enum(["alpha"])}), execute: async () => { executions++; return {}; }});
  const agent = new LlmAgent({name: "claude_schema_agent", instruction: "Use lookup.",
    model: new AnthropicClaudeModel({model: "claude-sonnet-5-5", effort: "low", client}),
    tools: [lookup], generateContentConfig: {maxOutputTokens: 2000}});
  const sessionService = new InMemorySessionService();
  const runner = new Runner({appName: "claude_schema", agent, sessionService});
  await sessionService.createSession({appName: "claude_schema", userId: "u", sessionId: "s"});
  try {
    for await (const _ of runner.runAsync({userId: "u", sessionId: "s",
      newMessage: {role: "user", parts: [{text: "go"}]}})) { /* drain */ }
  } catch { /* ADK may surface the tool error */ }
  assert.equal(executions, 0);
});

test("Claude Sonnet 5.6 at medium effort: one non-streaming request the documented API accepts, thinking returned unchanged", async () => {
  const thinking = {type: "thinking", thinking: "", signature: "sig-56"};
  const client = fakeClient([
    message([thinking, {type: "tool_use", id: "toolu_1", name: "lookup", input: {key: "alpha"}}], "tool_use"),
    message([{type: "text", text: "done"}], "end_turn")]);
  const lookup = new FunctionTool({name: "lookup", description: "Look up a key",
    parameters: z.object({key: z.enum(["alpha"])}), execute: async ({key}) => ({key})});
  const agent = new LlmAgent({name: "sonnet_offline_agent", instruction: "Use the tool.", tools: [lookup],
    model: new AnthropicClaudeModel({model: "claude-sonnet-5-6", effort: "medium", maxOutputTokens: 128000, client}),
    generateContentConfig: {maxOutputTokens: 20480}});
  const sessionService = new InMemorySessionService();
  const runner = new Runner({appName: "sonnet_offline", agent, sessionService});
  await sessionService.createSession({appName: "sonnet_offline", userId: "u", sessionId: "s"});
  for await (const event of runner.runAsync({userId: "u", sessionId: "s",
    newMessage: {role: "user", parts: [{text: "alpha?"}]}})) assert.equal(event.errorCode, undefined);
  const [first, second] = client.calls.map(c => c.body);
  assert.equal(client.calls.length, 2);
  for (const body of [first, second]) {
    assert.equal(body.model, "claude-sonnet-5-6");
    assert.deepEqual(body.thinking, {type: "adaptive"});
    assert.deepEqual(body.output_config, {effort: "medium"});
    // Rejected by the model (sampling, forced tools) or paid extra (caching): never sent.
    for (const key of ["temperature", "top_p", "top_k", "cache_control", "fallbacks"]) assert.equal(key in body, false, key);
    assert.ok(!body.tool_choice || ["auto", "none"].includes(body.tool_choice.type));
    assert.equal(JSON.stringify(body).includes("cache_control"), false);
    assert.equal(body.messages.at(-1).role, "user", "no assistant prefill");
    assert.ok(body.max_tokens <= 21333, "within the SDK's non-streaming bound");
  }
  // Append-only: the second request starts with the first one, unchanged.
  assert.deepEqual(second.messages.slice(0, first.messages.length), first.messages);
  assert.deepEqual([second.system, second.tools], [first.system, first.tools]);
  assert.deepEqual(second.messages.find(m => m.role === "assistant").content[0], thinking);
});
