/** Offline Claude stand-in for free scripted test sessions: exact inverse mapping, synthetic usage. */
import test from "node:test";
import assert from "node:assert/strict";
import {BaseLlm} from "@google/adk";
import {ScriptedClaudeClient, adkRequestFromClaudeBody} from "../src/scripted-claude-client.mjs";
import {AnthropicClaudeModel, toClaudeRequest} from "../../packages/agent-runtime/src/anthropic-adk-model.mjs";

class Script extends BaseLlm {
  constructor(steps) { super({model: "scripted"}); this.steps = steps; this.requests = []; }
  async *generateContentAsync(request) { this.requests.push(request); yield this.steps.shift(); }
  connect() { throw Error("offline"); }
}
const drain = async gen => { const out = []; for await (const r of gen) out.push(r); return out; };

test("the adapter's body maps back to the same ADK contents, tool ids and offered tools", () => {
  const contents = [{role: "user", parts: [{text: "go"}]},
    {role: "model", parts: [{functionCall: {id: "read-1", name: "read_file", args: {path: "a.js"}}}]},
    {role: "user", parts: [{functionResponse: {id: "read-1", name: "read_file", response: {content: "x"}}}]}];
  const body = toClaudeRequest({contents, config: {maxOutputTokens: 100, systemInstruction: "sys",
    tools: [{functionDeclarations: [{name: "read_file", parameters: {type: "OBJECT", properties: {}}}]}]}},
  {model: "claude-sonnet-5-5", effort: "low", maxOutputTokens: null});
  const back = adkRequestFromClaudeBody(body);
  assert.deepEqual(back.contents, contents);
  assert.deepEqual(back.toolsDict, {read_file: true});
  assert.equal(back.config.systemInstruction, "sys");
});

test("scripted answers come back through the real adapter: tool ids kept, STOP, synthetic usage", async () => {
  const scripted = new Script([
    {content: {role: "model", parts: [{functionCall: {id: "write-2", name: "update_file", args: {path: "a.js"}}}]}},
    {content: {role: "model", parts: [{text: "done"}]}}]);
  const model = new AnthropicClaudeModel({model: "claude-sonnet-5-5", effort: "low",
    client: new ScriptedClaudeClient({scripted, model: "claude-sonnet-5-5"})});
  const [first] = await drain(model.generateContentAsync({contents: [{role: "user", parts: [{text: "edit"}]}],
    config: {maxOutputTokens: 100}}));
  assert.deepEqual(first.content.parts, [{functionCall: {id: "write-2", name: "update_file", args: {path: "a.js"}}}]);
  assert.equal(first.finishReason, "STOP");
  assert.equal(first.customMetadata.stop_reason, "tool_use");
  assert.ok(first.usageMetadata.totalTokenCount > 0);
  const [second] = await drain(model.generateContentAsync({contents: [{role: "user", parts: [{text: "edit"}]},
    first.content, {role: "user", parts: [{functionResponse: {id: "write-2", name: "update_file", response: {ok: true}}}]}],
    config: {maxOutputTokens: 100}}));
  assert.equal(second.content.parts[0].text, "done");
  assert.deepEqual(scripted.requests[1].contents[2].parts[0].functionResponse,
    {id: "write-2", name: "update_file", response: {ok: true}});
});
