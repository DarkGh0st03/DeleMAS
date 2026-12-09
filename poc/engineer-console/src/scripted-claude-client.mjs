/**
 * Offline stand-in for the Anthropic Messages API, driven by a free scripted
 * model (test installations only: free scripted sessions with
 * DELEMAS_SCRIPTED_PROVIDER=anthropic, never with a key, never on the
 * network).
 *
 * The REAL Claude ADK adapter sends its Messages request body here. The body
 * is translated back into an ADK request for the scripted model (the same
 * contents, tool results with their ids, and the offered tools), and the
 * scripted answer is returned as a Claude Message (text and tool_use blocks,
 * stop_reason, usage). Everything else in the session is real: adapter
 * normalization both ways, budget gate, retry layer, observers, ADK agents,
 * tool schemas, Gateway, Rust/CapAgent verification, OPA, Gitea, Runner.
 *
 * The token counts are SYNTHETIC (request and answer length / 4) and are
 * labelled as such in the session; they are never provider-reported usage.
 */
export const SCRIPTED_USAGE_NOTE = "synthetic: request/answer characters / 4, not provider-reported";

/** Claude request body -> ADK request (inverse of the adapter's mapping). */
export function adkRequestFromClaudeBody(body) {
  const names = new Map();
  const contents = [];
  for (const message of body.messages ?? []) {
    const parts = [];
    for (const block of message.content ?? []) {
      if (block.type === "text") parts.push({text: block.text});
      else if (block.type === "tool_use") {
        names.set(block.id, block.name);
        parts.push({functionCall: {id: block.id, name: block.name, args: block.input}});
      } else if (block.type === "tool_result") {
        let response;
        try { response = JSON.parse(block.content); } catch { response = {output: block.content}; }
        parts.push({functionResponse: {id: block.tool_use_id, name: names.get(block.tool_use_id) ?? "unknown", response}});
      }
      // thinking blocks: not produced by scripted answers
    }
    contents.push({role: message.role === "assistant" ? "model" : "user", parts});
  }
  return {contents, config: {systemInstruction: body.system, maxOutputTokens: body.max_tokens},
    toolsDict: Object.fromEntries((body.tools ?? []).map(t => [t.name, true]))};
}

const tokens = value => Math.max(1, Math.ceil(JSON.stringify(value ?? "").length / 4));

export class ScriptedClaudeClient {
  #scripted; #model; #counter = 0;
  constructor({scripted, model}) { this.#scripted = scripted; this.#model = model; }
  get messages() {
    return {create: (body, options) => this.#create(body, options)};
  }
  async #create(body, options = {}) {
    options.signal?.throwIfAborted();
    const request = adkRequestFromClaudeBody(body);
    const parts = [];
    let truncated = false;
    for await (const response of this.#scripted.generateContentAsync(request, false, options.signal)) {
      options.signal?.throwIfAborted();
      if (response?.finishReason === "MAX_TOKENS") truncated = true;
      parts.push(...(response?.content?.parts ?? []));
    }
    const content = [];
    for (const part of parts) {
      if (part.functionCall) content.push({type: "tool_use",
        id: /^[A-Za-z0-9_-]{1,128}$/u.test(part.functionCall.id ?? "") ? part.functionCall.id
          : `toolu_scripted_${++this.#counter}`,
        name: part.functionCall.name, input: part.functionCall.args ?? {}});
      else if (typeof part.text === "string" && !part.thought) content.push({type: "text", text: part.text});
    }
    return {id: `msg_scripted_${++this.#counter}`, type: "message", role: "assistant", model: this.#model, content,
      stop_reason: truncated ? "max_tokens" : content.some(b => b.type === "tool_use") ? "tool_use" : "end_turn",
      usage: {input_tokens: tokens(body), output_tokens: tokens(content),
        cache_creation_input_tokens: 0, cache_read_input_tokens: 0}};
  }
}

/**
 * Offline stand-in for the Gemini side (test installations only:
 * DELEMAS_SCRIPTED_PROVIDER=gemini). The scripted answer goes through the
 * session's Gemini model stack (budget gate, retry layer, observers) with a
 * STOP finish reason and SYNTHETIC usage metadata (request/answer characters
 * / 4); the Google SDK itself is not exercised.
 */
import {BaseLlm} from "@google/adk";
export class ScriptedGeminiProvider extends BaseLlm {
  #scripted;
  constructor({scripted, model}) { super({model}); this.#scripted = scripted; }
  async *generateContentAsync(request, stream, signal) {
    const parts = [];
    let finishReason = "STOP";
    for await (const r of this.#scripted.generateContentAsync(request, stream, signal)) {
      if (r?.finishReason && r.finishReason !== "STOP") finishReason = r.finishReason;
      parts.push(...(r?.content?.parts ?? []));
    }
    const prompt = tokens(request?.contents), out = tokens(parts);
    yield {content: {role: "model", parts}, finishReason,
      usageMetadata: {promptTokenCount: prompt, candidatesTokenCount: out, totalTokenCount: prompt + out}};
  }
  connect() { throw Error("offline"); }
}
