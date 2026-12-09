/**
 * Anthropic Claude as a Google ADK model (BaseLlm).
 *
 * The single normalization point between ADK and the Claude Messages API:
 * an ADK LlmRequest becomes ONE non-streaming Messages request, and the
 * complete Claude response becomes ONE ADK LlmResponse in the same shape the
 * ADK Gemini model produces (content parts, finishReason, usageMetadata).
 * Every layer above (observers, bounded retry, budget gate, Planner, Task
 * proposer, A2A handler, tool authorization) is unchanged and provider-blind.
 *
 * Trust rules:
 * - model id, reasoning effort and the output-token ceiling are bound when
 *   the session starts (trusted configuration); request fields cannot change
 *   them. Gemini `thinkingConfig` in a request is ignored.
 * - the key is sent only to https://api.anthropic.com (base URL pinned, no
 *   environment override, no bearer token), never logged.
 * - the SDK's own retries are off: the bounded retry layer is the only one.
 * - a response arrives complete or not at all, so a partially generated tool
 *   call is never yielded; the budget gate still checks the whole answer.
 * - thinking blocks are carried in ADK thought parts and returned to Claude
 *   unchanged, as tool use and preserved thinking require.
 */
import Anthropic from "@anthropic-ai/sdk";
import {BaseLlm} from "@google/adk";

export const ANTHROPIC_API_BASE_URL = "https://api.anthropic.com";
export const ANTHROPIC_PER_CALL_TIMEOUT_MS = 180000;
const MODEL_ID = /^claude-[a-z0-9][a-z0-9-]{0,62}$/u;
const EFFORTS = ["low", "medium", "high", "xhigh", "max"];
const BLOCK_MARKER = "delemas-anthropic-block:v1:";
const TOOL_USE_ID = /^[A-Za-z0-9_-]{1,128}$/u;
const TOOL_NAME = /^[A-Za-z0-9_-]{1,64}$/u;

/** Request options the trusted callers never use; refused, never dropped. */
const REFUSED_CONFIG = ["temperature", "topP", "topK", "candidateCount", "responseMimeType",
  "responseSchema", "responseJsonSchema", "presencePenalty", "frequencyPenalty", "seed",
  "responseLogprobs", "logprobs", "cachedContent", "mediaResolution", "speechConfig",
  "responseModalities", "routingConfig", "modelSelectionConfig"];

const refuse = reason => { throw Error("Claude request refused: " + reason); };

function textOf(value) {
  if (value === undefined || value === null) return "";
  if (typeof value === "string") return value;
  const parts = Array.isArray(value) ? value : Array.isArray(value?.parts) ? value.parts : [value];
  return parts.map(p => {
    if (typeof p === "string") return p;
    if (p && typeof p.text === "string" && !p.thought) return p.text;
    refuse("the system instruction must be text");
  }).join("\n");
}

/** Encode a Claude thinking block in an ADK thought part, losslessly. */
export function thinkingBlockToPart(block) {
  const encoded = Buffer.from(JSON.stringify(block), "utf8").toString("base64");
  // ADK drops from the history an event whose first part has empty text.
  const shown = block.type === "thinking" && typeof block.thinking === "string" && block.thinking
    ? block.thinking : "(model reasoning, not shown)";
  return {text: shown, thought: true, thoughtSignature: BLOCK_MARKER + encoded};
}
function partToThinkingBlock(part) {
  const signature = part.thoughtSignature;
  if (typeof signature !== "string" || !signature.startsWith(BLOCK_MARKER))
    refuse("a reasoning part that this adapter did not produce");
  let block;
  try { block = JSON.parse(Buffer.from(signature.slice(BLOCK_MARKER.length), "base64").toString("utf8")); }
  catch { refuse("a corrupted reasoning part"); }
  if (block?.type === "thinking" && typeof block.thinking === "string" && typeof block.signature === "string")
    return block;
  if (block?.type === "redacted_thinking" && typeof block.data === "string") return block;
  refuse("a corrupted reasoning part");
}

const SCHEMA_TYPES = {STRING: "string", NUMBER: "number", INTEGER: "integer", BOOLEAN: "boolean",
  ARRAY: "array", OBJECT: "object", NULL: "null"};
const NUMERIC_STRING_KEYS = ["minItems", "maxItems", "minLength", "maxLength", "minProperties", "maxProperties"];
const COPIED_KEYS = ["description", "enum", "format", "pattern", "minimum", "maximum", "title", "default",
  "required"];
const DROPPED_KEYS = ["propertyOrdering", "example"];

/** genai Schema (upper-case types, numeric strings) -> JSON Schema. */
export function toJsonSchema(schema, depth = 0) {
  if (depth > 32) refuse("a tool schema nested too deeply");
  if (!schema || typeof schema !== "object" || Array.isArray(schema)) refuse("a tool schema");
  const out = {};
  for (const [key, value] of Object.entries(schema)) {
    if (value === undefined || DROPPED_KEYS.includes(key)) continue;
    if (key === "type") {
      const type = typeof value === "string" ? SCHEMA_TYPES[value.toUpperCase()] : undefined;
      if (!type) refuse(`a tool schema type ${String(value)}`);
      out.type = type;
    } else if (key === "nullable") {
      if (typeof value !== "boolean") refuse("a tool schema nullable flag");
      if (value) out.nullable = true;
    } else if (key === "properties") {
      if (!value || typeof value !== "object" || Array.isArray(value)) refuse("tool schema properties");
      out.properties = Object.fromEntries(Object.entries(value).map(([k, v]) => [k, toJsonSchema(v, depth + 1)]));
    } else if (key === "items") out.items = toJsonSchema(value, depth + 1);
    else if (key === "anyOf") {
      if (!Array.isArray(value)) refuse("a tool schema anyOf");
      out.anyOf = value.map(v => toJsonSchema(v, depth + 1));
    } else if (NUMERIC_STRING_KEYS.includes(key)) {
      const n = typeof value === "string" ? Number(value) : value;
      if (!Number.isSafeInteger(n) || n < 0) refuse(`a tool schema ${key}`);
      out[key] = n;
    } else if (COPIED_KEYS.includes(key)) out[key] = value;
    else refuse(`a tool schema keyword ${key}`);
  }
  if (out.nullable) {
    delete out.nullable;
    if (typeof out.type === "string") out.type = [out.type, "null"];
  }
  return out;
}

function toolsOf(config) {
  const tools = [];
  for (const tool of config?.tools ?? []) {
    const keys = Object.keys(tool ?? {}).filter(k => tool[k] !== undefined);
    if (keys.length !== 1 || keys[0] !== "functionDeclarations" || !Array.isArray(tool.functionDeclarations))
      refuse("only function declarations are supported as tools");
    for (const fn of tool.functionDeclarations) {
      if (typeof fn?.name !== "string" || !TOOL_NAME.test(fn.name)) refuse("a tool name");
      if (tools.some(t => t.name === fn.name)) refuse("a duplicate tool name");
      const schema = fn.parametersJsonSchema !== undefined ? fn.parametersJsonSchema
        : fn.parameters !== undefined ? toJsonSchema(fn.parameters) : {type: "object", properties: {}};
      if (!schema || typeof schema !== "object" || Array.isArray(schema) || schema.type !== "object")
        refuse("a tool input schema that is not an object");
      tools.push({name: fn.name, ...(fn.description ? {description: String(fn.description)} : {}),
        input_schema: schema});
    }
  }
  return tools;
}

function blocksOf(content) {
  const blocks = [];
  for (const part of content?.parts ?? []) {
    if (part.thought) blocks.push(partToThinkingBlock(part));
    else if (part.functionCall) {
      const {id, name, args} = part.functionCall;
      if (typeof id !== "string" || !TOOL_USE_ID.test(id)) refuse("a tool call without a provider id");
      if (typeof name !== "string" || !TOOL_NAME.test(name)) refuse("a tool call name");
      blocks.push({type: "tool_use", id, name, input: args ?? {}});
    } else if (part.functionResponse) {
      const {id, response} = part.functionResponse;
      if (typeof id !== "string" || !TOOL_USE_ID.test(id)) refuse("a tool result without a provider id");
      blocks.push({type: "tool_result", tool_use_id: id, content: JSON.stringify(response ?? {})});
    } else if (typeof part.text === "string") {
      if (part.text) blocks.push({type: "text", text: part.text});
    } else refuse("a content part that is not text, a tool call or a tool result");
  }
  return blocks;
}

/** ADK contents -> Claude messages (roles merged, tool results first). */
export function toClaudeMessages(contents) {
  const messages = [];
  for (const content of contents ?? []) {
    const role = content?.role === "model" ? "assistant" : content?.role === "user" ? "user"
      : refuse("an unknown conversation role");
    const blocks = blocksOf(content);
    if (!blocks.length) continue;
    const last = messages.at(-1);
    if (last?.role === role) last.content.push(...blocks);
    else messages.push({role, content: blocks});
  }
  for (const message of messages) if (message.role === "user") {
    const results = message.content.filter(b => b.type === "tool_result");
    message.content = [...results, ...message.content.filter(b => b.type !== "tool_result")];
  }
  if (messages[0]?.role !== "user") refuse("a conversation that does not start with a user turn");
  return messages;
}

/** ADK LlmRequest -> Claude Messages API body. */
export function toClaudeRequest(request, {model, effort, maxOutputTokens}) {
  const config = request?.config ?? {};
  for (const key of REFUSED_CONFIG) if (config[key] !== undefined && config[key] !== null)
    refuse(`unsupported generation setting ${key}`);
  const maxTokens = config.maxOutputTokens;
  if (!Number.isSafeInteger(maxTokens) || maxTokens < 1) refuse("max_output_tokens is required");
  if (maxOutputTokens !== null && maxTokens > maxOutputTokens) refuse("max_output_tokens above the model limit");
  const body = {model, max_tokens: maxTokens, messages: toClaudeMessages(request.contents),
    thinking: {type: "adaptive"}, output_config: {effort}};
  const system = textOf(config.systemInstruction);
  if (system) body.system = system;
  const tools = toolsOf(config);
  if (tools.length) body.tools = tools;
  const mode = config.toolConfig?.functionCallingConfig?.mode;
  if (mode === "NONE") body.tool_choice = {type: "none"};
  else if (mode !== undefined && mode !== "AUTO" && mode !== "MODE_UNSPECIFIED")
    refuse("forced tool choice");
  if (Array.isArray(config.stopSequences) && config.stopSequences.length)
    body.stop_sequences = config.stopSequences.map(String);
  return body;
}

const FINISH = {end_turn: "STOP", tool_use: "STOP", stop_sequence: "STOP",
  max_tokens: "MAX_TOKENS", model_context_window_exceeded: "MAX_TOKENS", refusal: "SAFETY"};
const count = v => Number.isSafeInteger(v) && v >= 0 ? v : null;

/** Claude usage -> ADK usageMetadata (null when the usage is unusable). */
export function toUsageMetadata(usage) {
  const input = count(usage?.input_tokens), output = count(usage?.output_tokens);
  if (input === null || output === null) return null;
  const read = usage.cache_read_input_tokens, write = usage.cache_creation_input_tokens;
  if ((read !== undefined && read !== null && count(read) === null) ||
      (write !== undefined && write !== null && count(write) === null)) return null;
  const prompt = input + (count(read) ?? 0) + (count(write) ?? 0);
  return {promptTokenCount: prompt, candidatesTokenCount: output, totalTokenCount: prompt + output,
    ...(count(read) !== null ? {cachedContentTokenCount: read} : {})};
}

/** Claude Message -> ADK LlmResponse. */
export function toLlmResponse(message) {
  const parts = [];
  for (const block of Array.isArray(message?.content) ? message.content : []) {
    if (block?.type === "text") { if (typeof block.text === "string") parts.push({text: block.text}); }
    else if (block?.type === "tool_use") {
      if (typeof block.id !== "string" || typeof block.name !== "string" ||
          !block.input || typeof block.input !== "object" || Array.isArray(block.input))
        return malformed(message);
      parts.push({functionCall: {id: block.id, name: block.name, args: block.input}});
    } else if (block?.type === "thinking" || block?.type === "redacted_thinking")
      parts.push(thinkingBlockToPart(block));
    else return malformed(message);
  }
  const usageMetadata = toUsageMetadata(message?.usage);
  const stopReason = typeof message?.stop_reason === "string" ? message.stop_reason : null;
  return {
    content: {role: "model", parts},
    finishReason: FINISH[stopReason] ?? "OTHER",
    ...(usageMetadata ? {usageMetadata} : {}),
    ...(typeof message?.model === "string" ? {modelVersion: message.model} : {}),
    customMetadata: {provider: "anthropic", stop_reason: stopReason,
      provider_usage: providerUsage(message?.usage)}
  };
}
function malformed(message) {
  // Unknown block or malformed tool call: never pass any part on.
  return {content: {role: "model", parts: []}, finishReason: "OTHER", errorCode: "MALFORMED_RESPONSE",
    errorMessage: "Claude returned an unrecognised content block",
    customMetadata: {provider: "anthropic", stop_reason: message?.stop_reason ?? null,
      provider_usage: providerUsage(message?.usage)}};
}
/** Provider-reported numbers only (no content); absent fields stay null. */
export function providerUsage(usage) {
  const pick = k => count(usage?.[k]);
  return {input_tokens: pick("input_tokens"), output_tokens: pick("output_tokens"),
    cache_creation_input_tokens: pick("cache_creation_input_tokens"),
    cache_read_input_tokens: pick("cache_read_input_tokens"),
    // Split of cache writes by lifetime (priced differently), when reported.
    cache_creation_5m_input_tokens: count(usage?.cache_creation?.ephemeral_5m_input_tokens),
    cache_creation_1h_input_tokens: count(usage?.cache_creation?.ephemeral_1h_input_tokens),
    service_tier: typeof usage?.service_tier === "string" ? usage.service_tier : null};
}

/** Options of the official SDK client: pinned host, no bearer token, no SDK
 * retries. Explicit values win over ANTHROPIC_BASE_URL / ANTHROPIC_AUTH_TOKEN. */
export function anthropicClientOptions(apiKey) {
  return {apiKey, authToken: null, baseURL: ANTHROPIC_API_BASE_URL, maxRetries: 0,
    timeout: ANTHROPIC_PER_CALL_TIMEOUT_MS};
}

export class AnthropicClaudeModel extends BaseLlm {
  static supportedModels = [];
  #client; #effort; #maxOutputTokens;
  constructor({model, apiKey, effort, maxOutputTokens = null, client}) {
    if (typeof model !== "string" || !MODEL_ID.test(model)) throw Error("Invalid Claude model id");
    if (!EFFORTS.includes(effort)) throw Error("Invalid Claude effort");
    if (maxOutputTokens !== null && !(Number.isSafeInteger(maxOutputTokens) && maxOutputTokens > 0))
      throw Error("Invalid Claude output limit");
    if (!client && !apiKey?.trim()) throw Error("ANTHROPIC_API_KEY is required for Claude");
    super({model});
    this.#effort = effort;
    this.#maxOutputTokens = maxOutputTokens;
    this.#client = client ?? new Anthropic(anthropicClientOptions(apiKey));
  }
  get effort() { return this.#effort; }
  async *generateContentAsync(request, _stream, signal) {
    this.maybeAppendUserContent(request);
    const body = toClaudeRequest(request, {model: this.model, effort: this.#effort,
      maxOutputTokens: this.#maxOutputTokens});
    const message = await this.#client.messages.create(body,
      {signal, maxRetries: 0, timeout: ANTHROPIC_PER_CALL_TIMEOUT_MS});
    if (signal?.aborted) throw Object.assign(Error("Claude call cancelled"), {name: "AbortError"});
    yield toLlmResponse(message);
  }
  connect() { throw Error("Live connections are not supported for Claude"); }
}

/** Factory used by the console (same contract as createGeminiAdkModel). */
export function createAnthropicAdkModel({apiKey, model, effort, maxOutputTokens = null, client}) {
  return new AnthropicClaudeModel({apiKey, model, effort, maxOutputTokens, client});
}
