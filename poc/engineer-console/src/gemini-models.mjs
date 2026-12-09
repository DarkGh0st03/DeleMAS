/**
 * Paid models for ONE console session (Gemini or Claude), with cost limits
 * and owner-side diagnostics. The stack is the same for every provider:
 *
 *   Outer observer -> canonical private budget (calls/tokens per phase and
 *   per session, STOP-only, buffered) -> bounded retry of a transient
 *   provider unavailability (provider-retry.mjs) -> inner observer (one
 *   record per physical attempt) -> provider model (Google ADK Gemini with
 *   the session's thinking level, or the Claude ADK adapter with the
 *   session's effort)
 *
 * Provider, model and reasoning setting come only from the session's
 * effective model configuration (trusted catalog + Engineer choice before
 * Planning), never from a request, a model output or a Task.
 *
 * The inner observer sees the provider's real answer or error; the outer one
 * sees when the budget layer discards a call. Neither records prompts, file
 * contents or the API key: only timings, token counts, finish reasons, tool
 * names and a short, key-scrubbed preview of the model text.
 */
import {SPECIALIST_ROLES} from "../../packages/plan-contracts/src/agent-roles.mjs";
import {BaseLlm} from "@google/adk";
import {currentModelCallContext} from "../../packages/agent-runtime/src/model-call-context.mjs";
import {TransientProviderRetryModel, createProviderRetryState} from "./provider-retry.mjs";
import {VALIDATED_GEMINI_MODEL} from "../../packages/plan-contracts/src/gemini-model.mjs";
import {ROLE_MAX_OUTPUT_TOKENS, catalogModel, trustedModelCatalog}
  from "../../packages/plan-contracts/src/model-catalog.mjs";

/**
 * Official list prices of the validated model (USD per 1M tokens), read on
 * 05/12/2026 from the Gemini Developer API pricing page; thinking tokens are
 * billed as output, cached prompt tokens at the context-caching rate. The rate
 * applicable on the call date is used; it must be re-confirmed before a paid
 * session (the record states which rate was applied).
 */
export const GEMINI_RATES = Object.freeze([
  {model: VALIDATED_GEMINI_MODEL, until: "2026-12-31", label: "introductory until 2026-12-31",
   input: 0.75, output: 3.75, cached: 0.075},
  {model: VALIDATED_GEMINI_MODEL, from: "2027-01-01", label: "standard from 2027-01-01",
   input: 1.50, output: 7.50, cached: 0.15}
]);
export function rateFor(model, date = new Date()) {
  const day = date.toISOString().slice(0, 10);
  return GEMINI_RATES.find(r => r.model === model && (!r.until || day <= r.until) && (!r.from || day >= r.from)) ?? null;
}
/**
 * Token accounting from the normalized usageMetadata.
 *
 * Gemini (semantics of @google/genai): promptTokenCount INCLUDES
 * cachedContentTokenCount; totalTokenCount = prompt + candidates +
 * toolUsePrompt + thoughts. Output billed = candidates + thoughts; input
 * billed = prompt - cached (+ toolUsePrompt) at the input rate and cached at
 * the cache rate.
 *
 * Claude (Claude ADK adapter): promptTokenCount = input + cache read + cache
 * creation; candidatesTokenCount = output_tokens, which INCLUDES thinking;
 * thinking is not reported separately, so thinking_tokens stays null. No
 * Claude rate is configured: the cost stays null (Gemini rates are never
 * applied to another provider or model).
 *
 * A field the provider did not return stays null (never assumed zero); the
 * cost then lists the missing fields.
 */
export function usageRecord(usage, model, date = new Date(), provider = "gemini") {
  const n = v => Number.isSafeInteger(v) && v >= 0 ? v : null;
  const r = {input_tokens: n(usage?.promptTokenCount), cached_tokens: n(usage?.cachedContentTokenCount),
    output_tokens: n(usage?.candidatesTokenCount),
    thinking_tokens: provider === "gemini" ? n(usage?.thoughtsTokenCount) : null,
    tool_use_prompt_tokens: provider === "gemini" ? n(usage?.toolUsePromptTokenCount) : null,
    total_tokens: n(usage?.totalTokenCount)};
  const rate = provider === "gemini" ? rateFor(model, date) : null;
  const missing = ["input_tokens", "output_tokens", "thinking_tokens", "cached_tokens"].filter(k => r[k] === null);
  let cost = null;
  if (rate && r.input_tokens !== null && r.output_tokens !== null) {
    const cached = r.cached_tokens ?? 0, thinking = r.thinking_tokens ?? 0, toolUse = r.tool_use_prompt_tokens ?? 0;
    cost = ((r.input_tokens - cached + toolUse) * rate.input + cached * rate.cached +
      (r.output_tokens + thinking) * rate.output) / 1e6;
  }
  return {...r, estimated_cost_usd: cost === null ? null : Number(cost.toFixed(6)),
    cost_rate: rate ? rate.label : null, cost_fields_missing: missing,
    ...(provider === "gemini" ? {} : {thinking_included_in_output: true,
      cost_unavailable_reason: "no configured rate for this provider and model"})};
}

const KEY_PATTERN = /AIza[0-9A-Za-z_-]{20,}/gu;
const ANTHROPIC_KEY_PATTERN = /sk-ant-[0-9A-Za-z_-]{8,}/gu;

/** The settings below were tuned for the validated model. */
export {VALIDATED_GEMINI_MODEL};

/** Per-role ADK settings tuned on earlier real Gemini sessions: turns per
 * Task, time per call, output cap, LOW thinking. Without them the defaults are 8 turns and 60 s per call,
 * too little for a specialist that rewrites a whole file. */
const worker = maxModelTurns => ({maxModelTurns, maxModelCallMs: 180000,
  generateContentConfig: {maxOutputTokens: 20480, thinkingConfig: {thinkingLevel: "LOW"}}});
export const GEMINI_WORKER_SETTINGS = Object.freeze({
  backend: worker(20),
  frontend: worker(14),
  // Documentation, Data and DevOps edit one focused file per Task.
  docs: worker(10),
  data: worker(10),
  devops: worker(10),
  // Test writes whole test files too (thinking tokens count in the cap).
  test: {maxModelTurns: 10, maxModelCallMs: 180000,
    generateContentConfig: {maxOutputTokens: 20480, thinkingConfig: {thinkingLevel: "LOW"}}}
});
/**
 * Per-role worker settings of a session: the validated turns, time and output
 * caps for every provider; the Gemini thinking level only for Gemini (Claude
 * effort is bound inside the adapter).
 */
export function workerSettingsFor(config) {
  return Object.freeze(Object.fromEntries(Object.entries(GEMINI_WORKER_SETTINGS).map(([role, s]) => {
    const generateContentConfig = {maxOutputTokens: ROLE_MAX_OUTPUT_TOKENS[role],
      ...(config.provider === "gemini" ? {thinkingConfig: {thinkingLevel: config.reasoning.value}} : {})};
    return [role, {maxModelTurns: s.maxModelTurns, maxModelCallMs: s.maxModelCallMs, generateContentConfig}];
  })));
}
export const scrub = text => String(text ?? "").replace(KEY_PATTERN, "[CHIAVE-OSCURATA]")
  .replace(ANTHROPIC_KEY_PATTERN, "[CHIAVE-OSCURATA]")
  .replace(/[\r\n\t]+/gu, " ").slice(0, 400);

/** Free, read-only check of key and model (no tokens, no generation). */
export async function preflightGemini({apiKey, model, fetchFn = fetch}) {
  if (!apiKey) throw Error("GEMINI_API_KEY is not set in the .env file");
  if (catalogModel(trustedModelCatalog(), model)?.provider !== "gemini")
    throw Error(`Model "${model}" is not supported: it is not a Gemini model of the trusted catalog ` +
      `(default ${VALIDATED_GEMINI_MODEL}). Correggi GEMINI_MODEL nel file .env`);
  let response;
  try {
    response = await fetchFn(`https://generativelanguage.googleapis.com/v1beta/models/${model}`, {
      headers: {"x-goog-api-key": apiKey}, signal: AbortSignal.timeout(15000)});
  } catch (error) {
    throw Error("Google Gemini is unreachable from the container: " + scrub(error?.cause?.code ?? error?.message));
  }
  if (response.ok) return {model};
  const body = scrub(await response.text().catch(() => ""));
  if (response.status === 400 || response.status === 401 || response.status === 403)
    throw Error(`Google rejected the Gemini key (HTTP ${response.status}): ${body}`);
  if (response.status === 404) throw Error(`Model "${model}" does not exist for this key (HTTP 404)`);
  throw Error(`Controllo Gemini fallito (HTTP ${response.status}): ${body}`);
}

/**
 * Free, read-only check of the Claude key and model (Models API, no tokens,
 * no generation). The key goes only to api.anthropic.com.
 */
export async function preflightAnthropic({apiKey, model, client}) {
  if (!apiKey?.trim() && !client) throw Error("ANTHROPIC_API_KEY is not set in the .env file");
  if (catalogModel(trustedModelCatalog(), model)?.provider !== "anthropic")
    throw Error(`Model "${model}" is not a Claude model of the trusted catalog`);
  let info;
  try {
    const sdk = client ?? await (async () => {
      const [{default: Anthropic}, {anthropicClientOptions}] = await Promise.all([import("@anthropic-ai/sdk"),
        import("../../packages/agent-runtime/src/anthropic-adk-model.mjs")]);
      return new Anthropic({...anthropicClientOptions(apiKey), timeout: 15000});
    })();
    info = await sdk.models.retrieve(model, undefined, {maxRetries: 0, timeout: 15000});
  } catch (error) {
    const status = Number.isInteger(error?.status) ? error.status : null;
    if (status === 401 || status === 403) throw Error(`Anthropic rejected the Claude key (HTTP ${status})`);
    if (status === 404) throw Error(`Model "${model}" is not available for this key (HTTP 404)`);
    if (status === null) throw Error("Anthropic is unreachable from the container: " +
      scrub(error?.cause?.code ?? error?.message));
    throw Error(`Claude check failed (HTTP ${status})`);
  }
  if (info?.id !== model) throw Error(`Anthropic returned a different model for "${model}"`);
  return {model};
}

/** Free preflight of the session's provider, before Planning. */
export function preflightModel(config, env = process.env, {anthropicClient, fetchFn} = {}) {
  if (config.provider === "anthropic")
    return preflightAnthropic({apiKey: env.ANTHROPIC_API_KEY, model: config.model, client: anthropicClient});
  return preflightGemini({apiKey: env.GEMINI_API_KEY, model: config.model, ...(fetchFn ? {fetchFn} : {})});
}

function summarize(responses, model, provider = "gemini") {
  let usage, finish, tools = [], text = "", providerUsage, stopReason;
  for (const r of responses) {
    if (r?.usageMetadata) usage = r.usageMetadata;
    if (r?.customMetadata?.provider_usage) providerUsage = r.customMetadata.provider_usage;
    if (typeof r?.customMetadata?.stop_reason === "string") stopReason = r.customMetadata.stop_reason;
    if (r?.finishReason) finish = r.finishReason;
    for (const part of r?.content?.parts ?? []) {
      if (part.functionCall?.name) tools.push(part.functionCall.name);
      if (typeof part.text === "string" && !part.thought) text += part.text;
    }
    if (r?.errorCode || r?.errorMessage) finish = `ERRORE ${r.errorCode ?? ""} ${r.errorMessage ?? ""}`;
  }
  return {...(usage ? usageRecord(usage, model, new Date(), provider) : {usage_unavailable: true}),
    finish: finish ?? null, tools, preview: text ? scrub(text).slice(0, 240) : null,
    ...(provider === "gemini" ? {} : {provider_usage: providerUsage ?? null, stop_reason: stopReason ?? null})};
}

/** Pass-through BaseLlm that reports every call (same model name). */
class ObservedModel extends BaseLlm {
  #delegate; #phase; #layer; #record; #provider; #reasoning;
  constructor({delegate, phase, layer, record, provider = "gemini", reasoning = null}) {
    super({model: delegate.model});
    this.#delegate = delegate; this.#phase = phase; this.#layer = layer; this.#record = record;
    this.#provider = provider; this.#reasoning = reasoning;
  }
  async *generateContentAsync(request, stream, signal) {
    const started = Date.now(), seen = [];
    // Attribution (measurement only): role/Task from the ADK run context,
    // model and thinking level from the actual request.
    const ctx = currentModelCallContext();
    const attribution = {provider: this.#provider, model: this.model, role: ctx?.role ?? null,
      task_id: ctx?.task_id ?? null,
      ...(this.#provider === "gemini"
        ? {thinking_level: request?.config?.thinkingConfig?.thinkingLevel ?? null}
        : {reasoning: this.#reasoning})};
    let recorded = false;
    try {
      for await (const response of this.#delegate.generateContentAsync(request, stream, signal)) {
        if (this.#layer === "provider") {
          seen.push(response);
          // Record at the final chunk, BEFORE the budget layer sees it: a
          // discarding consumer may abandon this stream without closing it.
          if (response?.finishReason && !recorded) {
            recorded = true;
            this.#record({phase: this.#phase, ...attribution, ok: true, provider_ms: Date.now() - started, ms: Date.now() - started, ...summarize(seen, this.model, this.#provider)});
          }
        }
        yield response;
      }
    } catch (error) {
      recorded = true;
      this.#record({phase: this.#phase, ...attribution, ok: false, layer: this.#layer, ms: Date.now() - started,
        error: scrub(error?.message ?? error),
        // Set by the retry layer: a provider failure, not a budget decision.
        ...(error?.providerFailure ? {provider_category: error.providerFailure.category} : {}),
        ...(seen.length ? summarize(seen, this.model, this.#provider) : {})});
      throw error;
    } finally {
      // Also when the consumer stops reading mid-stream (e.g. the budget
      // layer discarding a truncated answer): keep what the provider said.
      if (!recorded && this.#layer === "provider")
        this.#record({phase: this.#phase, ...attribution, ok: true, provider_ms: Date.now() - started, ms: Date.now() - started, ...summarize(seen, this.model, this.#provider)});
    }
  }
  connect() { throw Error("Streaming connections are disabled"); }
}

/**
 * Gemini with the session's thinking level bound to every request (trusted
 * session configuration overrides any request value). With the validated
 * LOW level the request is identical to the one the callers already build.
 */
class GeminiThinkingBinding extends BaseLlm {
  #delegate; #level;
  constructor({delegate, level}) {
    super({model: delegate.model});
    this.#delegate = delegate; this.#level = level;
  }
  async *generateContentAsync(request, stream, signal) {
    if (request?.config) request.config.thinkingConfig = {thinkingLevel: this.#level};
    yield* this.#delegate.generateContentAsync(request, stream, signal);
  }
  connect() { throw Error("Streaming connections are disabled"); }
}

async function rawProviderFactory(config, apiKey) {
  if (config.provider === "anthropic") {
    const {createAnthropicAdkModel} = await import("../../packages/agent-runtime/src/anthropic-adk-model.mjs");
    return () => createAnthropicAdkModel({apiKey, model: config.model, effort: config.reasoning.value,
      maxOutputTokens: config.max_output_tokens});
  }
  const {createGeminiAdkModel} = await import("../../packages/agent-runtime/src/gemini-adk-model.ts");
  return () => createGeminiAdkModel({apiKey, model: config.model});
}

/**
 * All paid models of one session share ONE canonical session budget.
 * `config` is the session's frozen effective model configuration
 * (resolveModelSelection); `record(entry)` receives one entry per provider
 * call or rejection.
 */
export async function createSessionModels({config, apiKey, record, createProvider, workBranch, retrySleep}) {
  if (!config || !Object.isFrozen(config) || !["gemini", "anthropic"].includes(config.provider))
    throw Error("The session's model configuration is missing or not frozen");
  // Tests inject a fake provider; production uses the session's provider.
  const raw = createProvider ? () => createProvider({apiKey, model: config.model})
    : await rawProviderFactory(config, apiKey);
  const create = config.provider === "gemini"
    ? () => new GeminiThinkingBinding({delegate: raw(), level: config.reasoning.value}) : raw;
  const {BudgetedGeminiModel, SessionModelUsageBudget, PRIVATE_GEMINI_SESSION_LIMITS} =
    await import("../../apps/orchestrator/src/gemini-session-budget.mjs");
  const sessionBudget = new SessionModelUsageBudget();
  const retryState = createProviderRetryState();
  const models = [];
  const reasoning = `${config.reasoning.parameter}=${config.reasoning.value}`;
  const forPhase = (phase, rawProvider) => {
    const provider = new ObservedModel({delegate: rawProvider ?? create(), phase, layer: "provider", record,
      provider: config.provider, reasoning});
    // Inside the budget claim: the retries share its call slot, deadline and STOP.
    const retrying = new TransientProviderRetryModel({delegate: provider, phase, record, state: retryState,
      provider: config.provider, ...(retrySleep ? {sleep: retrySleep} : {})});
    const budgeted = new BudgetedGeminiModel({delegate: retrying, phase,
      ...PRIVATE_GEMINI_SESSION_LIMITS[phase], sessionBudget,
      // Writes proposed by the model must target THIS session's branch.
      ...(workBranch ? {writeBranch: workBranch} : {})});
    models.push(budgeted);
    return new ObservedModel({delegate: budgeted, phase, layer: "budget", record,
      provider: config.provider, reasoning});
  };
  return {
    config,
    planning: () => forPhase("planning"),
    execution: () => ({...Object.fromEntries(SPECIALIST_ROLES.map(role => [role, forPhase(role)])),
      orchestrator: forPhase("adaptive-execution")}),
    /** Free scripted sessions only: the same stack around a given provider model. */
    wrap: (phase, rawProvider) => forPhase(phase, rawProvider),
    summary: () => ({provider: config.provider, model: config.model, ...sessionBudget.publicSummary(),
      provider_attempts: retryState.attempts, provider_retries: retryState.retries,
      provider_recovered_calls: retryState.recovered, max_provider_retries: retryState.maxRetries}),
    /** Stop: abort pending calls and refuse new ones (calls already sent may be billed). */
    cancel: () => { for (const m of models) m.fenceOwnerCancellation(); }
  };
}

/** Gemini-only entry point kept for existing callers and tests. */
export function createSessionGeminiModels({apiKey, model, record, createProvider, workBranch, retrySleep}) {
  const config = Object.freeze({provider: "gemini", model,
    reasoning: Object.freeze({parameter: "thinking_level", value: "LOW"}), max_output_tokens: null});
  return createSessionModels({config, apiKey, record, createProvider, workBranch, retrySleep});
}
