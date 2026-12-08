/**
 * Paid Gemini models for ONE console session, with cost limits and
 * owner-side diagnostics.
 *
 *   Outer observer -> canonical private budget (calls/tokens per phase and
 *   per session, STOP-only, buffered) -> bounded retry of a transient
 *   provider unavailability (provider-retry.mjs) -> inner observer (one
 *   record per physical attempt) -> Google ADK Gemini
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

/**
 * Official list prices of the validated model (USD per 1M tokens), read on
 * 05/12/2026 from the Gemini Developer API pricing page; thinking tokens are
 * billed as output, cached prompt tokens at the context-caching rate. The rate
 * applicable on the call date is used; it must be re-confirmed before a paid
 * session (the record states which rate was applied).
 */
export const GEMINI_RATES = Object.freeze([
  {model: "gemini-3.8-flash", until: "2026-12-31", label: "introductory until 2026-12-31",
   input: 0.75, output: 3.75, cached: 0.075},
  {model: "gemini-3.8-flash", from: "2027-01-01", label: "standard from 2027-01-01",
   input: 1.50, output: 7.50, cached: 0.15}
]);
export function rateFor(model, date = new Date()) {
  const day = date.toISOString().slice(0, 10);
  return GEMINI_RATES.find(r => r.model === model && (!r.until || day <= r.until) && (!r.from || day >= r.from)) ?? null;
}
/**
 * Token accounting from Gemini usageMetadata (semantics of @google/genai):
 * promptTokenCount INCLUDES cachedContentTokenCount; totalTokenCount =
 * prompt + candidates + toolUsePrompt + thoughts. Output billed = candidates
 * + thoughts; input billed = prompt - cached (+ toolUsePrompt) at the input
 * rate and cached at the cache rate. A field the provider did not return
 * stays null (never assumed zero); the cost then lists the missing fields.
 */
export function usageRecord(usage, model, date = new Date()) {
  const n = v => Number.isSafeInteger(v) && v >= 0 ? v : null;
  const r = {input_tokens: n(usage?.promptTokenCount), cached_tokens: n(usage?.cachedContentTokenCount),
    output_tokens: n(usage?.candidatesTokenCount), thinking_tokens: n(usage?.thoughtsTokenCount),
    tool_use_prompt_tokens: n(usage?.toolUsePromptTokenCount), total_tokens: n(usage?.totalTokenCount)};
  const rate = rateFor(model, date);
  const missing = ["input_tokens", "output_tokens", "thinking_tokens", "cached_tokens"].filter(k => r[k] === null);
  let cost = null;
  if (rate && r.input_tokens !== null && r.output_tokens !== null) {
    const cached = r.cached_tokens ?? 0, thinking = r.thinking_tokens ?? 0, toolUse = r.tool_use_prompt_tokens ?? 0;
    cost = ((r.input_tokens - cached + toolUse) * rate.input + cached * rate.cached +
      (r.output_tokens + thinking) * rate.output) / 1e6;
  }
  return {...r, estimated_cost_usd: cost === null ? null : Number(cost.toFixed(6)),
    cost_rate: rate ? rate.label : null, cost_fields_missing: missing};
}

const KEY_PATTERN = /AIza[0-9A-Za-z_-]{20,}/gu;

/** The only model the whole paid path has been validated with: the canonical
 * Orchestrator decisions apply their 180 s timeout and LOW thinking ONLY to
 * this exact name, and the settings below were tuned for it. */
export const VALIDATED_GEMINI_MODEL = "gemini-3.8-flash";

/** Per-role ADK settings of the previous real Gemini pilots (same values as
 * the disposable live model set): turns per Task, time per call, output cap,
 * LOW thinking. Without them the defaults are 8 turns and 60 s per call,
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
export const scrub = text => String(text ?? "").replace(KEY_PATTERN, "[CHIAVE-OSCURATA]")
  .replace(/[\r\n\t]+/gu, " ").slice(0, 400);

/** Free, read-only check of key and model (no tokens, no generation). */
export async function preflightGemini({apiKey, model, fetchFn = fetch}) {
  if (!apiKey) throw Error("GEMINI_API_KEY is not set in the .env file");
  if (model !== VALIDATED_GEMINI_MODEL)
    throw Error(`Model "${model}" is not supported: the paid path is validated only with ` +
      `${VALIDATED_GEMINI_MODEL}. Correggi GEMINI_MODEL nel file .env`);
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

function summarize(responses, model) {
  let usage, finish, tools = [], text = "";
  for (const r of responses) {
    if (r?.usageMetadata) usage = r.usageMetadata;
    if (r?.finishReason) finish = r.finishReason;
    for (const part of r?.content?.parts ?? []) {
      if (part.functionCall?.name) tools.push(part.functionCall.name);
      if (typeof part.text === "string" && !part.thought) text += part.text;
    }
    if (r?.errorCode || r?.errorMessage) finish = `ERRORE ${r.errorCode ?? ""} ${r.errorMessage ?? ""}`;
  }
  return {...(usage ? usageRecord(usage, model) : {usage_unavailable: true}), finish: finish ?? null, tools,
    preview: text ? scrub(text).slice(0, 240) : null};
}

/** Pass-through BaseLlm that reports every call (same model name). */
class ObservedModel extends BaseLlm {
  #delegate; #phase; #layer; #record;
  constructor({delegate, phase, layer, record}) {
    super({model: delegate.model});
    this.#delegate = delegate; this.#phase = phase; this.#layer = layer; this.#record = record;
  }
  async *generateContentAsync(request, stream, signal) {
    const started = Date.now(), seen = [];
    // Attribution (measurement only): role/Task from the ADK run context,
    // model and thinking level from the actual request.
    const ctx = currentModelCallContext();
    const attribution = {model: this.model, role: ctx?.role ?? null, task_id: ctx?.task_id ?? null,
      thinking_level: request?.config?.thinkingConfig?.thinkingLevel ?? null};
    let recorded = false;
    try {
      for await (const response of this.#delegate.generateContentAsync(request, stream, signal)) {
        if (this.#layer === "provider") {
          seen.push(response);
          // Record at the final chunk, BEFORE the budget layer sees it: a
          // discarding consumer may abandon this stream without closing it.
          if (response?.finishReason && !recorded) {
            recorded = true;
            this.#record({phase: this.#phase, ...attribution, ok: true, provider_ms: Date.now() - started, ms: Date.now() - started, ...summarize(seen, this.model)});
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
        ...(seen.length ? summarize(seen, this.model) : {})});
      throw error;
    } finally {
      // Also when the consumer stops reading mid-stream (e.g. the budget
      // layer discarding a truncated answer): keep what the provider said.
      if (!recorded && this.#layer === "provider")
        this.#record({phase: this.#phase, ...attribution, ok: true, provider_ms: Date.now() - started, ms: Date.now() - started, ...summarize(seen, this.model)});
    }
  }
  connect() { throw Error("Streaming connections are disabled"); }
}

/**
 * All paid models of one session share ONE canonical session budget.
 * `record(entry)` receives one entry per provider call or rejection.
 */
export async function createSessionGeminiModels({apiKey, model, record, createProvider, workBranch,
  retrySleep}) {
  // Tests inject a fake provider; production always uses Google ADK Gemini.
  const createGeminiAdkModel = createProvider ??
    (await import("../../packages/agent-runtime/src/gemini-adk-model.ts")).createGeminiAdkModel;
  const {DisposablePrivateBudgetedAdkModel, DisposablePrivateSessionUsageBudget, PRIVATE_GEMINI_SESSION_LIMITS} =
    await import("../../apps/orchestrator/src/disposable-gemini-live-budgeted-model.mjs");
  const sessionBudget = new DisposablePrivateSessionUsageBudget();
  const retryState = createProviderRetryState();
  const models = [];
  const forPhase = phase => {
    const provider = new ObservedModel({delegate: createGeminiAdkModel({apiKey, model}),
      phase, layer: "provider", record});
    // Inside the budget claim: the retries share its call slot, deadline and STOP.
    const retrying = new TransientProviderRetryModel({delegate: provider, phase, record, state: retryState,
      ...(retrySleep ? {sleep: retrySleep} : {})});
    const budgeted = new DisposablePrivateBudgetedAdkModel({delegate: retrying, phase,
      ...PRIVATE_GEMINI_SESSION_LIMITS[phase], sessionBudget,
      // Writes proposed by the model must target THIS session's branch.
      ...(workBranch ? {writeBranch: workBranch} : {})});
    models.push(budgeted);
    return new ObservedModel({delegate: budgeted, phase, layer: "budget", record});
  };
  return {
    planning: () => forPhase("planning"),
    execution: () => ({...Object.fromEntries(SPECIALIST_ROLES.map(role => [role, forPhase(role)])),
      orchestrator: forPhase("adaptive-execution")}),
    summary: () => ({...sessionBudget.publicSummary(), provider_attempts: retryState.attempts,
      provider_retries: retryState.retries, provider_recovered_calls: retryState.recovered,
      max_provider_retries: retryState.maxRetries}),
    /** Stop: abort pending calls and refuse new ones (calls already sent may be billed). */
    cancel: () => { for (const m of models) m.fenceOwnerCancellation(); }
  };
}
