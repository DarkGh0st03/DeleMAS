/**
 * Versioned list prices of the catalog models and the cost ESTIMATE of one
 * model invocation. Measurement only: never part of an authorization or
 * budget decision.
 *
 * Rules:
 * - prices come only from the trusted pricing file (official source and
 *   retrieval date per entry); a model or category without a price gives an
 *   unavailable cost, never zero;
 * - each provider's own usage semantics are kept: Gemini reports thinking
 *   separately (billed as output), Claude includes thinking in output_tokens
 *   (never added twice);
 * - synthetic (scripted or mocked) usage is never priced;
 * - an attempt whose usage is unknown is reported as unknown, not as free;
 * - an estimate is not an invoice.
 */
import {createHash} from "node:crypto";
import {readFileSync} from "node:fs";

export const PRICING_SCHEMA = "delemas-model-pricing/v1";
export const DEFAULT_PRICING_PATH = new URL("../config/model-pricing.json", import.meta.url);
const CATEGORIES = {
  gemini: ["input", "output", "cached_input"],
  anthropic: ["input", "output", "cache_write_5m", "cache_write_1h", "cache_read"]
};
const fail = reason => { throw Error("Invalid pricing configuration: " + reason); };
const day = v => v === null || (typeof v === "string" && /^\d{4}-\d{2}-\d{2}$/u.test(v));

export function validatePricing(raw) {
  const text = typeof raw === "string" ? raw : JSON.stringify(raw);
  let config;
  try { config = JSON.parse(text); } catch { fail("not JSON"); }
  if (config?.schema !== PRICING_SCHEMA || config.currency !== "USD" || !Array.isArray(config.entries)) fail("header");
  for (const [i, e] of config.entries.entries()) {
    const cats = CATEGORIES[e?.provider];
    if (!cats || typeof e.model !== "string" || !e.model) fail(`entry ${i} provider/model`);
    if (!day(e.valid_from) || !day(e.valid_until) || !day(e.retrieved) || e.retrieved === null) fail(`entry ${i} dates`);
    if (typeof e.source !== "string" || !/^https:\/\//u.test(e.source)) fail(`entry ${i} source`);
    if (!e.prices || typeof e.prices !== "object") fail(`entry ${i} prices`);
    for (const [k, v] of Object.entries(e.prices))
      if (!cats.includes(k) || !(typeof v === "number" && Number.isFinite(v) && v >= 0)) fail(`entry ${i} price ${k}`);
    for (const k of ["max_prompt_tokens", "min_prompt_tokens"])
      if (e[k] !== undefined && !(Number.isSafeInteger(e[k]) && e[k] > 0)) fail(`entry ${i} ${k}`);
  }
  return Object.freeze({...config, sha256: createHash("sha256").update(JSON.stringify(config)).digest("hex")});
}

let loaded;
export function trustedPricing({read = readFileSync} = {}) {
  return loaded ??= validatePricing(read(DEFAULT_PRICING_PATH, "utf8"));
}

/** Price entry for a provider/model at a date (and prompt size for tiered prices), or null. */
export function priceFor(pricing, provider, model, date = new Date(), promptTokens = null) {
  const d = date.toISOString().slice(0, 10);
  const candidates = pricing.entries.filter(e => e.provider === provider && e.model === model &&
    (!e.valid_from || d >= e.valid_from) && (!e.valid_until || d <= e.valid_until));
  const tiered = candidates.filter(e => e.max_prompt_tokens !== undefined || e.min_prompt_tokens !== undefined);
  if (!tiered.length) return candidates.length === 1 ? candidates[0] : null;
  if (promptTokens === null) return null;
  const hit = tiered.filter(e => (e.max_prompt_tokens === undefined || promptTokens <= e.max_prompt_tokens) &&
    (e.min_prompt_tokens === undefined || promptTokens >= e.min_prompt_tokens));
  return hit.length === 1 ? hit[0] : null;
}

const n = v => Number.isSafeInteger(v) && v >= 0 ? v : null;
const money = v => Math.round(v * 1e9) / 1e9;

/**
 * Cost estimate of ONE physical attempt.
 * attempt: {provider, model, at, usage_source: "provider_reported"|"synthetic"|"none",
 *   input_tokens, cached_tokens, output_tokens, thinking_tokens, provider_usage}
 * Returns {status, cost_usd, price_label, reason}. status is one of:
 *   estimated, not_billable_synthetic, unknown_usage, no_price.
 */
export function estimateAttemptCost(attempt, pricing = trustedPricing()) {
  const base = {cost_usd: null, price_label: null, pricing_sha256: pricing.sha256};
  if (attempt.usage_source === "synthetic") return {...base, status: "not_billable_synthetic", reason: "scripted or mocked usage"};
  if (attempt.usage_source !== "provider_reported") return {...base, status: "unknown_usage", reason: "no provider-reported usage"};
  const at = new Date(attempt.at ?? Date.now());
  if (attempt.provider === "anthropic") {
    const u = attempt.provider_usage ?? {};
    const input = n(u.input_tokens), output = n(u.output_tokens), read = n(u.cache_read_input_tokens) ?? 0;
    const write = n(u.cache_creation_input_tokens) ?? 0;
    if (input === null || output === null) return {...base, status: "unknown_usage", reason: "input or output tokens missing"};
    const w5 = n(u.cache_creation_5m_input_tokens), w1 = n(u.cache_creation_1h_input_tokens);
    if (write > 0 && (w5 === null || w1 === null || w5 + w1 !== write))
      return {...base, status: "no_price", reason: "cache writes without a 5-minute / 1-hour split"};
    const entry = priceFor(pricing, "anthropic", attempt.model, at, input + read + write);
    if (!entry) return {...base, status: "no_price", reason: "no verified price for this model and prompt size"};
    const p = entry.prices;
    const cost = (input * p.input + read * p.cache_read + (w5 ?? 0) * p.cache_write_5m + (w1 ?? 0) * p.cache_write_1h +
      output * p.output) / 1e6; // output_tokens already include thinking
    return {...base, status: "estimated", cost_usd: money(cost), price_label: entry.label};
  }
  if (attempt.provider === "gemini") {
    const prompt = n(attempt.input_tokens), out = n(attempt.output_tokens);
    if (prompt === null || out === null) return {...base, status: "unknown_usage", reason: "input or output tokens missing"};
    const entry = priceFor(pricing, "gemini", attempt.model, at, prompt);
    if (!entry) return {...base, status: "no_price", reason: "no verified price for this model and date"};
    const cached = n(attempt.cached_tokens) ?? 0, thinking = n(attempt.thinking_tokens) ?? 0;
    const toolUse = n(attempt.tool_use_prompt_tokens) ?? 0;
    const p = entry.prices;
    if (cached > 0 && p.cached_input === undefined) return {...base, status: "no_price", reason: "no cached-input price"};
    // promptTokenCount includes cached tokens; thinking is reported separately and billed as output.
    const cost = ((prompt - cached + toolUse) * p.input + cached * (p.cached_input ?? 0) + (out + thinking) * p.output) / 1e6;
    return {...base, status: "estimated", cost_usd: money(cost), price_label: entry.label};
  }
  return {...base, status: "no_price", reason: "unknown provider"};
}

/** Session total: known estimates summed; unknown or unpriced attempts counted, never zero-filled. */
export function summarizeCosts(estimates) {
  const known = estimates.filter(e => e.status === "estimated");
  const count = s => estimates.filter(e => e.status === s).length;
  const unknown = count("unknown_usage") + count("no_price");
  return {
    estimated_cost_usd: known.length ? money(known.reduce((a, e) => a + e.cost_usd, 0)) : null,
    estimate_complete: known.length > 0 && unknown === 0 && count("not_billable_synthetic") === 0,
    attempts_estimated: known.length, attempts_unknown_usage: count("unknown_usage"),
    attempts_without_price: count("no_price"), attempts_synthetic: count("not_billable_synthetic"),
    note: "API list-price estimate; not an invoice"
  };
}
