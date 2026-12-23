import assert from "node:assert/strict";
import test from "node:test";
import {readFileSync} from "node:fs";
import {DEFAULT_PRICING_PATH, estimateAttemptCost, priceFor, summarizeCosts, trustedPricing, validatePricing}
  from "../src/model-pricing.mjs";
import {trustedModelCatalog} from "../src/model-catalog.mjs";

const pricing = trustedPricing();
const at = "2026-12-10T10:00:00Z";

test("every catalog model has a verified price entry with source and retrieval date", () => {
  for (const m of trustedModelCatalog().models) {
    const entries = pricing.entries.filter(e => e.provider === m.provider && e.model === m.id);
    assert.ok(entries.length > 0, m.id);
    for (const e of entries) { assert.match(e.source, /^https:\/\//u); assert.match(e.retrieved, /^\d{4}-\d{2}-\d{2}$/u); }
  }
  assert.match(pricing.sha256, /^[a-f0-9]{64}$/u);
});

test("Gemini: cached tokens inside the prompt, thinking billed as output, rate by date (same figures as before)", () => {
  const usage = {provider: "gemini", model: "gemini-3.8-flash", at, usage_source: "provider_reported",
    input_tokens: 1000, cached_tokens: 200, output_tokens: 300, thinking_tokens: 100};
  // (1000-200)*0.75 + 200*0.075 + (300+100)*3.75 per 1M tokens: the Phase 4 usageRecord figure.
  assert.deepEqual([estimateAttemptCost(usage).status, estimateAttemptCost(usage).cost_usd], ["estimated", 0.002115]);
  assert.equal(estimateAttemptCost({...usage, at: "2027-01-02T00:00:00Z"}).price_label, "standard from 2027-01-01");
});

test("Claude: thinking never added twice, cache reads at the cache price, cache writes need the lifetime split", () => {
  const base = {provider: "anthropic", model: "claude-sonnet-5-5", at, usage_source: "provider_reported"};
  const pu = (extra = {}) => ({...base, provider_usage: {input_tokens: 1000, output_tokens: 500,
    cache_read_input_tokens: 2000, cache_creation_input_tokens: 0, ...extra}, thinking_tokens: null});
  // 1000*2 + 2000*0.10 + 500*10 = 7200 per 1M
  assert.equal(estimateAttemptCost(pu()).cost_usd, 0.0072);
  assert.equal(estimateAttemptCost({...pu(), model: "claude-sonnet-5-6"}).cost_usd, 0.0072, "same verified prices");
  assert.equal(estimateAttemptCost(pu({cache_creation_input_tokens: 100})).status, "no_price");
  assert.equal(estimateAttemptCost(pu({cache_creation_input_tokens: 100, cache_creation_5m_input_tokens: 60,
    cache_creation_1h_input_tokens: 40})).cost_usd, 0.0072 + (60 * 2.5 + 40 * 4) / 1e6);
});

test("Claude Haiku 5.5: price tier chosen by total prompt size of the request", () => {
  const h = (input, read = 0) => estimateAttemptCost({provider: "anthropic", model: "claude-haiku-5-5", at,
    usage_source: "provider_reported", provider_usage: {input_tokens: input, output_tokens: 1000,
      cache_read_input_tokens: read, cache_creation_input_tokens: 0}});
  assert.equal(h(100000).price_label, "standard, prompts up to 100,000 tokens");
  assert.equal(h(90000, 10001).price_label, "standard, prompts over 100,000 tokens");
  assert.equal(h(100000).cost_usd, (100000 * 0.10 + 1000 * 0.50) / 1e6);
  assert.equal(priceFor(pricing, "anthropic", "claude-haiku-5-5", new Date(at)), null, "tier unknown without prompt size");
});

test("synthetic usage is never billable; unknown usage is never free; unpriced models stay unavailable", () => {
  assert.equal(estimateAttemptCost({provider: "anthropic", model: "claude-opus-5-5", at, usage_source: "synthetic",
    provider_usage: {input_tokens: 10, output_tokens: 10}}).status, "not_billable_synthetic");
  assert.equal(estimateAttemptCost({provider: "gemini", model: "gemini-3.8-flash", at, usage_source: "none"}).status,
    "unknown_usage");
  assert.equal(estimateAttemptCost({provider: "anthropic", model: "claude-fable-5-2", at, usage_source: "provider_reported",
    provider_usage: {input_tokens: 1, output_tokens: 1}}).status, "no_price");
  const s = summarizeCosts([{status: "estimated", cost_usd: 0.5}, {status: "unknown_usage", cost_usd: null}]);
  assert.equal(s.estimated_cost_usd, 0.5);
  assert.equal(s.estimate_complete, false);
  assert.equal(s.attempts_unknown_usage, 1);
  assert.equal(summarizeCosts([{status: "not_billable_synthetic", cost_usd: null}]).estimated_cost_usd, null);
});

test("pricing validation refuses unsourced or malformed entries", () => {
  const raw = JSON.parse(readFileSync(DEFAULT_PRICING_PATH, "utf8"));
  const bad = [c => { c.currency = "EUR"; }, c => { c.entries[0].source = "memory"; },
    c => { c.entries[0].prices.input = -1; }, c => { c.entries[2].prices.cached_input = 1; },
    c => { c.entries[0].retrieved = null; }, c => { c.entries[0].provider = "openai"; }];
  for (const [i, change] of bad.entries()) {
    const c = structuredClone(raw); change(c);
    assert.throws(() => validatePricing(c), /Invalid pricing/u, `case ${i}`);
  }
});
