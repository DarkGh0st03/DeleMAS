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
