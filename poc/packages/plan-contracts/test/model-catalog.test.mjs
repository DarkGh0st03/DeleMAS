import assert from "node:assert/strict";
import test from "node:test";
import {readFileSync} from "node:fs";
import {DEFAULT_MODEL_CATALOG_PATH, ROLE_MAX_OUTPUT_TOKENS, catalogModel, publicModelCatalog,
  resolveModelSelection, trustedModelCatalog, validateModelCatalog} from "../src/model-catalog.mjs";
import {VALIDATED_GEMINI_MODEL} from "../src/gemini-model.mjs";

const raw = () => JSON.parse(readFileSync(DEFAULT_MODEL_CATALOG_PATH, "utf8"));
const withChange = change => { const c = raw(); change(c); return c; };

test("default catalog: validated Gemini stays the default, Claude models listed with verified ids", () => {
  const catalog = trustedModelCatalog();
  assert.deepEqual(catalog.default, {provider: "gemini", model: VALIDATED_GEMINI_MODEL});
  assert.equal(catalogModel(catalog, VALIDATED_GEMINI_MODEL).reasoning.default, "LOW");
  assert.deepEqual(catalog.models.filter(m => m.provider === "anthropic").map(m => m.id),
    ["claude-sonnet-5-6", "claude-sonnet-5-5", "claude-opus-5-5", "claude-haiku-5-5"]);
  assert.equal(catalogModel(catalog, "claude-sonnet-5-6").reasoning.default, "medium");
  assert.ok(Object.isFrozen(catalog) && Object.isFrozen(catalog.models[0].reasoning));
  assert.match(catalog.sha256, /^[a-f0-9]{64}$/u);
});

test("selection: defaults, explicit choice, effective per-role settings", () => {
  const catalog = trustedModelCatalog();
  const gemini = resolveModelSelection(catalog);
  assert.equal(gemini.provider, "gemini");
  assert.equal(gemini.model, VALIDATED_GEMINI_MODEL);
  assert.deepEqual(gemini.reasoning, {parameter: "thinking_level", value: "LOW"});
  assert.equal(gemini.roles.planning.max_output_tokens, 12288);
  assert.equal(gemini.roles.backend.thinking_level, "LOW");
  const claude = resolveModelSelection(catalog, {provider: "anthropic", model: "claude-opus-5-5", reasoning: "medium"});
  assert.equal(claude.credential_env, "ANTHROPIC_API_KEY");
  assert.deepEqual(claude.reasoning, {parameter: "effort", value: "medium"});
  assert.deepEqual(Object.keys(claude.roles), Object.keys(ROLE_MAX_OUTPUT_TOKENS));
  assert.equal(claude.roles["adaptive-execution"].max_output_tokens, 12000);
  assert.ok(Object.isFrozen(claude) && Object.isFrozen(claude.roles.test));
});

test("selection: no substitution of provider, model or reasoning", () => {
  const catalog = trustedModelCatalog();
  for (const selection of [
    {provider: "openai"}, {provider: "anthropic", model: VALIDATED_GEMINI_MODEL},
    {provider: "gemini", model: "claude-sonnet-5-5"}, {provider: "anthropic", model: "claude-sonnet-5-5-20260101"},
    {provider: "gemini", reasoning: "HIGH"}, {provider: "anthropic", reasoning: "max"},
    {provider: "anthropic", reasoning: "LOW"}, {provider: "anthropic", budget: 1}, null, "gemini",
    {provider: ["gemini"]}, {provider: "__proto__"}
  ]) assert.throws(() => resolveModelSelection(catalog, selection), /model|provider|effort|thinking_level/iu,
    JSON.stringify(selection));
});

test("catalog validation refuses malformed or unsafe entries", () => {
  const bad = [
    c => { c.schema = "v2"; },
    c => { c.providers.openai = {...c.providers.gemini}; },
    c => { c.providers.anthropic.endpoint_host = "evil.example"; },
    c => { c.providers.anthropic.credential_env = "GEMINI_API_KEY"; },
    c => { c.models[1].id = "gpt-5"; },
    c => { c.models[1].id = c.models[2].id; },
    c => { c.models[1].provider = "gemini"; },
    c => { c.models[1].reasoning.values = ["low", "turbo"]; },
    c => { c.models[1].reasoning.default = "max"; },
    c => { c.models[1].reasoning.parameter = "thinking_level"; },
    c => { c.models[1].max_output_tokens = 8192; },
    c => { c.models[1].context_window_tokens = -1; },
    c => { c.models[1].status = "trusted"; },
    c => { c.models[1].extra = true; },
    c => { c.models[1].display_name = "x\ny"; },
    c => { c.models[1].verification.date = "yesterday"; },
    c => { c.default = {provider: "anthropic", model: "gemini-3.8-flash"}; },
    c => { c.default = {provider: "gemini", model: "gemini-9"}; },
    c => { c.models = []; }
  ];
  assert.doesNotThrow(() => validateModelCatalog(raw()));
  for (const [i, change] of bad.entries())
    assert.throws(() => validateModelCatalog(withChange(change)), /Invalid model catalog/u, `case ${i}`);
  assert.throws(() => validateModelCatalog("{"), /Invalid model catalog/u);
});

test("a compatible model is added by configuration only", () => {
  const catalog = validateModelCatalog(withChange(c => c.models.push({...c.models[1],
    id: "claude-fable-5-2", display_name: "Claude Fable 5.2"})));
  const config = resolveModelSelection(catalog, {provider: "anthropic", model: "claude-fable-5-2"});
  assert.equal(config.model, "claude-fable-5-2");
  assert.notEqual(config.catalog_sha256, trustedModelCatalog().sha256);
});

test("public view exposes availability, never credential values", () => {
  const view = publicModelCatalog(trustedModelCatalog(), {GEMINI_API_KEY: "AIza-secret", ANTHROPIC_API_KEY: " "});
  assert.deepEqual(view.providers.map(p => [p.id, p.available]), [["gemini", true], ["anthropic", false]]);
  assert.doesNotMatch(JSON.stringify(view), /secret/u);
});
