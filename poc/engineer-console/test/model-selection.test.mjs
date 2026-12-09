/**
 * Per-session provider and model selection: validated against the trusted
 * catalog before Planning, fixed for the session, independent of the
 * delegation mechanism, and failing clearly (no fallback) when the provider's
 * key is missing. Offline: the provider check is a stand-in, Gitea is fake.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {mkdtempSync, readFileSync, rmSync} from "node:fs";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {sessionModelConfig, isLiveMode} from "../src/sessions.mjs";
import {trustedModelCatalog} from "../../packages/plan-contracts/src/model-catalog.mjs";

const request = {id: "00000000-0000-4000-8000-000000000001", requirement: "Add a filter to the list view.",
  repository: {owner: "acme", name: "app"}, base_sha: "a".repeat(40)};
const ready = {engineer: {ok: true}, verifierInstance: {}, credentials: {},
  capagent: {ok: true, revision: "b".repeat(40), credentials: {}}};

async function sessions(preflights) {
  const {EngineerSessions} = await import("../src/sessions.mjs");
  const stateDir = mkdtempSync(join(tmpdir(), "model-"));
  const gitea = {repositoryDetail: async () => { throw Error("offline test"); }};
  const s = new EngineerSessions({config: {stateDir, configDir: stateDir}, core: ready, gitea, store: {}, opa: {},
    modelPreflight: async config => { preflights.push(config); return {model: config.model}; }});
  return {s, stateDir};
}
function withEnv(env, fn) {
  const saved = {...process.env};
  for (const k of ["GEMINI_API_KEY", "ANTHROPIC_API_KEY", "GEMINI_MODEL"]) delete process.env[k];
  Object.assign(process.env, env);
  return Promise.resolve().then(fn).finally(() => { process.env = saved; });
}

test("model configuration: Gemini default, explicit Claude, legacy gemini mode, no fallback", () => {
  const env = {GEMINI_API_KEY: "g", ANTHROPIC_API_KEY: "a"};
  assert.equal(sessionModelConfig({mode: "live", env}).model, "gemini-3.8-flash");
  assert.equal(sessionModelConfig({mode: "gemini", env}).model, "gemini-3.8-flash");
  assert.equal(sessionModelConfig({mode: "gemini", env, modelSelection: {provider: "anthropic"}}).provider, "gemini",
    "the legacy mode is Gemini only");
  const claude = sessionModelConfig({mode: "live", env, modelSelection: {provider: "anthropic",
    model: "claude-opus-5-5", reasoning: "high"}});
  assert.deepEqual([claude.provider, claude.model, claude.reasoning.value], ["anthropic", "claude-opus-5-5", "high"]);
  assert.throws(() => sessionModelConfig({mode: "gemini", env: {...env, GEMINI_MODEL: "gemini-9"}}), /Unknown model/u);
  // Missing key of the chosen provider: refused before Planning; never switched to the other provider.
  assert.throws(() => sessionModelConfig({mode: "live", env: {GEMINI_API_KEY: "g"},
    modelSelection: {provider: "anthropic"}}), /ANTHROPIC_API_KEY is not set/u);
  assert.throws(() => sessionModelConfig({mode: "live", env: {ANTHROPIC_API_KEY: "a"}}), /GEMINI_API_KEY is not set/u);
  assert.ok(isLiveMode("live") && isLiveMode("gemini") && !isLiveMode("scripted"));
  assert.equal(claude.catalog_sha256, trustedModelCatalog().sha256);
});

test("Gemini-only installation keeps working without an Anthropic key", () => withEnv({GEMINI_API_KEY: "g"}, async () => {
  const preflights = [];
  const {s, stateDir} = await sessions(preflights);
  try {
    const session = s.start({request, mode: "gemini", geminiConsent: true, username: "u", userRecord: {}});
    assert.equal(session.mode, "live");
    assert.deepEqual([session.model_config.provider, session.model_config.model,
      session.model_config.reasoning.value], ["gemini", "gemini-3.8-flash", "LOW"]);
    assert.throws(() => s.start({request, mode: "live", costConsent: true, username: "u", userRecord: {},
      modelSelection: {provider: "anthropic"}}), /ANTHROPIC_API_KEY is not set/u);
  } finally { await new Promise(r => setTimeout(r, 80)); rmSync(stateDir, {recursive: true, force: true}); }
}));

test("selection is persisted before Planning, fixed, and independent of the framework", () =>
  withEnv({GEMINI_API_KEY: "g", ANTHROPIC_API_KEY: "a"}, async () => {
    const preflights = [];
    const {s, stateDir} = await sessions(preflights);
    try {
      const combos = [["delemas", "gemini"], ["delemas", "anthropic"], ["capagent", "gemini"], ["capagent", "anthropic"]];
      for (const [mechanism, provider] of combos) {
        const session = s.start({request, mode: "live", costConsent: true, username: "u", userRecord: {},
          delegationMechanism: mechanism, modelSelection: {provider}});
        assert.equal(session.delegation_mechanism, mechanism);
        assert.equal(session.model_config.provider, provider);
        const stored = JSON.parse(readFileSync(join(stateDir, "sessions", session.id, "session.json"), "utf8"));
        assert.deepEqual(stored.model_config, JSON.parse(JSON.stringify(session.model_config)));
        assert.ok(Object.isFrozen(session.model_config) && Object.isFrozen(session.model_config.roles.backend));
      }
      await new Promise(resolve => setTimeout(resolve, 50));
      // The provider check ran with the bound configuration, before the (failing) Gitea read.
      assert.deepEqual(preflights.map(c => c.provider), ["gemini", "anthropic", "gemini", "anthropic"]);
    } finally { await new Promise(r => setTimeout(r, 80)); rmSync(stateDir, {recursive: true, force: true}); }
  }));

test("start refuses unknown selections, missing consent and models for scripted sessions", () =>
  withEnv({GEMINI_API_KEY: "g", ANTHROPIC_API_KEY: "a"}, async () => {
    const {s, stateDir} = await sessions([]);
    try {
      const start = extra => () => s.start({request, username: "u", userRecord: {}, ...extra});
      assert.throws(start({mode: "live", costConsent: true, modelSelection: {provider: "openai"}}), /Unknown model provider/u);
      assert.throws(start({mode: "live", costConsent: true, modelSelection: {provider: "anthropic",
        model: "claude-sonnet-5-5", reasoning: "max"}}), /Unsupported effort/u);
      assert.throws(start({mode: "live", costConsent: true, modelSelection: {provider: "anthropic", budget: "9"}}),
        /Invalid model selection/u);
      assert.throws(start({mode: "live", modelSelection: {provider: "anthropic"}}), /consent to its costs/u);
      assert.throws(start({mode: "scripted", modelSelection: {provider: "anthropic"}}), /does not use a model/u);
      assert.throws(start({mode: "claude"}), /Invalid Planning mode/u);
    } finally { await new Promise(r => setTimeout(r, 80)); rmSync(stateDir, {recursive: true, force: true}); }
  }));
