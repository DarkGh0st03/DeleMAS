/**
 * Trusted catalog of the language models a session may use.
 *
 * Classification: COMMON INFRASTRUCTURE. The catalog is trusted operator
 * configuration: the default file next to this package, or the file named by
 * DELEMAS_MODEL_CATALOG, read once per process. A model, an MCP tool argument
 * or an A2A message can never add a model, select one, change its settings
 * or raise a budget: the Engineer chooses provider, model and reasoning
 * setting before Planning, the console validates the choice here and binds it
 * to the session for its whole life. There is no fallback to another provider
 * or model.
 *
 * Adding a compatible model of a supported provider is a catalog change only.
 */
import {createHash} from "node:crypto";
import {readFileSync} from "node:fs";

export const MODEL_CATALOG_SCHEMA = "delemas-model-catalog/v1";
export const DEFAULT_MODEL_CATALOG_PATH =
  new URL("../config/model-catalog.json", import.meta.url);

/** Providers with an adapter in this code base, and their reasoning control. */
export const SUPPORTED_PROVIDERS = Object.freeze({
  gemini: Object.freeze({
    adapter: "adk-gemini", credential_env: "GEMINI_API_KEY",
    endpoint_host: "generativelanguage.googleapis.com",
    id: /^gemini-[a-z0-9][a-z0-9.-]{0,62}$/u,
    reasoning_parameter: "thinking_level", reasoning_values: ["LOW", "MEDIUM", "HIGH"]
  }),
  anthropic: Object.freeze({
    adapter: "anthropic-messages", credential_env: "ANTHROPIC_API_KEY",
    endpoint_host: "api.anthropic.com",
    id: /^claude-[a-z0-9][a-z0-9-]{0,62}$/u,
    reasoning_parameter: "effort", reasoning_values: ["low", "medium", "high", "xhigh", "max"]
  })
});

/**
 * Output cap (max_output_tokens) per role, set by trusted code and identical
 * for every provider. Unchanged from the validated Gemini settings.
 */
export const ROLE_MAX_OUTPUT_TOKENS = Object.freeze({
  planning: 12288,
  "adaptive-execution": 12000,
  backend: 20480, frontend: 20480, test: 20480, docs: 20480, data: 20480, devops: 20480
});
const LARGEST_ROLE_OUTPUT = Math.max(...Object.values(ROLE_MAX_OUTPUT_TOKENS));

const STATUSES = ["validated", "offline-validated"];
const fail = reason => { throw Error("Invalid model catalog: " + reason); };
const isObject = v => v !== null && typeof v === "object" && !Array.isArray(v);
const exactKeys = (obj, keys, where) => {
  if (!isObject(obj)) fail(where + " must be an object");
  const actual = Object.keys(obj).sort().join(",");
  if (actual !== [...keys].sort().join(",")) fail(`${where} must have exactly: ${keys.join(", ")}`);
};
const text = (v, where, max = 300) => {
  if (typeof v !== "string" || !v.trim() || v.length > max || /[\u0000-\u001f\u007f]/u.test(v))
    fail(where + " must be a short single-line text");
  return v;
};
const limit = (v, where) => {
  if (v !== null && !(Number.isSafeInteger(v) && v > 0 && v <= 10_000_000))
    fail(where + " must be a positive integer or null");
  return v;
};
function deepFreeze(value) {
  if (value && typeof value === "object") {
    for (const v of Object.values(value)) deepFreeze(v);
    Object.freeze(value);
  }
  return value;
}

/** Strict validation; returns a deep-frozen catalog with its SHA-256. */
export function validateModelCatalog(raw) {
  const source = typeof raw === "string" ? raw : JSON.stringify(raw);
  let catalog;
  try { catalog = JSON.parse(source); } catch { fail("not JSON"); }
  exactKeys(catalog, ["schema", "default", "providers", "models"], "catalog");
  if (catalog.schema !== MODEL_CATALOG_SCHEMA) fail("unknown schema");
  if (!isObject(catalog.providers) || !Object.keys(catalog.providers).length) fail("no providers");
  for (const [name, provider] of Object.entries(catalog.providers)) {
    const supported = SUPPORTED_PROVIDERS[name];
    if (!supported) fail(`provider "${name}" has no adapter`);
    exactKeys(provider, ["display_name", "credential_env", "endpoint_host", "adapter"], `provider ${name}`);
    text(provider.display_name, `provider ${name} display_name`, 60);
    for (const key of ["credential_env", "endpoint_host", "adapter"])
      if (provider[key] !== supported[key]) fail(`provider ${name} ${key} must be ${supported[key]}`);
  }
  if (!Array.isArray(catalog.models) || !catalog.models.length || catalog.models.length > 64) fail("models");
  const ids = new Set();
  for (const [i, model] of catalog.models.entries()) {
    const where = `model ${i}`;
    exactKeys(model, ["provider", "id", "display_name", "status", "context_window_tokens",
      "max_output_tokens", "generation_parameters", "reasoning", "usage_reporting", "verification"], where);
    const supported = SUPPORTED_PROVIDERS[model.provider];
    if (!supported || !catalog.providers[model.provider]) fail(where + " has an unknown provider");
    if (typeof model.id !== "string" || !supported.id.test(model.id)) fail(where + " has an invalid API id");
    if (ids.has(model.id)) fail(`duplicate model id ${model.id}`);
    ids.add(model.id);
    text(model.display_name, where + " display_name", 60);
    if (!STATUSES.includes(model.status)) fail(where + " status");
    limit(model.context_window_tokens, where + " context_window_tokens");
    limit(model.max_output_tokens, where + " max_output_tokens");
    if (model.max_output_tokens !== null && model.max_output_tokens < LARGEST_ROLE_OUTPUT)
      fail(`${where} max_output_tokens is below the largest role cap (${LARGEST_ROLE_OUTPUT})`);
    const params = ["max_output_tokens", supported.reasoning_parameter];
    if (!Array.isArray(model.generation_parameters) ||
        model.generation_parameters.join(",") !== params.join(","))
      fail(`${where} generation_parameters must be ${params.join(", ")}`);
    exactKeys(model.reasoning, ["parameter", "values", "default"], where + " reasoning");
    if (model.reasoning.parameter !== supported.reasoning_parameter) fail(where + " reasoning parameter");
    const values = model.reasoning.values;
    if (!Array.isArray(values) || !values.length || new Set(values).size !== values.length ||
        values.some(v => !supported.reasoning_values.includes(v)))
      fail(where + " reasoning values");
    if (!values.includes(model.reasoning.default)) fail(where + " reasoning default");
    exactKeys(model.usage_reporting, ["input", "output", "thinking", "cached"], where + " usage_reporting");
    for (const [k, v] of Object.entries(model.usage_reporting)) text(v, `${where} usage_reporting.${k}`);
    exactKeys(model.verification, ["source", "date"], where + " verification");
    text(model.verification.source, where + " verification source");
    if (!/^\d{4}-\d{2}-\d{2}$/u.test(model.verification.date)) fail(where + " verification date");
  }
  exactKeys(catalog.default, ["provider", "model"], "default");
  const defaultModel = catalog.models.find(m => m.id === catalog.default.model);
  if (!defaultModel || defaultModel.provider !== catalog.default.provider) fail("default model is not in the catalog");
  const sha256 = createHash("sha256").update(JSON.stringify(catalog)).digest("hex");
  return deepFreeze({...catalog, sha256});
}

let loaded;
/** The process-wide trusted catalog, loaded once (operator override via env). */
export function trustedModelCatalog({env = process.env, read = readFileSync} = {}) {
  if (loaded) return loaded;
  const path = env.DELEMAS_MODEL_CATALOG ? env.DELEMAS_MODEL_CATALOG : DEFAULT_MODEL_CATALOG_PATH;
  loaded = validateModelCatalog(read(path, "utf8"));
  return loaded;
}

/** Catalog entry of an exact API id, or null. */
export function catalogModel(catalog, id) {
  return catalog.models.find(m => m.id === id) ?? null;
}

/** True when the model id is a catalog model (any provider). */
export function isCatalogModel(id, catalog = trustedModelCatalog()) {
  return typeof id === "string" && catalogModel(catalog, id) !== null;
}

/**
 * Validate an Engineer's selection and return the session's effective model
 * configuration. Missing fields take the catalog defaults (provider default
 * model, model default reasoning); unknown or mismatched values are refused.
 * Never substitutes another provider or model.
 */
export function resolveModelSelection(catalog, selection = {}) {
  if (!isObject(selection)) throw Error("Invalid model selection");
  const unknown = Object.keys(selection).filter(k => !["provider", "model", "reasoning"].includes(k));
  if (unknown.length) throw Error("Invalid model selection");
  const provider = selection.provider ?? catalog.default.provider;
  if (typeof provider !== "string" || !Object.hasOwn(catalog.providers, provider))
    throw Error("Unknown model provider");
  const id = selection.model ?? (provider === catalog.default.provider ? catalog.default.model
    : catalog.models.find(m => m.provider === provider)?.id);
  const model = typeof id === "string" ? catalogModel(catalog, id) : null;
  if (!model || model.provider !== provider) throw Error("Unknown model for this provider");
  const reasoning = selection.reasoning ?? model.reasoning.default;
  if (!model.reasoning.values.includes(reasoning))
    throw Error(`Unsupported ${model.reasoning.parameter} for ${model.id}`);
  const providerInfo = catalog.providers[provider];
  return Object.freeze({
    provider, provider_display_name: providerInfo.display_name,
    model: model.id, model_display_name: model.display_name, model_status: model.status,
    reasoning: Object.freeze({parameter: model.reasoning.parameter, value: reasoning}),
    credential_env: providerInfo.credential_env,
    max_output_tokens: model.max_output_tokens,
    catalog_sha256: catalog.sha256,
    roles: Object.freeze(Object.fromEntries(Object.entries(ROLE_MAX_OUTPUT_TOKENS).map(([role, cap]) =>
      [role, Object.freeze({max_output_tokens: cap, [model.reasoning.parameter]: reasoning})])))
  });
}

/** Public catalog view for the console: no credentials, availability only. */
export function publicModelCatalog(catalog, env = process.env) {
  return {
    default: catalog.default,
    providers: Object.entries(catalog.providers).map(([id, p]) => ({
      id, display_name: p.display_name, credential_env: p.credential_env,
      available: Boolean(env[p.credential_env]?.trim())
    })),
    models: catalog.models.map(m => ({
      provider: m.provider, id: m.id, display_name: m.display_name, status: m.status,
      context_window_tokens: m.context_window_tokens, max_output_tokens: m.max_output_tokens,
      reasoning: m.reasoning, usage_reporting: m.usage_reporting
    }))
  };
}
