/**
 * Versioned experimental session manifest (delemas-experiment-manifest/v1).
 *
 * Records the EFFECTIVE configuration of one session: what the trusted
 * components actually used, read from the session's bound configuration and
 * the trusted constants, not what was requested. Measurement metadata only:
 * nothing here is read back by an authorization, approval, budget or model
 * decision, and the Engineer's experiment labels can never change the
 * approved authority.
 *
 * Never recorded: provider keys, capability or credential material, private
 * keys, passwords, tokens, prompts or repository source content. The
 * requirement is identified by its id and SHA-256, not copied.
 */
import {createHash} from "node:crypto";
import {readFileSync, readdirSync, statSync, existsSync} from "node:fs";
import {cpus, totalmem, platform, release, arch} from "node:os";
import {dirname, join, relative} from "node:path";
import {fileURLToPath} from "node:url";
import {GROUPED_ENCODING} from "../../../packages/capagent-mechanism/src/encoding.mjs";

export const MANIFEST_SCHEMA = "delemas-experiment-manifest/v1";
export const RUN_CLASSES = Object.freeze(["unspecified", "warm-up", "pilot", "validation", "final"]);
const POC = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const ROOT = join(POC, "..");

const sha256 = text => createHash("sha256").update(text).digest("hex");
/** Canonical JSON (sorted keys) for digests. */
export function canonicalJson(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalJson).join(",") + "]";
  return "{" + Object.keys(value).sort().filter(k => value[k] !== undefined)
    .map(k => JSON.stringify(k) + ":" + canonicalJson(value[k])).join(",") + "}";
}
export const digestOf = value => sha256(canonicalJson(value));

const LABEL = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$/u;
/**
 * Engineer-supplied experiment labels (all optional). Strictly validated,
 * stored as metadata, never used by a trusted decision. A session is never
 * classified as a final observation unless the Engineer says so.
 */
export function validateExperimentLabels(raw) {
  if (raw === undefined || raw === null) return Object.freeze({run_class: "unspecified"});
  if (typeof raw !== "object" || Array.isArray(raw)) throw Error("Invalid experiment labels");
  const allowed = ["campaign_id", "repetition", "run_class", "requirement_id", "acceptance_spec", "expected_outcome", "note"];
  if (Object.keys(raw).some(k => !allowed.includes(k))) throw Error("Invalid experiment labels");
  const out = {run_class: raw.run_class ?? "unspecified"};
  if (!RUN_CLASSES.includes(out.run_class)) throw Error("Invalid experiment run class");
  for (const k of ["campaign_id", "requirement_id", "acceptance_spec"])
    if (raw[k] !== undefined) {
      if (typeof raw[k] !== "string" || !LABEL.test(raw[k])) throw Error(`Invalid experiment ${k}`);
      out[k] = raw[k];
    }
  if (raw.repetition !== undefined) {
    if (!Number.isSafeInteger(raw.repetition) || raw.repetition < 0 || raw.repetition > 100000)
      throw Error("Invalid experiment repetition");
    out.repetition = raw.repetition;
  }
  if (raw.expected_outcome !== undefined) {
    if (!["success", "negative"].includes(raw.expected_outcome)) throw Error("Invalid experiment expected outcome");
    out.expected_outcome = raw.expected_outcome;
  }
  if (raw.note !== undefined) {
    if (typeof raw.note !== "string" || raw.note.length > 200 || /[\u0000-\u001f]/u.test(raw.note))
      throw Error("Invalid experiment note");
    out.note = raw.note;
  }
  return Object.freeze(out);
}

function packageVersion(name) {
  try { return JSON.parse(readFileSync(join(POC, "node_modules", name, "package.json"), "utf8")).version ?? null; }
  catch { return null; }
}
function readText(path) { try { return readFileSync(path, "utf8").trim(); } catch { return null; } }

/**
 * Digest of the implementation actually running: SHA-256 over the sorted
 * relative paths and contents of the application sources (no node_modules,
 * no tests), the lockfile, the trusted configuration files and the native
 * build records. Reproducible from a checkout with the same procedure.
 */
export function implementationDigest(root = POC) {
  const dirs = ["apps", "packages", "engineer-console/src", "engineer-console/public", "mcp-shared/src"];
  const files = [];
  const walk = dir => {
    let entries; try { entries = readdirSync(dir, {withFileTypes: true}); } catch { return; }
    for (const e of entries) {
      if (e.name === "node_modules" || e.name === "test" || e.name === "bench" || e.name.startsWith(".")) continue;
      const p = join(dir, e.name);
      if (e.isDirectory()) walk(p);
      else if (e.isFile() && /\.(mjs|js|ts|json|rego|css|html)$/u.test(e.name)) files.push(p);
    }
  };
  for (const d of dirs) walk(join(root, d));
  for (const f of ["package-lock.json", "packages/capagent-mechanism/native/BUILD_INFO"])
    if (existsSync(join(root, f))) files.push(join(root, f));
  files.sort();
  const hash = createHash("sha256");
  for (const f of files) { hash.update(relative(root, f) + "\0"); hash.update(readFileSync(f)); hash.update("\0"); }
  return {algorithm: "sha256 over sorted (relative path, content) of application sources, lockfile and native build info",
    sha256: hash.digest("hex"), files: files.length};
}

let runtimeCache;
/** Process-wide runtime facts (computed once). */
export function runtimeFacts() {
  if (runtimeCache) return runtimeCache;
  const cpuList = cpus();
  runtimeCache = Object.freeze({
    // Build-time record of the image (deploy/Dockerfile); "unrecorded" when the build did not set it.
    implementation_commit: readText(join(ROOT, "BUILD_COMMIT")) ?? null,
    implementation_digest: implementationDigest(),
    node_version: process.version,
    platform: platform(), os_release: release(), arch: arch(),
    cpu_model: cpuList[0]?.model ?? null, cpu_count: cpuList.length || null,
    total_memory_bytes: totalmem(),
    container_hostname_recorded: false,
    packages: {
      "@google/adk": packageVersion("@google/adk"), "@google/genai": packageVersion("@google/genai"),
      "@anthropic-ai/sdk": packageVersion("@anthropic-ai/sdk"), "@a2a-js/sdk": packageVersion("@a2a-js/sdk"),
      "@modelcontextprotocol/sdk": packageVersion("@modelcontextprotocol/sdk")
    },
    capagent_build_info: readText(join(POC, "packages/capagent-mechanism/native/BUILD_INFO"))
      ?.split("\n").filter(l => /^[a-z_]+=/iu.test(l) && !/key|token|secret/iu.test(l)).slice(0, 12) ?? null
  });
  return runtimeCache;
}

const env = (name, e) => e[name] === undefined || e[name] === "" ? null : e[name];

/** Optimisation and instrumentation switches actually in effect. */
export function effectiveSwitches(e = process.env) {
  return {
    optimizations: {
      batch_writes: (e.DELEMAS_BATCH_WRITES ?? e.DELEGATION_BATCH_WRITES ?? "1") !== "0",
      batch_reads: (e.DELEMAS_BATCH_READS ?? e.DELEGATION_BATCH_READS ?? "1") !== "0",
      // Defaults follow trusted-core.mjs and compose.yaml (14/12/2026: persistent,
      // reuse, 250 ms in the local stack). Exports made before record their own values.
      did_resolver: env("DELEMAS_DID_RESOLVER", e) ?? "persistent",
      verifier_connections: env("DELEMAS_VERIFIER_CONNECTIONS", e) ?? "reuse",
      // experiment/randomized-batch-verification only
      membership_verification: env("DELEMAS_MEMBERSHIP_VERIFICATION", e) ?? "randomized-batch",
      mcp_lifecycle: env("DELEMAS_MCP_LIFECYCLE", e) ?? "per-operation",
      evm_receipt_poll_ms: env("DELEMAS_EVM_RECEIPT_POLL_MS", e),
      a2a_poll_initial_ms: env("DELEMAS_A2A_POLL_INITIAL_MS", e),
      a2a_poll_max_ms: env("DELEMAS_A2A_POLL_MAX_MS", e),
      // CapAgent adapter request granularity (installation-wide trusted setting;
      // the session's own value is mechanism.variant).
      capagent_requests: env("DELEMAS_CAPAGENT_REQUESTS", e) ?? "grouped"
    },
    instrumentation: {
      experiment_timing: e.DELEMAS_EXPERIMENT_TIMING === "1",
      auth_timing: e.DELEMAS_AUTH_TIMING === "1",
      secret_probe: e.DELEMAS_SECRET_PROBE === "1"
    },
    scripted_overrides: Object.fromEntries(Object.entries(e)
      .filter(([k, v]) => /^DELEMAS_SCRIPTED_[A-Z_]+$/u.test(k) && v !== "" && v !== undefined)
      .map(([k, v]) => [k, String(v).slice(0, 80)]))
  };
}

/**
 * Manifest at session creation. `limits` are the trusted budget constants;
 * `mode` the session mode; `labels` the validated experiment labels.
 */
export function buildManifest({session, request, labels, limits, envVars = process.env, now = new Date()}) {
  const runtime = runtimeFacts();
  const switches = effectiveSwitches(envVars);
  const mc = session.model_config ?? null;
  const responses = session.mode === "scripted"
    ? (session.scripted_provider ? "scripted-through-provider-adapter" : "scripted") : "real";
  return {
    schema: MANIFEST_SCHEMA,
    session_id: session.id,
    experiment: labels,
    created_at: now.toISOString(),
    implementation: {commit: runtime.implementation_commit, digest: runtime.implementation_digest},
    mechanism: {id: session.delegation_mechanism,
      // null for sessions recorded before the variant field existed (14/12/2026);
      // their CapAgent sessions used one request per permission.
      variant: session.delegation_mechanism_variant ?? null,
      capagent_upstream_revision: session.delegation_mechanism_revision ?? null,
      // Declared local patches of the CapAgent library ("delemas-resource-size-v1 sha256:...;
      // delemas-pool-init-v1 sha256:..."; the second one since 22/12/2026);
      // null for sessions recorded before 21/12/2026 (unadapted library, 96-bit tokens, at most
      // 15 exact resources per capability) and for DeleMAS sessions.
      capagent_adaptation: session.delegation_mechanism_adaptation ?? null,
      // Encoding of grouped CapAgent requests. Absent in manifests recorded before
      // 22/12/2026: grouping of exact-only chains, one request per file under a directory.
      capagent_grouped_encoding: session.delegation_mechanism_variant === "capagent-grouped" ? GROUPED_ENCODING : null},
    model: mc ? {
      provider: mc.provider, model: mc.model, model_status: mc.model_status,
      reasoning: mc.reasoning, roles: mc.roles, catalog_sha256: mc.catalog_sha256,
      responses, ...(session.scripted_usage ? {usage_note: session.scripted_usage} : {})
    } : {provider: null, model: null, responses},
    repository: {owner: session.repository.owner, name: session.repository.name, base_revision: session.base_sha,
      characterization: null},
    requirement: {request_id: request.id, sha256: sha256(String(request.requirement ?? "")),
      characters: String(request.requirement ?? "").length,
      external_id: labels.requirement_id ?? null, acceptance_spec: labels.acceptance_spec ?? null},
    project_profile: null,
    optimizations: switches.optimizations,
    instrumentation: {...switches.instrumentation, collector: "in-memory owner stdout/stderr",
      native_stderr_and_runner_lines: "offline log ingestion only"},
    scripted_overrides: switches.scripted_overrides,
    limits,
    execution: null,
    components: runtime.packages,
    capagent_build_info: session.delegation_mechanism === "capagent" ? runtime.capagent_build_info : null,
    environment: {node_version: runtime.node_version, platform: runtime.platform, os_release: runtime.os_release,
      arch: runtime.arch, cpu_model: runtime.cpu_model, cpu_count: runtime.cpu_count,
      total_memory_bytes: runtime.total_memory_bytes},
    timestamps: {created_at: now.toISOString(), ended_at: null}
  };
}

/** Project profile facts (no repository content): version, digest, Runner image and phases. */
export function profileFacts(profile, digest) {
  if (!profile) return null;
  return {sha256: digest ?? null, test_sources_version: profile.test_sources?.version === 2 ? 2 : 1,
    runner_image: profile.image ?? null, phases: (profile.phases ?? []).map(p => ({name: p.name}))};
}

/** Repository characteristics available without reading file contents. */
export function snapshotCharacterization(tree, detail = {}) {
  const files = tree?.files ?? [];
  const ext = new Map();
  for (const f of files) {
    const m = /\.([A-Za-z0-9]{1,10})$/u.exec(f);
    const k = m ? m[1].toLowerCase() : "(none)";
    ext.set(k, (ext.get(k) ?? 0) + 1);
  }
  return {
    source: "Gitea recursive tree at the base revision (no file contents read)",
    tracked_files: files.length, directories: (tree?.directories ?? []).filter(d => d !== "").length,
    files_by_extension: Object.fromEntries([...ext.entries()].sort((a, b) => b[1] - a[1]).slice(0, 25)),
    repository_size_kib: Number.isSafeInteger(detail.size) ? detail.size : null,
    lines_of_code: null,
    lines_of_code_note: "not measured in-session; use deploy/analysis/repo-characterize.mjs on a checkout"
  };
}

export {sha256};
