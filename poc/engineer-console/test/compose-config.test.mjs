/**
 * Deployment configuration contract: every DELEMAS_* option that the
 * trusted processes read from their environment reaches the `app` service
 * of the Docker deployment with its documented default (compose.yaml), or,
 * for the scripted-only validation options, through the opt-in override
 * deploy/compose.scripted.yaml. Variables set internally by the trusted core
 * for its own child processes are not owner configuration.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync, readdirSync, statSync} from "node:fs";
import {join, dirname} from "node:path";
import {fileURLToPath} from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "../../..");

/** Environment entries of the `app` service: name -> value expression. */
function appEnvironment(file) {
  const lines = readFileSync(join(root, file), "utf8").split("\n");
  const out = new Map();
  let inApp = false, inEnv = false;
  for (const line of lines) {
    if (/^ {2}[a-z][a-z0-9-]*:\s*$/u.test(line)) { inApp = line.trim() === "app:"; inEnv = false; continue; }
    if (!inApp) continue;
    if (/^ {4}environment:\s*$/u.test(line)) { inEnv = true; continue; }
    if (/^ {4}[a-z_]+:/u.test(line)) { inEnv = false; continue; }
    const m = inEnv && line.match(/^ {6}(DELEMAS_[A-Z0-9_]+):\s*(.*)$/u);
    if (m) out.set(m[1], m[2].replace(/^"|"$/gu, ""));
  }
  return out;
}

/** DELEMAS_* names read by non-test sources of the trusted processes. */
function optionsReadBySources() {
  const names = new Set();
  const walk = dir => {
    for (const entry of readdirSync(dir)) {
      if (entry === "node_modules" || entry === "test" || entry === "public") continue;
      const path = join(dir, entry);
      if (statSync(path).isDirectory()) { walk(path); continue; }
      if (!/\.(mjs|ts|js)$/u.test(entry)) continue;
      const text = readFileSync(path, "utf8");
      for (const m of text.matchAll(/projectEnv\("([A-Z0-9_]+)"\)/gu)) names.add("DELEMAS_" + m[1]);
      for (const m of text.matchAll(/process\.env\.(DELEMAS_[A-Z0-9_]+)/gu)) names.add(m[1]);
    }
  };
  for (const dir of ["poc/engineer-console/src", "poc/apps", "poc/packages", "poc/mcp-shared/src"])
    walk(join(root, dir));
  return names;
}

// Set by the trusted core for its own child processes, never by the owner.
const INTERNAL = new Set(["DELEMAS_GATEWAY_ARCHITECTURE", "DELEMAS_WALLET_SOCKET"]);
const isInternal = name => INTERNAL.has(name) || name.startsWith("DELEMAS_WALLET_SOCKET_");
// Scripted (no-AI) sessions and their validation options: opt-in override only.
const SCRIPTED = new Set(["DELEMAS_FREE_MODES", "DELEMAS_SCRIPTED_PLANNER_READS",
  "DELEMAS_SCRIPTED_PLAN_FILES", "DELEMAS_SCRIPTED_WRITE_PROBE", "DELEMAS_SCRIPTED_WRITE_ORDER",
  "DELEMAS_SCRIPTED_CHOICE_PROBE", "DELEMAS_SCRIPTED_REVOCATION_PROBE", "DELEMAS_SCRIPTED_NO_CHANGE_PROBE",
  "DELEMAS_SCRIPTED_PROVIDER", "DELEMAS_SCRIPTED_MODEL",
  // Campaign 2 workloads and live probes (experimental branch).
  "DELEMAS_SCRIPTED_SCOPE", "DELEMAS_SCRIPTED_TEST_FAILURE", "DELEMAS_SCRIPTED_GATEWAY_PROBE"]);

test("every owner option read by the trusted processes reaches the app service", () => {
  const base = appEnvironment("compose.yaml"), scripted = appEnvironment("deploy/compose.scripted.yaml");
  const missing = [...optionsReadBySources()].filter(name => !isInternal(name) &&
    !(SCRIPTED.has(name) ? scripted.has(name) : base.has(name)));
  assert.deepEqual(missing, []);
  // Scripted options never enter the default deployment.
  for (const name of SCRIPTED) assert.equal(base.has(name), false, name);
});

test("documented defaults of the operational switches are preserved", () => {
  const env = appEnvironment("compose.yaml");
  assert.deepEqual(Object.fromEntries([
    "DELEMAS_BATCH_READS", "DELEMAS_BATCH_WRITES", "DELEMAS_DID_RESOLVER", "DELEMAS_MCP_LIFECYCLE",
    "DELEMAS_EVM_RECEIPT_POLL_MS", "DELEMAS_VERIFIER_CONNECTIONS", "DELEMAS_MEMBERSHIP_VERIFICATION", "DELEMAS_A2A_POLL_INITIAL_MS", "DELEMAS_A2A_POLL_MAX_MS",
    "DELEMAS_AUTH_TIMING", "DELEMAS_EXPERIMENT_TIMING", "DELEMAS_SECRET_PROBE", "DELEMAS_CAPAGENT_REQUESTS"
  ].map(name => [name, env.get(name)])), {
    DELEMAS_BATCH_READS: "${DELEMAS_BATCH_READS:-${DELEGATION_BATCH_READS:-1}}",
    DELEMAS_BATCH_WRITES: "${DELEMAS_BATCH_WRITES:-${DELEGATION_BATCH_WRITES:-1}}",
    DELEMAS_DID_RESOLVER: "${DELEMAS_DID_RESOLVER:-persistent}",
    DELEMAS_MCP_LIFECYCLE: "${DELEMAS_MCP_LIFECYCLE:-per-operation}",
    DELEMAS_EVM_RECEIPT_POLL_MS: "${DELEMAS_EVM_RECEIPT_POLL_MS:-250}",
    DELEMAS_VERIFIER_CONNECTIONS: "${DELEMAS_VERIFIER_CONNECTIONS:-reuse}",
    DELEMAS_MEMBERSHIP_VERIFICATION: "${DELEMAS_MEMBERSHIP_VERIFICATION:-randomized-batch}",
    DELEMAS_A2A_POLL_INITIAL_MS: "${DELEMAS_A2A_POLL_INITIAL_MS:-}",
    DELEMAS_A2A_POLL_MAX_MS: "${DELEMAS_A2A_POLL_MAX_MS:-}",
    DELEMAS_AUTH_TIMING: "${DELEMAS_AUTH_TIMING:-0}",
    DELEMAS_EXPERIMENT_TIMING: "${DELEMAS_EXPERIMENT_TIMING:-0}",
    DELEMAS_SECRET_PROBE: "${DELEMAS_SECRET_PROBE:-0}",
    DELEMAS_CAPAGENT_REQUESTS: "${DELEMAS_CAPAGENT_REQUESTS:-per-permission}"
  });
  assert.equal(appEnvironment("deploy/compose.scripted.yaml").get("DELEMAS_FREE_MODES"), "1");
});

test("the scripted Planner issues one composite read only when asked", async () => {
  const {ScriptedPlannerModel} = await import("../src/scripted-planner-model.mjs");
  const files = ["src/users.ts", "src/accounts.ts", "src/admin.ts", "README.md"];
  const first = async model => {
    for await (const r of model.generateContentAsync({contents: []})) return r.content.parts[0].functionCall;
  };
  const single = await first(new ScriptedPlannerModel({snapshotFiles: files,
    requirement: "Suspend a user account from the admin page"}));
  assert.equal(single.name, "read_file");
  const composite = await first(new ScriptedPlannerModel({snapshotFiles: files,
    requirement: "Suspend a user account from the admin page", readMode: "composite"}));
  assert.equal(composite.name, "read_files");
  assert.equal(composite.args.branch, "main");
  assert.ok(composite.args.paths.length >= 2 && composite.args.paths.length <= 12);
  assert.ok(composite.args.paths.every(p => files.includes(p)));
  // Fewer than two candidate files: the Planner's single read is kept.
  const one = await first(new ScriptedPlannerModel({snapshotFiles: ["src/users.ts"],
    requirement: "Suspend a user", readMode: "composite"}));
  assert.equal(one.name, "read_file");
  assert.throws(() => new ScriptedPlannerModel({snapshotFiles: files, requirement: "x", readMode: "bogus"}));
});

test("the deployment defaults to the validated Gemini model", async () => {
  const {VALIDATED_GEMINI_MODEL} = await import("../../packages/plan-contracts/src/gemini-model.mjs");
  const compose = readFileSync(join(root, "compose.yaml"), "utf8");
  assert.match(compose, new RegExp(`GEMINI_MODEL: \\$\\{GEMINI_MODEL:-${VALIDATED_GEMINI_MODEL.replaceAll(".", "\\.")}\\}`, "u"));
  const example = readFileSync(join(root, ".env.example"), "utf8");
  assert.match(example, new RegExp(`^GEMINI_MODEL=${VALIDATED_GEMINI_MODEL.replaceAll(".", "\\.")}$`, "mu"));
});

test("provider keys reach only the app service, at run time, never as build arguments", () => {
  const compose = readFileSync(join(root, "compose.yaml"), "utf8");
  for (const key of ["GEMINI_API_KEY", "ANTHROPIC_API_KEY"]) {
    const lines = compose.split("\n").filter(line => line.includes(key) && !line.trim().startsWith("#"));
    assert.deepEqual(lines.map(l => l.trim()), [`${key}: \${${key}:-}`], key);
  }
  // Declared once, after the "app" service starts (the only service that receives them).
  for (const key of ["GEMINI_API_KEY", "ANTHROPIC_API_KEY"])
    assert.ok(compose.indexOf(key) > compose.indexOf("\n  app:") && compose.indexOf(key) < compose.indexOf("\n  runner:"), key);
  assert.doesNotMatch(compose, /args:[\s\S]{0,400}(GEMINI|ANTHROPIC)_API_KEY/u);
  const dockerfile = readFileSync(join(root, "deploy", "Dockerfile"), "utf8");
  assert.doesNotMatch(dockerfile, /GEMINI_API_KEY|ANTHROPIC_API_KEY/u);
  const example = readFileSync(join(root, ".env.example"), "utf8");
  assert.match(example, /^ANTHROPIC_API_KEY=$/mu);
  assert.match(example, /^GEMINI_API_KEY=$/mu);
});
