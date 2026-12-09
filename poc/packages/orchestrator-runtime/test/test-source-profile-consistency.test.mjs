// One test-source matching implementation for every enforcement point, and
// identical decisions under version-2 (multi-language) profiles.
import test from "node:test";
import assert from "node:assert/strict";
import {readFileSync} from "node:fs";
import {fileURLToPath} from "node:url";
import {BaseLlm} from "@google/adk";
import {TrustedAuthorityOnlyAdkDecisionProposer} from "../src/trusted-authority-only-adk-decision-proposer.mjs";
import {createTrustedProjectTestSourceProfile, isProjectTestSource}
  from "../../plan-contracts/src/gitea-permission-containment.mjs";
import {testSourceProfileOf} from "../../plan-contracts/src/project-profile.mjs";
import {V2_PROFILES, V2_DECISIONS} from "../../plan-contracts/test/fixtures/test-source-matrix.mjs";

const poc = new URL("../../../", import.meta.url);
/** Every component that decides whether a path is a project test source. */
const ENFORCEMENT_POINTS = [
  "packages/orchestrator-runtime/src/trusted-authority-only-adk-decision-proposer.mjs",
  "apps/orchestrator/src/trusted-authority-only-review-host.mjs",
  "packages/agent-runtime/src/trusted-effect-staging-task-registry.ts",
  "packages/agent-runtime/src/trusted-effect-staging-unix-ipc.ts",
  "packages/agent-runtime/src/gateway-tool-client.ts",
  "apps/gateway/src/trusted-authority-only-admissions.ts",
  "apps/gateway/src/runner-client.ts",
  "engineer-console/src/scripted-execution-models.mjs"
];

test("every enforcement point imports the shared matcher and has no matcher of its own", () => {
  for (const rel of ENFORCEMENT_POINTS) {
    const src = readFileSync(fileURLToPath(new URL(rel, poc)), "utf8");
    assert.match(src, /from\s+['"][./]*(?:\.\.\/)*(?:[\w-]+\/)*plan-contracts\/src\/gitea-permission-containment\.mjs['"]/u,
      rel + " must import the shared test-source rules");
    assert.match(src, /isProjectTest(?:Source|CreateGrant|RepairGrant|ReadGrant|WriteSetGrant|ReadCreateGrant)\b/u, rel);
    // No local re-implementation: suffix lists, convention matching or test regexes.
    assert.doesNotMatch(src, /\.suffixes\b(?!\.join)|\.conventions\b|TEST_SUFFIX|\\\.\(\?:test\|spec\)/u, rel);
  }
  // The review host and the console build the rule only through the
  // trusted constructor (directly or via testSourceProfileOf).
  const host = readFileSync(fileURLToPath(new URL("apps/orchestrator/src/canonical-owner-deployment.mjs", poc)), "utf8");
  assert.match(host, /testSourceProfileOf\(projectProfile\)/u);
});

test("profile built from an Engineer project profile decides like the direct trusted profile", () => {
  for (const [name, raw] of Object.entries(V2_PROFILES)) {
    const viaProfile = testSourceProfileOf({version: 1, image: "debian:12.8", phases: [{name: "tests", command: "true"}],
      test_sources: structuredClone(raw)});
    const direct = createTrustedProjectTestSourceProfile(structuredClone(raw));
    for (const [n, path, expected] of V2_DECISIONS) {
      if (n !== name) continue;
      assert.equal(isProjectTestSource(path, viaProfile), expected, `${name} ${path}`);
      assert.equal(isProjectTestSource(path, direct), expected, `${name} ${path}`);
    }
  }
});

class ScriptedChoice extends BaseLlm {
  constructor(choice) { super({model: "consistency-offline"}); this.choice = choice; }
  async *generateContentAsync() { yield {content: {role: "model", parts: [{text: JSON.stringify(this.choice)}]}}; }
  connect() { throw Error("offline"); }
}
const B = "gitea://gitea.local/thesis/app/branches/feature%2Fs-1";
const F = p => B + "/files/" + p;

test("Orchestrator proposer applies a version-2 profile to the Test role (Python, Go, Rust)", async () => {
  const cases = [["python", "tests/test_orders.py", "app/orders.py"], ["go", "pkg/orders_test.go", "pkg/orders.go"],
    ["rust", "tests/orders.rs", "src/orders.rs"], ["java", "src/test/java/a/OrdersTest.java", "src/main/java/a/Orders.java"]];
  for (const [name, testFile, appFile] of cases) {
    const profile = createTrustedProjectTestSourceProfile(structuredClone(V2_PROFILES[name]));
    const propose = async path => {
      const request = {action: "delegate", task: {task_id: "task-1", agent_id: "test", depends_on: [],
        permissions: [{resource: F(path), operation: "create_file"}], instruction: "Create one test"}};
      const proposer = new TrustedAuthorityOnlyAdkDecisionProposer({
        model: new ScriptedChoice(request), requirement: "Add a feature with tests", branch: "feature/s-1",
        decisionKind: "adaptive", projectTestSourceProfile: profile,
        rootPermissions: [{resource: F(testFile), operation: "create_file"}, {resource: F(appFile), operation: "create_file"},
          {resource: B, operation: "run_tests"}],
        agents: {orchestrator: {capabilities: ["create_branch"]},
          backend: {capabilities: ["read_file", "update_file", "create_file"]},
          test: {capabilities: ["read_file", "update_file", "create_file", "run_tests"]}},
        previousTasks: [], nextEpoch: 1, executionProgress: {current_head_sha: "a".repeat(40), completed_work: []}});
      return proposer.propose();
    };
    assert.equal((await propose(testFile)).task.permissions[0].resource, F(testFile), name);
    await assert.rejects(propose(appFile), /choice denied/u, `${name}: Test must not create ${appFile}`);
  }
});

test("Orchestrator prompt text is generated from the trusted profile (version 1 wording unchanged)", async () => {
  const {describeTestSourceProfile} = await import("../../plan-contracts/src/gitea-permission-containment.mjs");
  const src = readFileSync(fileURLToPath(new URL("../src/trusted-authority-only-adk-decision-proposer.mjs", import.meta.url)), "utf8");
  assert.equal(src.match(/describeTestSourceProfile\(this\.projectTestSourceProfile\)\.naming/gu).length, 2);
  const v2 = describeTestSourceProfile(createTrustedProjectTestSourceProfile(structuredClone(V2_PROFILES.python)));
  assert.equal(`under ${v2.roots} (${v2.naming})`, "under tests (file names test_*.py, *_test.py)");
  const v1 = describeTestSourceProfile(createTrustedProjectTestSourceProfile({roots: ["test", "tests"],
    suffixes: [".test.js", ".test.ts"]}));
  // Byte-identical to the historical "under <roots> (suffixes <suffixes>)".
  assert.equal(`under ${v1.roots} (${v1.naming})`, "under test, tests (suffixes .test.js, .test.ts)");
});
