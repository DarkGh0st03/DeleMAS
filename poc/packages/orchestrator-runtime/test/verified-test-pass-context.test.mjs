/**
 * The owner-derived PASS view given to the adaptive Orchestrator is strictly
 * validated: bound to a Gateway-completed run_tests Task of the Test agent,
 * consistent with the current HEAD, and only for adaptive decisions. It is
 * model input, never readiness or PR authority. No model is called.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {BaseLlm} from "@google/adk";
import {SAMPLE_TEST_SOURCES} from "../../plan-contracts/test/fixtures/test-sources.mjs";
import {TrustedAuthorityOnlyAdkDecisionProposer as Proposer}
 from "../src/trusted-authority-only-adk-decision-proposer.mjs";

class Capture extends BaseLlm {
  constructor() { super({model: "pass-view-offline"}); this.prompt = ""; }
  async *generateContentAsync(request) {
    this.prompt = JSON.stringify(request);
    yield {content: {role: "model", parts: [{text: JSON.stringify({action: "blocked", reason: "x"})}]}};
  }
  connect() { throw Error("offline"); }
}
const root = "gitea://gitea.local/thesis/sample-app/branches/feature%2Fsample-change";
const HEAD = "c".repeat(40);
function build(pass, {decisionKind = "adaptive", operation = "run_tests", agent = "test", history} = {}) {
  const model = new Capture();
  const previousTasks = [{task_id: "root-branch", agent_id: "orchestrator"}, {task_id: "task-2", agent_id: agent}];
  const proposer = new Proposer({model, requirement: "Add a page", branch: "feature/sample-change",
    rootPermissions: [{resource: root + "/files/web/page.view", operation: "update_file"}, {resource: root, operation: "run_tests"}],
    agents: {orchestrator: {capabilities: ["create_branch"]}, test: {capabilities: ["read_file", "update_file", "run_tests"]},
      backend: {capabilities: ["read_file", "update_file"]}},
    previousTasks, nextEpoch: 3, decisionKind,
    executionProgress: {current_head_sha: HEAD, completed_work: [
      {task_id: "root-branch", agent_id: "orchestrator", operation: "create_branch", instruction: "Branch"},
      {task_id: "task-2", agent_id: agent, operation, instruction: "Run the tests"}]},
    ...(history ? {verifiedFailure: {failed_phase: "unit_tests", source_evidence_sha256: "e".repeat(64)},
      verifiedFailureHistory: [{failed_task_id: "task-1", failed_phase: "unit_tests",
        source_evidence_sha256: "e".repeat(64), tested_commit_sha: "b".repeat(40)}]} : {}),
    verifiedTestPass: pass, projectTestSourceProfile: SAMPLE_TEST_SOURCES, maxVerifiedFailures: 2});
  return {model, proposer};
}
const PASS = {task_id: "task-2", tested_commit_sha: HEAD, tests_current_head: true};

test("a valid PASS view reaches the model as independently_verified_test_pass", async () => {
  const {model, proposer} = build(PASS);
  await proposer.propose().catch(() => undefined);
  const request = JSON.parse(model.prompt);
  const context = JSON.parse(request.contents.at(-1).parts[0].text);
  assert.deepEqual(context.independently_verified_test_pass, PASS);
  assert.match(String(request.config?.systemInstruction ?? model.prompt), /If tests_current_head is true, the current HEAD is tested/u);
  const stale = build({task_id: "task-2", tested_commit_sha: "d".repeat(40), tests_current_head: false});
  await stale.proposer.propose().catch(() => undefined);
  assert.equal(JSON.parse(JSON.parse(stale.model.prompt).contents.at(-1).parts[0].text)
    .independently_verified_test_pass.tests_current_head, false);
});

test("inconsistent or unbound PASS views are refused before any model call", () => {
  for (const [name, pass, opts] of [
    ["head flag contradicts the tested commit", {...PASS, tested_commit_sha: "d".repeat(40)}],
    ["claims a stale commit is current", {...PASS, tests_current_head: false}],
    ["unknown Task", {...PASS, task_id: "task-9"}],
    ["Task that did not run tests", PASS, {operation: "update_file"}],
    ["Task of another agent", PASS, {agent: "backend"}],
    ["superseding flag without recorded failures", {...PASS, later_than_recorded_failures: true}],
    ["superseding flag not true", {...PASS, later_than_recorded_failures: false}, {history: true}],
    ["extra field", {...PASS, phases: "all"}],
    ["non-adaptive decision", PASS, {decisionKind: "pull_request"}]
  ]) assert.throws(() => build(pass, opts), /denied|Authority-only/u, name);
  assert.doesNotThrow(() => build({...PASS, later_than_recorded_failures: true}, {history: true}));
});
