/**
 * Orchestrator prompt contract for recovery reasoning and test integrity:
 * - a persisting verified failure leads to a reconsidered diagnosis, using
 *   only context fields the proposer already receives, without forbidding a
 *   justified further change to the same file;
 * - a correction outside the signed scope is reported as "blocked";
 * - the Orchestrator never asks Test to weaken a valid assertion, and seed
 *   data rules distinguish existing data from data the requirement adds;
 * - the wording is scenario-, language-, framework- and provider-neutral;
 * - the non-adaptive decision prompts are unchanged.
 * Instructions only: no model is called.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {BaseLlm} from "@google/adk";
import {SAMPLE_TEST_SOURCES} from "../../plan-contracts/test/fixtures/test-sources.mjs";
import {TrustedAuthorityOnlyAdkDecisionProposer as Proposer}
 from "../src/trusted-authority-only-adk-decision-proposer.mjs";

class Capture extends BaseLlm {
  constructor() { super({model: "integrity-contract-offline"}); this.prompt = ""; }
  async *generateContentAsync(request) {
    this.prompt = JSON.stringify(request);
    yield {content: {role: "model", parts: [{text: JSON.stringify({action: "ready_for_pr"})}]}};
  }
  connect() { throw Error("offline"); }
}
const root = "gitea://gitea.local/thesis/sample-app/branches/feature%2Fsample-change";
async function prompt(decisionKind, batchWrites = false) {
  const model = new Capture();
  const adaptive = decisionKind === "adaptive";
  const previousTasks = adaptive ? [{task_id: "root-branch", agent_id: "orchestrator"}] : [];
  await new Proposer({model, requirement: "Add a page", branch: "feature/sample-change",
    rootPermissions: [{resource: root + "/files/web/page.view", operation: "read_file"},
      {resource: root + "/files/web/page.view", operation: "update_file"}, {resource: root, operation: "run_tests"}],
    agents: {orchestrator: {capabilities: ["create_branch"]}, frontend: {capabilities: ["read_file", "update_file"]},
      test: {capabilities: ["read_file", "update_file", "create_file", "run_tests"]}},
    previousTasks, nextEpoch: previousTasks.length + 1, decisionKind,
    ...(adaptive ? {executionProgress: {current_head_sha: "a".repeat(40), completed_work: [{task_id: "root-branch",
      agent_id: "orchestrator", operation: "create_branch", instruction: "Independently completed signed Task"}]}} : {}),
    projectTestSourceProfile: SAMPLE_TEST_SOURCES, maxVerifiedFailures: 2, batchWrites
  }).propose().catch(() => undefined);
  assert.ok(model.prompt.length > 0, "the proposer built its prompt");
  return String(JSON.parse(model.prompt).config?.systemInstruction ?? model.prompt);
}
const NEUTRAL = [/account|suspen/iu, /\bHTTP\b/u, /\b[1-5]\d\d\b/u, /\bauth(entication)?\b/iu, /\b(login|sign[ -]?in|password)\b/iu,
  /Express|Vitest|Jest|Playwright|React|TypeScript|JavaScript|Python/u, /Gemini|Claude|Anthropic|Google/u,
  /\b(apps|src|tests)\//u];

for (const batchWrites of [false, true]) {
  test(`adaptive (write-sets ${batchWrites ? "on" : "off"}): persisting failures lead to a reconsidered diagnosis`, async () => {
    const text = await prompt("adaptive", batchWrites);
    assert.match(text, /When a verified failure persists after a corrective attempt, reconsider the diagnosis before choosing the next Task/u);
    // Only fields the proposer actually sends are referenced.
    assert.match(text, /independently_verified_test_failures lists the earlier failed runs \(their phase and tested commit only\)/u);
    assert.match(text, /the instructions of the earlier repair Tasks in verified_execution_progress\.completed_work quote the failures/u);
    assert.match(text, /compare them with the current independent_runner_failure/u);
    assert.match(text, /Do not repeat a correction strategy that did not work without a new technical reason/u);
    assert.match(text, /including the code that handles errors and turns outcomes into outputs/u);
    assert.match(text, /Another change to the same file is legitimate when the evidence shows that the defect is there/u);
    assert.match(text, /return \{\\?"action\\?":\\?"blocked\\?",\\?"reason\\?":\\?"\.\.\.\\?"\} naming the file and the missing permission/u);
    assert.match(text, /instead of working around the limit or weakening the acceptance criteria/u);
    assert.doesNotMatch(text, /do not delegate the same repair of the same file again/iu, "no categorical same-file ban");
  });

  test(`adaptive (write-sets ${batchWrites ? "on" : "off"}): test integrity and the seed-data distinction`, async () => {
    const text = await prompt("adaptive", batchWrites);
    assert.match(text, /Never ask Test to remove, skip, loosen or broaden its assertions/u);
    assert.match(text, /demonstrably inconsistent with the requirement, with existing behaviour that the requirement does not change, or with the correct use of an application interface/u);
    assert.match(text, /that the existing seed data or fixtures do not contain and the requirement does not ask to add them, repair the TEST/u);
    assert.match(text, /When the requirement itself asks for new data, records, fields or behaviour, a test that expects them is not wrong for that reason/u);
    assert.match(text, /never change existing seed data, fixtures or unrelated behaviour to fit a test/u, "existing restriction kept");
    // Pre-existing recovery rules are kept verbatim.
    assert.match(text, /if the test itself is wrong \(wrong expectation, wrong API usage, wrong import\), repair the test \(Test\)/u);
    assert.match(text, /When the Test agent reports that a failing test file needs no change, the test already checks the intended behaviour/u);
    assert.match(text, /The failure budget is fixed by the trusted owner/u);
    const added = text.split("\n").filter(l => /^(When a verified failure persists|Preserve test integrity|When a failed test expects records)/u.test(l));
    assert.equal(added.length, 3);
    for (const line of added) for (const pattern of NEUTRAL) assert.doesNotMatch(line, pattern);
  });
}

for (const decisionKind of ["branch", "pull_request", "agent"]) {
  test(`${decisionKind} decisions do not receive the adaptive recovery instructions`, async () => {
    const text = await prompt(decisionKind);
    assert.doesNotMatch(text, /When a verified failure persists/u);
    assert.doesNotMatch(text, /Preserve test integrity/u);
  });
}
