/**
 * Planner and Orchestrator prompt contract after the generalization review:
 * the mandatory Frontend STYLING PASS is preserved (Planner requests the
 * styling permissions, Orchestrator delegates a separate single-file styling
 * Task before the final run_tests, with the in-component alternative), its
 * wording names no particular UI framework, and no demonstration-scenario
 * rule or fixed language appears. Instructions only: no model is called.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {BaseLlm} from "@google/adk";
import {AUTHORITY_ONLY_PLANNING_INSTRUCTIONS as PLANNER}
 from "../src/authority-only-planning-proposal.ts";
import {SAMPLE_TEST_SOURCES} from "../../plan-contracts/test/fixtures/test-sources.mjs";
import {TrustedAuthorityOnlyAdkDecisionProposer as Proposer}
 from "../src/trusted-authority-only-adk-decision-proposer.mjs";

const SCENARIO = [/department/iu, /'All'|"All"|\ball option/iu, /case-insensitiv/iu, /partial text/iu,
  /in one row/iu, /placeholder/iu, /account|suspen/iu];
const TECHNOLOGY = [/Tailwind/iu, /TypeScript/u, /\bReact\b/u];

test("Planner: the styling pass is still requested for every UI change, framework-neutral", () => {
  assert.match(PLANNER, /When the requirement adds or changes user interface, the work always includes a styling pass so the new UI matches the rest of the application/u);
  assert.match(PLANNER, /request read_file\+update_file of the styling file\(s\) the changed screens use, plus read_file of one similar existing page or component as a visual reference/u);
  assert.match(PLANNER, /or whatever mechanism the existing screens use/u);
  assert.match(PLANNER, /If the look is defined only inside the components themselves \(utility classes or component-level styles\), the component files themselves are enough/u);
  assert.match(PLANNER, /when the requirement asks for, or makes out of date, such files/u, "Docs/Data/DevOps rule unchanged");
  for (const pattern of [...SCENARIO, ...TECHNOLOGY]) assert.doesNotMatch(PLANNER, pattern);
});

class Capture extends BaseLlm {
  constructor() { super({model: "styling-contract-offline"}); this.prompt = ""; }
  async *generateContentAsync(request) {
    this.prompt = JSON.stringify(request);
    yield {content: {role: "model", parts: [{text: JSON.stringify({action: "ready_for_pr"})}]}};
  }
  connect() { throw Error("offline"); }
}
const root = "gitea://gitea.local/thesis/sample-app/branches/feature%2Fsample-change";
async function orchestratorPrompt(batchWrites) {
  const model = new Capture();
  const previousTasks = [{task_id: "root-branch", agent_id: "orchestrator"}];
  await new Proposer({model, requirement: "Add a page", branch: "feature/sample-change",
    rootPermissions: [{resource: root + "/files/web/page.view", operation: "read_file"},
      {resource: root + "/files/web/page.view", operation: "update_file"}, {resource: root, operation: "run_tests"}],
    agents: {orchestrator: {capabilities: ["create_branch"]}, frontend: {capabilities: ["read_file", "update_file"]},
      test: {capabilities: ["read_file", "update_file", "create_file", "run_tests"]}},
    previousTasks, nextEpoch: 2, decisionKind: "adaptive",
    executionProgress: {current_head_sha: "a".repeat(40), completed_work: [{task_id: "root-branch",
      agent_id: "orchestrator", operation: "create_branch", instruction: "Independently completed signed Task"}]},
    projectTestSourceProfile: SAMPLE_TEST_SOURCES, maxVerifiedFailures: 2, batchWrites
  }).propose().catch(() => undefined);
  assert.ok(model.prompt.length > 0, "the proposer built its prompt");
  return JSON.parse(model.prompt).config?.systemInstruction ?? model.prompt;
}

for (const batchWrites of [false, true]) {
  test(`Orchestrator (write-sets ${batchWrites ? "on" : "off"}): STYLING PASS delegated as a single-file Task before the final tests`, async () => {
    const text = String(await orchestratorPrompt(batchWrites));
    assert.match(text, /User-interface work always ends with a STYLING PASS/u);
    assert.match(text, /delegate one more Frontend Task whose edited file is the signed styling file/u);
    assert.match(text, /with read grants for that styling file, the changed page\/component and one similar existing page or component/u);
    assert.match(text, batchWrites ? /The styling Task edits only that file \(a one-write Task, never part of a write-set\)/u
      : /The styling Task edits only that file \(a one-write Task\)/u);
    assert.match(text, /its verified \\?"no change needed\\?" report completes the pass/u);
    assert.match(text, /Do it before the final run_tests, so the tested commit is the styled one/u);
    assert.match(text, /If no separate styling file is signed .* ask for that consistency in the component edit itself/u);
    assert.match(text, /Frontend Tasks that edit a page also read the signed styling file and a similar existing page or component/u);
    assert.match(text, /for user-interface changes the Frontend styling pass comes last among them/u);
    assert.match(text, /Use a specialist ONLY when a signed file needs its skill/u, "dynamic specialist selection unchanged");
    assert.match(text, /root_permission_ceiling is the MAXIMUM authority the Engineer signed/u);
    for (const pattern of [...SCENARIO, ...TECHNOLOGY]) assert.doesNotMatch(text, pattern);
  });
}
