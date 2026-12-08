/**
 * Reproduction of manual session s-b5598e5d7a91 with the real adaptive work
 * loop, the real console session model stack (budget -> provider retry ->
 * provider observer) and a mocked provider: Runner PASS, then HTTP 503 on the
 * next Orchestrator call. Offline; waits are recorded, not slept.
 * (In this suite because the loop imports TypeScript modules.)
 */
import test from "node:test";
import assert from "node:assert/strict";
import {BaseLlm} from "@google/adk";
import {createSessionGeminiModels} from "../../../engineer-console/src/gemini-models.mjs";
import {recordProviderEvent, executionFailureMessage} from "../../../engineer-console/src/sessions.mjs";
import {runTrustedAuthorityOnlyAdaptiveWorkLoop} from "../src/trusted-authority-only-adaptive-work-loop.mjs";
import {SAMPLE_TEST_SOURCES} from "../../plan-contracts/test/fixtures/test-sources.mjs";

const apiError = (status, apiStatus) => Object.assign(
  Error(JSON.stringify({error: {code: status, message: "provider said no", status: apiStatus}})),
  {name: "ApiError", status});
const UNAVAILABLE = () => apiError(503, "UNAVAILABLE");
const text = value => ({content: {role: "model", parts: [{text: JSON.stringify(value)}]},
  usageMetadata: {promptTokenCount: 10, candidatesTokenCount: 5, totalTokenCount: 15}, finishReason: "STOP"});
class ScriptedProvider extends BaseLlm {
  constructor(script) { super({model: "gemini-3.8-flash"}); this.script = script; this.log = []; }
  async *generateContentAsync() {
    const step = this.script.shift();
    this.log.push(step instanceof Error ? "503" : "ok");
    if (step === undefined) throw Error("script exhausted");
    if (step instanceof Error) throw step;
    yield step;
  }
  connect() { throw Error("offline"); }
}
async function sessionStack(script) {
  const records = [], provider = new ScriptedProvider(script), delays = [];
  const gemini = await createSessionGeminiModels({apiKey: "unused", model: "gemini-3.8-flash",
    record: e => records.push(e), createProvider: () => provider, workBranch: "feature/s-retrytest",
    retrySleep: async ms => { delays.push(ms); }});
  return {gemini, records, provider, delays};
}

const branch = "feature/sample-change", repo = "gitea://gitea.local/thesis/sample-app";
const grant = role => ({operation: role === "test" ? "run_tests" : "update_file",
  resource: repo + "/branches/feature%2Fsample-change" + (role === "test" ? "" : "/files/apps/" + role + ".ts")});
const candidate = (role, index) => ({action: "delegate", task: {task_id: "task-" + index, agent_id: role,
  depends_on: index ? ["task-" + (index - 1)] : [], permissions: [grant(role)], instruction: "Perform " + role + " approved work"}});
function loopFixture() {
  const verified = [], events = [], log = [];
  let head = "a".repeat(40);
  const hooks = {
    async readContext() { return {requirement: "Implement the approved change", branch,
      rootPermissions: ["backend", "test"].map(grant),
      agents: Object.fromEntries(["backend", "test"].map(agent_id => [agent_id, {capabilities: [grant(agent_id).operation]}])),
      previousTasks: verified.map(p => ({task_id: p.task_id, agent_id: p.agent_id})), nextEpoch: verified.length + 1,
      executionProgress: {current_head_sha: head, completed_work: verified.map(p => ({task_id: p.task_id,
        agent_id: p.agent_id, operation: grant(p.agent_id).operation, instruction: p.instruction}))}}; },
    async beforeDecision() { events.push("decision"); },
    async executeTask(task) {
      events.push("dispatch:" + task.agent_id);
      if (task.agent_id !== "test") head = "b".repeat(40);
      else log.push({text: "Runner result: PASS"});
      verified.push({...task, tested: task.agent_id === "test" ? head : undefined});
    },
    async confirmReady() {
      const last = verified.filter(p => p.agent_id === "test").at(-1);
      if (!last || last.tested !== head) throw Error("no independent current Test");
      return {status: "owner_verified_tested_head_not_pr_authorized", tested_commit_sha: head,
        task_id: last.task_id, runtime_task_id: "runtime-" + last.task_id};
    },
    async retire() { events.push("retire"); }
  };
  return {hooks, events, log, verified};
}
const READY = {action: "ready_for_pr", reason: "Latest independently verified Runner PASS"};

test("reproduction: Runner PASS, 503 on the next Orchestrator call, retry succeeds, session reaches PR readiness", async () => {
  const {gemini, records, delays, provider} = await sessionStack([text(candidate("backend", 0)), text(candidate("test", 1)),
    UNAVAILABLE(), text(READY)]);
  const f = loopFixture();
  const result = await runTrustedAuthorityOnlyAdaptiveWorkLoop({model: gemini.execution().orchestrator, hooks: f.hooks,
    projectTestSourceProfile: SAMPLE_TEST_SOURCES});
  assert.equal(result.status, "owner_adaptive_work_ready_for_pr");
  assert.deepEqual(f.events.filter(e => e.startsWith("dispatch:")), ["dispatch:backend", "dispatch:test"],
    "every Task, Runner execution and write ran exactly once");
  assert.deepEqual(delays, [2000]);
  assert.equal(provider.log.length, 4);
  assert.equal(gemini.summary().calls_started, 3);
  const session = {log: [...f.log]};
  for (const r of records.filter(r => r.event)) recordProviderEvent(session, r);
  assert.equal(session.provider_failure, undefined);
  assert.ok(session.log.some(l => /automatic retry 1 of 3 in 2 s/u.test(l.text)));
  assert.ok(session.log.some(l => /succeeded at attempt 2/u.test(l.text)));
});

test("reproduction, retries exhausted: the console names the provider failure, not the Runner PASS", async () => {
  const {gemini, records, delays} = await sessionStack([text(candidate("backend", 0)), text(candidate("test", 1)),
    UNAVAILABLE(), UNAVAILABLE(), UNAVAILABLE(), UNAVAILABLE()]);
  const f = loopFixture();
  const error = await runTrustedAuthorityOnlyAdaptiveWorkLoop({model: gemini.execution().orchestrator, hooks: f.hooks,
    projectTestSourceProfile: SAMPLE_TEST_SOURCES}).then(() => null, e => e);
  assert.ok(error, "the session stops");
  assert.deepEqual(delays, [2000, 4000, 8000]);
  assert.deepEqual(f.events.filter(e => e.startsWith("dispatch:")), ["dispatch:backend", "dispatch:test"]);
  // Before the correction the console showed the generic denial plus the last Runner line:
  assert.equal(executionFailureMessage({error: Error("Authority-only model Task choice denied"), log: f.log}),
    "Execution stopped: Authority-only model Task choice denied", "a Runner PASS is never a cause");
  const session = {log: [...f.log]};
  for (const r of records.filter(r => r.event)) recordProviderEvent(session, r);
  assert.equal(session.provider_failure.category, "provider_unavailable");
  assert.equal(session.provider_failure.phase, "adaptive-execution");
  assert.equal(session.provider_failure.attempts, 4);
  const message = executionFailureMessage({error, log: session.log, providerFailure: session.provider_failure});
  assert.match(message, /^Execution stopped: Gemini was temporarily unavailable \(HTTP 503 UNAVAILABLE\) after 3 automatic retries during a model call of the Orchestrator\./u);
  assert.match(message, /not an authorization, budget or test failure/u);
  assert.doesNotMatch(message, /Runner result|choice denied/u);
  assert.ok(!JSON.stringify(session).includes("unused"), "no API key in the session record");
});

