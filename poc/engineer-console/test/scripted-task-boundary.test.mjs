// Specialist runs end after a successful terminal tool (no
// report turn). The stateful scripted stand-ins must then close the open item
// at the NEXT Task's first turn, so that a following Runner Task still runs
// the tests (regression found by the scripted control battery).
import assert from "node:assert/strict";
import test from "node:test";
import {ScriptedTestFileWorker, ScriptedTestModel, isFirstTaskTurn} from "../src/scripted-execution-models.mjs";

const BRANCH = "feature/s-boundary";
const user = (text) => ({role: "user", parts: [{text}]});
const callOf = async (model, contents) => {
  for await (const ev of model.generateContentAsync({contents})) {
    const part = ev.content?.parts?.[0];
    return part?.functionCall ? {call: part.functionCall.name, args: part.functionCall.args} : {text: part?.text};
  }
};
const readTurn = (path) => [user("Task 1"),
  {role: "model", parts: [{functionCall: {name: "read_file", args: {branch: BRANCH, path}}}]},
  {role: "user", parts: [{functionResponse: {name: "read_file", response: {ok: true, result: {content: "old\n"}}}}]}];

test("first Task turn is recognised by the absence of tool history", () => {
  assert.equal(isFirstTaskTurn({contents: [user("x")]}), true);
  assert.equal(isFirstTaskTurn({contents: readTurn("test/a.test.js")}), false);
});

test("after a terminal write with no report turn, the next Runner Task runs the tests", async () => {
  const worker = new ScriptedTestFileWorker({role: "test", branch: BRANCH, files: ["test/a.test.js"], sessionId: "s-boundary"});
  const model = new ScriptedTestModel({branch: BRANCH, worker});
  assert.deepEqual(await callOf(model, [user("Task 1")]), {call: "read_file", args: {branch: BRANCH, path: "test/a.test.js"}});
  const write = await callOf(model, readTurn("test/a.test.js"));
  assert.equal(write.call, "update_file");
  // The run ends here (terminal tool). Task 2 = Runner Task, fresh session:
  assert.equal(worker.pending, true);
  assert.deepEqual(await callOf(model, [user("Task 2: run the tests")]),
    {call: "run_tests", args: {branch: BRANCH, profile: "poc-default"}});
  assert.equal(worker.pending, false);
});

test("a report turn (run continued, e.g. after a failure) still closes the item once", async () => {
  const worker = new ScriptedTestFileWorker({role: "test", branch: BRANCH, files: ["test/a.test.js"], sessionId: "s-boundary"});
  const model = new ScriptedTestModel({branch: BRANCH, worker});
  await callOf(model, [user("Task 1")]);
  await callOf(model, readTurn("test/a.test.js"));
  const report = await callOf(model, [...readTurn("test/a.test.js"),
    {role: "model", parts: [{functionCall: {name: "update_file", args: {}}}]},
    {role: "user", parts: [{functionResponse: {name: "update_file", response: {ok: false}}}]}]);
  assert.ok(report.text);
  assert.equal(worker.pending, false);
  assert.equal((await callOf(model, [user("Task 2")])).call, "run_tests");
});

test("a successful run_tests ends the run; the next Runner Task runs the tests again", async () => {
  const worker = new ScriptedTestFileWorker({role: "test", branch: BRANCH, files: [], sessionId: "s-boundary"});
  const model = new ScriptedTestModel({branch: BRANCH, worker});
  assert.equal((await callOf(model, [user("Runner Task 1")])).call, "run_tests");
  assert.equal((await callOf(model, [user("Runner Task 2")])).call, "run_tests");
});
