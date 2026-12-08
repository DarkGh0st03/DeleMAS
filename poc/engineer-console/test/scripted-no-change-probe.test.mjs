// Free scripted stand-ins only: DELEMAS_SCRIPTED_NO_CHANGE_PROBE (off by default).
// "single_file": the first application file to update is a file whose change is
// uncertain; it is planned as its own single-file Task (never in a write-set)
// and its specialist reports, after reading, that no change is needed.
// "write_set" (negative case): the specialist of the first write-set leaves one
// file unchanged and reports instead of correcting.
// These are deterministic stand-ins; they do not measure real-model decisions.
import assert from "node:assert/strict";
import test from "node:test";
import {simulatedExecutionPlan, ScriptedWorkerModel, noChangeReport} from "../src/scripted-execution-models.mjs";

const RES = "gitea://gitea.local/thesis/sample/branches/feature%2Fs-nc/files/";
const p = (operation, path) => ({resource: path ? RES + path : "gitea://gitea.local/thesis/sample", operation});
const SRC = ["apps/backend/src/a.ts", "apps/backend/src/b.ts", "apps/backend/src/c.ts"];
const approved = [p("create_branch"), p("run_tests"), p("create_pull_request"),
  ...SRC.flatMap(f => [p("read_file", f), p("update_file", f)])];
const profile = {roots: ["test", "tests"], suffixes: [".test.ts"]};
const plan = probe => simulatedExecutionPlan(approved, "s-nc", profile,
  {batchWrites: true, ...(probe ? {noChangeProbe: probe} : {})});
const app = t => t.agent_id !== "test";

test("probe off: consecutive Backend writes form one write-set, no probe flags", () => {
  const tasks = plan().tasks.filter(app);
  assert.equal(tasks.length, 1);
  assert.equal(tasks[0].op, "write_set");
  assert.deepEqual(tasks[0].writes.map(w => w.path), SRC);
  assert.ok(plan().tasks.every(t => !t.noChange && !t.unchangedReport));
});

test("single_file: the uncertain file is its own single-file Task, the others stay a write-set", () => {
  const tasks = plan("single_file").tasks.filter(app);
  assert.deepEqual(tasks.map(t => t.op), ["update", "write_set"]);
  assert.equal(tasks[0].path, SRC[0]);
  assert.equal(tasks[0].noChange, true);
  assert.deepEqual(tasks[0].permissions.map(x => x.operation), ["read_file", "update_file"]);
  assert.deepEqual(tasks[1].writes.map(w => w.path), SRC.slice(1));
  assert.ok(!tasks[1].noChange);
});

test("write_set: the first write-set is marked for the negative case only", () => {
  const tasks = plan("write_set").tasks;
  assert.equal(tasks.filter(t => t.unchangedReport).length, 1);
  assert.equal(tasks.find(t => t.unchangedReport).op, "write_set");
});

const BRANCH = "feature/s-nc";
const user = (text) => ({role: "user", parts: [{text}]});
const first = async (model, contents) => {
  for await (const ev of model.generateContentAsync({contents})) {
    const part = ev.content?.parts?.[0];
    return part?.functionCall ? {call: part.functionCall.name, args: part.functionCall.args} : {text: part?.text};
  }
};
const A = SRC[0], B = SRC[1];
const readResponse = path => ({role: "user", parts: [{functionResponse: {name: "read_file",
  response: {ok: true, result: {path, content: `// ${path}\n`}}}}]});

test("single-file no-change worker: reads, then a truthful report and no write", async () => {
  const m = new ScriptedWorkerModel({role: "backend", branch: BRANCH, sessionId: "s-nc",
    files: [{path: A, op: "update", noChange: true}]});
  const r = await first(m, [user("Task")]);
  assert.equal(r.call, "read_file");
  const report = await first(m, [user("Task"), {role: "model", parts: [{functionCall: {name: "read_file", args: r.args}}]}, readResponse(A)]);
  assert.equal(report.text, noChangeReport(A));
});

test("write-set negative worker: an unchanged file, then a report instead of a correction", async () => {
  const item = {op: "write_set", path: A, reads: [A, B], unchangedReport: true,
    writes: [{path: A, op: "update"}, {path: B, op: "update"}]};
  const m = new ScriptedWorkerModel({role: "backend", branch: BRANCH, sessionId: "s-nc", files: [item]});
  const history = [user("Task")];
  for (const path of [A, B]) {
    const r = await first(m, history);
    assert.equal(r.call, "read_file");
    history.push({role: "model", parts: [{functionCall: {name: "read_file", args: r.args}}]}, readResponse(path));
  }
  const w = await first(m, history);
  assert.equal(w.call, "write_files");
  assert.equal(w.args.changes.find(c => c.path === A).content, `// ${A}\n`, "identical to the file read");
  history.push({role: "model", parts: [{functionCall: {name: "write_files", args: w.args}}]},
    {role: "user", parts: [{functionResponse: {name: "write_files", response: {ok: false, error: {kind: "invalid_tool_call"}}}}]});
  const after = await first(m, history);
  assert.ok(after.text && !after.call, "a text report, no corrected write-set");
});
