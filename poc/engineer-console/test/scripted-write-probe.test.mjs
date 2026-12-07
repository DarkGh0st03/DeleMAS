// Free scripted stand-ins only: DELEMAS_SCRIPTED_WRITE_PROBE=unchanged_first
// makes the first write_files of a write-set Task one that the local checks
// refuse (an update identical to the file read; a duplicate path for a
// create-only set), followed by the valid write-set. Off by default.
import assert from "node:assert/strict";
import test from "node:test";
import {ScriptedWorkerModel} from "../src/scripted-execution-models.mjs";

const BRANCH = "feature/s-probe";
const A = "apps/backend/src/a.ts", B = "apps/backend/src/b.ts", N = "apps/backend/src/n.ts";
const user = (text) => ({role: "user", parts: [{text}]});
const first = async (model, contents) => {
  for await (const ev of model.generateContentAsync({contents})) {
    const part = ev.content?.parts?.[0];
    return part?.functionCall ? {call: part.functionCall.name, args: part.functionCall.args} : {text: part?.text};
  }
};
const readHistory = [user("Task"),
  {role: "model", parts: [{functionCall: {name: "read_file", args: {branch: BRANCH, path: A}}}]},
  {role: "user", parts: [{functionResponse: {name: "read_file", response: {ok: true, result: {path: A, content: "export const a = 1;\n"}}}}]}];
const afterWrite = (args) => [...readHistory,
  {role: "model", parts: [{functionCall: {name: "write_files", args}}]},
  {role: "user", parts: [{functionResponse: {name: "write_files", response: {ok: false, error: {kind: "invalid_tool_call"}}}}]}];
const item = {op: "write_set", path: A, reads: [A], writes: [{path: A, op: "update"}, {path: N, op: "create"}]};

function withProbe(value, fn) {
  const prev = process.env.DELEMAS_SCRIPTED_WRITE_PROBE;
  if (value === undefined) delete process.env.DELEMAS_SCRIPTED_WRITE_PROBE; else process.env.DELEMAS_SCRIPTED_WRITE_PROBE = value;
  return fn().finally(() => { if (prev === undefined) delete process.env.DELEMAS_SCRIPTED_WRITE_PROBE; else process.env.DELEMAS_SCRIPTED_WRITE_PROBE = prev; });
}

test("probe off: one valid write_files after the reads (unchanged behaviour)", () => withProbe(undefined, async () => {
  const m = new ScriptedWorkerModel({role: "backend", branch: BRANCH, files: [structuredClone(item)], sessionId: "s-probe"});
  assert.equal((await first(m, [user("Task")])).call, "read_file");
  const w = await first(m, readHistory);
  assert.equal(w.call, "write_files");
  assert.notEqual(w.args.changes.find(c => c.path === A).content, "export const a = 1;\n");
  assert.ok((await first(m, afterWrite(w.args))).text, "then the report");
}));

test("probe on: first write-set has an unchanged update, the next one is valid", () => withProbe("unchanged_first", async () => {
  const m = new ScriptedWorkerModel({role: "backend", branch: BRANCH, files: [structuredClone(item)], sessionId: "s-probe"});
  await first(m, [user("Task")]);
  const bad = await first(m, readHistory);
  assert.equal(bad.call, "write_files");
  assert.equal(bad.args.changes.find(c => c.path === A).content, "export const a = 1;\n", "identical to the file read");
  const good = await first(m, afterWrite(bad.args));
  assert.equal(good.call, "write_files");
  assert.notEqual(good.args.changes.find(c => c.path === A).content, "export const a = 1;\n");
  assert.equal(new Set(good.args.changes.map(c => c.path)).size, 2);
}));

test("probe on, create-only write-set: first call duplicates a path", () => withProbe("unchanged_first", async () => {
  const createOnly = {op: "write_set", path: N, reads: [], writes: [{path: N, op: "create"}, {path: B, op: "create"}]};
  const m = new ScriptedWorkerModel({role: "backend", branch: BRANCH, files: [createOnly], sessionId: "s-probe"});
  const bad = await first(m, [user("Task")]);
  assert.equal(bad.call, "write_files");
  assert.equal(new Set(bad.args.changes.map(c => c.path)).size, 1, "duplicate path");
  const good = await first(m, [user("Task"), {role: "model", parts: [{functionCall: {name: "write_files", args: bad.args}}]},
    {role: "user", parts: [{functionResponse: {name: "write_files", response: {ok: false}}}]}]);
  assert.equal(new Set(good.args.changes.map(c => c.path)).size, 2);
}));
