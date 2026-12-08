/**
 * Specialist prompt contract (generic, not scenario-specific):
 * - single-file Tasks keep the legitimate "no change needed" outcome;
 * - write-set Tasks never promise a successful no-change outcome, say that the
 *   Task is complete only after a successful write_files, forbid manufactured
 *   changes, allow correcting a locally refused call, and keep "no second
 *   chance" only for a forwarded write-set.
 * These tests check the instructions given to the model; they say nothing
 * about how a real model follows them.
 */
import assert from "node:assert/strict";
import test from "node:test";
import {BaseLlm, type BaseLlmConnection, type LlmRequest, type LlmResponse} from "@google/adk";
import {createAdkSpecializedAgent} from "../src/adk-specialized-agents.ts";

const BRANCH = "feature/prompt-contract";
const A = "src/a.ts", B = "src/b.ts", C = "src/types.ts";
class Idle extends BaseLlm {
  constructor() { super({model: "prompt-contract-offline"}); }
  override async *generateContentAsync(_r: LlmRequest): AsyncGenerator<LlmResponse, void> {
    yield {content: {role: "model", parts: [{text: "report"}]}};
  }
  override async connect(_r: LlmRequest): Promise<BaseLlmConnection> { throw Error("offline"); }
}
const read = (path: string) => ({operation: "read_file", path});
const update = (path: string) => ({operation: "update_file", path});
function prompt(role: string, permissions: {operation: string; path: string}[],
  opts: {batchReads?: boolean; batchWrites?: boolean} = {}) {
  const paths = [...new Set(permissions.map(p => p.path))];
  const built = createAdkSpecializedAgent({role: role as never, model: new Idle(),
    gatewayClient: {supportsBatchReads: !!opts.batchReads, supportsBatchWrites: !!opts.batchWrites,
      invoke: async () => ({})} as never,
    trustedBranch: BRANCH, trustedTaskPaths: paths, trustedFilePermissions: permissions as never,
    ...(opts.batchReads ? {batchReads: true} : {}), ...(opts.batchWrites ? {batchWrites: true} : {})} as never);
  return {text: (built as {profile: {system_prompt: string}}).profile.system_prompt,
    tools: (built as {agent: {tools: {name: string}[]}}).agent.tools.map(t => t.name)};
}
const NO_CHANGE_OK = "This is a valid outcome that the Orchestrator takes into account.";

test("single-file Task (one read per turn): the no-change outcome is offered", () => {
  const p = prompt("backend", [read(C), read(A), update(A)]);
  assert.ok(p.text.includes(NO_CHANGE_OK));
  assert.ok(!p.text.includes("write_files"));
  assert.match(p.text, /single update_file: there is no second chance/u);
});

test("single-file Task with a read batch: the no-change outcome is offered", () => {
  const p = prompt("frontend", [read(C), read(A), update(A)], {batchReads: true, batchWrites: true});
  assert.ok(p.tools.includes("read_files") && p.tools.includes("update_file"));
  assert.ok(!p.tools.includes("write_files"));
  assert.ok(p.text.includes(NO_CHANGE_OK));
  assert.ok(!p.text.includes("write_files exactly ONCE"));
});

for (const role of ["backend", "test"]) {
  test(`write-set Task (${role}): no promised no-change outcome, truthful report, correction allowed`, () => {
    const p = prompt(role, [read(C), read(A), read(B), update(A), update(B)], {batchReads: true, batchWrites: true});
    assert.ok(p.tools.includes("write_files"));
    assert.ok(!p.text.includes(NO_CHANGE_OK), "no successful no-change promise in a write-set Task");
    assert.match(p.text, /complete ONLY after a successful write_files/u);
    assert.match(p.text, /never manufacture one: no cosmetic edits, reformatting, redundant comments or unrelated changes/u);
    assert.match(p.text, /truthful report naming the file and the reason/u);
    assert.match(p.text, /this Task ends incomplete \(it is not a successful no-change outcome\)/u);
    assert.match(p.text, /correct the call and send it again/u);
    assert.match(p.text, /Every file updated in write_files must be among the files read/u);
    assert.ok(!p.text.includes("single update_file: there is no second chance"),
      "no contradiction with correcting a locally refused call");
  });
}

test("write-set Task of an application role: no second chance only after forwarding", () => {
  const p = prompt("backend", [read(A), read(B), update(A), update(B)], {batchReads: true, batchWrites: true});
  assert.match(p.text, /once a write-set has been forwarded there is no second chance in this Task \(only a call refused by the local checks can be corrected\)/u);
  assert.match(p.text, /Before write_files, check that the proposed TypeScript code of every file/u);
});

test("write-sets off: a Task never gets write_files and keeps the no-change outcome", () => {
  const p = prompt("backend", [read(A), update(A)], {batchReads: true});
  assert.ok(!p.tools.includes("write_files"));
  assert.ok(p.text.includes(NO_CHANGE_OK));
});
