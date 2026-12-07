/**
 * After the Task's TERMINAL tool succeeds the ADK run ends
 * without a further model turn (the unused "short report"). Non-terminal
 * tools and failures keep the previous behaviour (the model is asked again).
 */
import assert from "node:assert/strict";
import test from "node:test";
import {BaseLlm, InMemorySessionService, Runner,
  type BaseLlmConnection, type LlmRequest, type LlmResponse} from "@google/adk";
import {createAdkSpecializedAgent} from "../src/adk-specialized-agents.ts";

const BRANCH = "feature/session-work";
const A = "apps/backend/src/a.ts", B = "apps/backend/src/b.ts";
class Calls extends BaseLlm {
  readonly requests: LlmRequest[] = [];
  readonly calls: {name: string; args: Record<string, unknown>}[];
  constructor(calls: {name: string; args: Record<string, unknown>}[]) { super({model: "terminal-scripted"}); this.calls = calls; }
  override async *generateContentAsync(request: LlmRequest): AsyncGenerator<LlmResponse, void> {
    this.requests.push(request);
    const c = this.calls[this.requests.length - 1];
    if (c) yield {content: {role: "model", parts: [{functionCall: {id: "c" + this.requests.length, name: c.name, args: c.args}}]}};
    else yield {content: {role: "model", parts: [{text: "short report"}]}};
  }
  override async connect(_r: LlmRequest): Promise<BaseLlmConnection> { throw Error("no live"); }
}
const gateway = {
  supportsBatchReads: false, supportsBatchWrites: true,
  invoke: async () => ({provider: "gitea", performed: true}),
  writeFiles: async (_b: string, changes: {path: string; operation: string}[]) =>
    ({commit_sha: "c".repeat(40), files: changes.map(c => ({path: c.path, operation: c.operation}))})
};
async function run(o: {perms: {operation: string; path: string}[]; batchWrites?: boolean; runTests?: boolean;
  role?: string; calls: {name: string; args: Record<string, unknown>}[]}) {
  const model = new Calls(o.calls);
  const built = createAdkSpecializedAgent({role: (o.role ?? "backend") as never, model, gatewayClient: gateway as never,
    trustedBranch: BRANCH, trustedTaskPaths: o.perms.map(p => p.path), trustedFilePermissions: o.perms as never,
    ...(o.batchWrites ? {batchWrites: true} : {}), ...(o.runTests ? {trustedRunTestsAllowed: true} : {})});
  const sessionService = new InMemorySessionService();
  const runner = new Runner({appName: "terminal", agent: built.agent, sessionService});
  await sessionService.createSession({appName: "terminal", userId: "u", sessionId: "s"});
  for await (const _ of runner.runAsync({userId: "u", sessionId: "s",
    newMessage: {role: "user", parts: [{text: "task"}]}})) { /* drain */ }
  return model.requests.length;
}
const rw = [{operation: "read_file", path: A}, {operation: "update_file", path: A},
  {operation: "read_file", path: B}, {operation: "update_file", path: B}];

test("write_files success ends the run: no report turn", async () => {
  const n = await run({perms: rw, batchWrites: true, calls: [{name: "write_files", args: {branch: BRANCH,
    changes: [{path: A, operation: "update_file", content: "a"}, {path: B, operation: "update_file", content: "b"}]}}]});
  assert.equal(n, 1);
});

test("a refused write_files does not end the run (the model is asked again)", async () => {
  const n = await run({perms: rw, batchWrites: true, calls: [{name: "write_files", args: {branch: BRANCH,
    changes: [{path: A, operation: "update_file", content: "a"}]}}]});
  assert.equal(n, 2);
});

test("single update_file success ends the run after the reads; reads never end it", async () => {
  const n = await run({perms: [{operation: "read_file", path: A}, {operation: "update_file", path: A}],
    calls: [{name: "read_file", args: {branch: BRANCH, path: A}}, {name: "update_file", args: {branch: BRANCH, path: A, content: "x"}}]});
  assert.equal(n, 2);
});

test("in a Task that also runs tests, the write does not end the run; run_tests does", async () => {
  const n = await run({role: "test", runTests: true, perms: [{operation: "read_file", path: "tests/a.test.ts"},
      {operation: "update_file", path: "tests/a.test.ts"}],
    calls: [{name: "read_file", args: {branch: BRANCH, path: "tests/a.test.ts"}},
      {name: "update_file", args: {branch: BRANCH, path: "tests/a.test.ts", content: "t"}},
      {name: "run_tests", args: {branch: BRANCH, profile: "poc-default"}}]});
  assert.equal(n, 3);
});
