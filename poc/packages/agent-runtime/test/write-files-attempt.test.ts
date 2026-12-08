/**
 * write_files single attempt (preliminary real-LLM sessions, 05/12/2026):
 * a request refused by LOCAL validation (before any Gateway request or effect)
 * does not consume the Task's single write_files; the attempt is consumed
 * atomically after local validation and before forwarding; after forwarding no
 * retry is possible (refusal, timeout or uncertain outcome); at most one
 * write-set per Task, also with concurrent calls. The local refusal category is
 * logged (adk_tool_timing.reason) without content.
 */
import assert from "node:assert/strict";
import test from "node:test";
import {BaseLlm, InMemorySessionService, Runner,
  type BaseLlmConnection, type LlmRequest, type LlmResponse} from "@google/adk";
import {createAdkSpecializedAgent} from "../src/adk-specialized-agents.ts";
import {ControlledToolError} from "../src/controlled-errors.ts";

const BRANCH = "feature/session-work";
const A = "apps/backend/src/a.ts", B = "apps/backend/src/b.ts";
const PERMS = [{operation: "read_file", path: A}, {operation: "update_file", path: A},
  {operation: "read_file", path: B}, {operation: "update_file", path: B}];
type Call = {name: string; args: Record<string, unknown>};
class Script extends BaseLlm {
  readonly requests: LlmRequest[] = [];
  readonly turns: (Call[] | string)[];
  constructor(turns: (Call[] | string)[]) { super({model: "w-attempt-scripted"}); this.turns = turns; }
  override async *generateContentAsync(request: LlmRequest): AsyncGenerator<LlmResponse, void> {
    this.requests.push(request);
    const t = this.turns[this.requests.length - 1] ?? "report";
    if (typeof t === "string") { yield {content: {role: "model", parts: [{text: t}]}}; return; }
    yield {content: {role: "model", parts: t.map((c, i) => ({functionCall: {id: `c${this.requests.length}-${i}`, name: c.name, args: c.args}}))}};
  }
  override async connect(_r: LlmRequest): Promise<BaseLlmConnection> { throw Error("no live"); }
}
const valid = (a = "new a", b = "new b"): Call => ({name: "write_files", args: {branch: BRANCH, changes: [
  {path: A, operation: "update_file", content: a}, {path: B, operation: "update_file", content: b}]}});

function gateway(opts: {fail?: ControlledToolError; delayMs?: number; unchanged?: string[]} = {}) {
  const forwarded: unknown[] = [];
  return {forwarded, client: {
    supportsBatchReads: false, supportsBatchWrites: true,
    invoke: async () => ({provider: "gitea", performed: true}),
    // Local client check (as GatewayControlledToolClient.checkWriteSet): content equal to the read file is refused.
    checkWriteSet(changes: {path: string; content: string}[]) {
      for (const c of changes) if ((opts.unchanged ?? []).includes(c.content))
        throw new ControlledToolError("invalid_tool_call", `The new content of ${c.path} is identical to the file read: every signed file must change`,
          {reason: "write_set_unchanged_content"});
    },
    writeFiles: async (_b: string, changes: {path: string; operation: string}[]) => {
      forwarded.push(changes);
      if (opts.delayMs) await new Promise(r => setTimeout(r, opts.delayMs));
      if (opts.fail) throw opts.fail;
      return {commit_sha: "c".repeat(40), files: changes.map(c => ({path: c.path, operation: c.operation}))};
    }
  }};
}
async function run(turns: (Call[] | string)[], gw = gateway()) {
  const model = new Script(turns), logs: Record<string, unknown>[] = [], outcomes: unknown[] = [];
  const built = createAdkSpecializedAgent({role: "backend" as never, model, gatewayClient: gw.client as never,
    trustedBranch: BRANCH, trustedTaskPaths: [A, B], trustedFilePermissions: PERMS as never, batchWrites: true,
    onToolOutcome: (o: unknown) => outcomes.push(o)} as never);
  const orig = process.stdout.write.bind(process.stdout);
  (process.stdout as {write: unknown}).write = (chunk: unknown, ...rest: unknown[]) => {
    const s = String(chunk);
    if (s.includes('"tool":"write_files"')) { logs.push(JSON.parse(s)); return true; }
    return (orig as (...a: unknown[]) => boolean)(chunk, ...rest);
  };
  try {
    const sessionService = new InMemorySessionService();
    const runner = new Runner({appName: "w", agent: built.agent, sessionService});
    await sessionService.createSession({appName: "w", userId: "u", sessionId: "s"});
    for await (const _ of runner.runAsync({userId: "u", sessionId: "s", newMessage: {role: "user", parts: [{text: "task"}]}})) { /* drain */ }
  } finally { (process.stdout as {write: unknown}).write = orig; }
  return {model, logs, forwarded: gw.forwarded, outcomes};
}

test("a locally invalid write-set (duplicate path) is refused without consuming the attempt; the corrected one succeeds", async () => {
  const dup: Call = {name: "write_files", args: {branch: BRANCH, changes: [
    {path: A, operation: "update_file", content: "x"}, {path: A, operation: "update_file", content: "y"}]}};
  const r = await run([[dup], [valid()]]);
  assert.equal(r.forwarded.length, 1);
  assert.deepEqual(r.logs.map(l => [l.success, l.reason ?? null, l.attempt_consumed]),
    [[false, "write_set_duplicate_path", false], [true, null, true]]);
  assert.equal(r.model.requests.length, 2, "the successful write-set ends the run");
});

test("unchanged content (client local check) is refused without consuming the attempt", async () => {
  const r = await run([[valid("old a", "new b")], [valid()]], gateway({unchanged: ["old a"]}));
  assert.equal(r.forwarded.length, 1);
  assert.deepEqual(r.logs.map(l => [l.success, l.reason ?? null, l.attempt_consumed]),
    [[false, "write_set_unchanged_content", false], [true, null, true]]);
});

test("write-sets not matching the signed grant are refused and never forwarded", async () => {
  const cases: [Call, string][] = [
    [{name: "write_files", args: {branch: BRANCH, changes: [
      {path: A, operation: "create_file", content: "x"}, {path: B, operation: "update_file", content: "y"}]}}, "operation_not_granted"],
    [{name: "write_files", args: {branch: BRANCH, changes: [
      {path: A, operation: "update_file", content: "x"}, {path: "security/src/auth.ts", operation: "update_file", content: "y"}]}}, "rejected"],
    [{name: "write_files", args: {branch: "feature/other", changes: [
      {path: A, operation: "update_file", content: "x"}, {path: B, operation: "update_file", content: "y"}]}}, "rejected"]
  ];
  for (const [call, expected] of cases) {
    const r = await run([[call], "report"]);
    assert.equal(r.forwarded.length, 0, JSON.stringify(call.args));
    // Refused either by the declared schema (path enum, branch literal) before
    // execution, or by the tool's local validation with its category.
    if (expected !== "rejected") assert.equal(r.logs[0]?.reason, expected);
    assert.ok(r.logs.every(l => l.success === false && l.attempt_consumed === false));
  }
});

test("two valid write-sets in the same model response (concurrent): exactly one is forwarded", async () => {
  const r = await run([[valid("a1", "b1"), valid("a2", "b2")], "report"], gateway({delayMs: 20}));
  assert.equal(r.forwarded.length, 1);
  const reasons = r.logs.map(l => l.reason ?? null).sort();
  assert.deepEqual(reasons, [null, "write_set_already_used"]);
});

test("two valid write-sets in successive turns: the second is refused", async () => {
  // A first forwarded write that the Gateway refuses: the run continues, the retry is refused.
  const r = await run([[valid()], [valid("a2", "b2")], "report"],
    gateway({fail: new ControlledToolError("authorization_denied", "Policy rejected", {reason: "policy_denied"})}));
  assert.equal(r.forwarded.length, 1);
  assert.deepEqual(r.logs.map(l => [l.reason ?? null, l.attempt_consumed]), [["policy_denied", true], ["write_set_already_used", false]]);
});

test("no retry after an uncertain outcome (timeout after forwarding)", async () => {
  const r = await run([[valid()], [valid()], "report"],
    gateway({fail: new ControlledToolError("tool_unavailable", "Gateway write batch prepare is unavailable: timeout", {reason: "upstream_unavailable"})}));
  assert.equal(r.forwarded.length, 1);
  assert.deepEqual(r.logs.map(l => [l.error_kind, l.reason ?? null, l.attempt_consumed]),
    [["tool_unavailable", "upstream_unavailable", true], ["invalid_tool_call", "write_set_already_used", false]]);
});

test("only local refusals before any forwarding carry the recoverable marker", async () => {
  const marked = (outcomes: unknown[]) => (outcomes as {payload: {ok: boolean}; localRefusal?: {call: number; reason: string}}[])
    .filter(o => !o.payload.ok).map(o => o.localRefusal ?? null);
  // Duplicate path then unchanged content (both local, nothing forwarded yet), then a valid write-set.
  const dup: Call = {name: "write_files", args: {branch: BRANCH, changes: [
    {path: A, operation: "update_file", content: "x"}, {path: A, operation: "update_file", content: "y"}]}};
  const r1 = await run([[dup], [valid("old a", "new b")], [valid()]], gateway({unchanged: ["old a"]}));
  assert.deepEqual(marked(r1.outcomes), [
    {call: 1, reason: "write_set_duplicate_path"}, {call: 1, reason: "write_set_duplicate_path"},
    {call: 2, reason: "write_set_unchanged_content"}, {call: 2, reason: "write_set_unchanged_content"}]);
  assert.deepEqual(r1.logs.map(l => l.recoverable_local_refusal ?? false), [true, true, false]);
  // After a forwarded write-set: Gateway refusal, then write_set_already_used: never marked.
  const r2 = await run([[valid()], [valid("a2", "b2")], "report"],
    gateway({fail: new ControlledToolError("authorization_denied", "Policy rejected", {reason: "policy_denied"})}));
  assert.ok(marked(r2.outcomes).every(m => m === null));
  assert.ok(r2.logs.every(l => l.recoverable_local_refusal === undefined));
  // Timeout after forwarding: never marked.
  const r3 = await run([[valid()], [valid()], "report"],
    gateway({fail: new ControlledToolError("tool_unavailable", "Gateway write batch prepare is unavailable: timeout", {reason: "upstream_unavailable"})}));
  assert.ok(marked(r3.outcomes).every(m => m === null));
});

test("unchanged content, then a truthful text report: nothing is forwarded and the refusal stays unrecovered", async () => {
  const r = await run([[valid("old a", "new b")], "a.ts already does what the Task asks: no change made"],
    gateway({unchanged: ["old a"]}));
  assert.equal(r.forwarded.length, 0, "no write-set reaches the Gateway");
  assert.deepEqual(r.logs.map(l => [l.success, l.reason ?? null, l.attempt_consumed]),
    [[false, "write_set_unchanged_content", false]]);
  const failed = (r.outcomes as {payload: {ok: boolean}; localRefusal?: unknown}[]).filter(o => !o.payload.ok);
  assert.equal(failed.length, 2, "one failed outcome per signed write");
  assert.ok(failed.every(o => o.localRefusal), "marked recoverable, but no later commit clears it");
  assert.ok((r.outcomes as {payload: {ok: boolean}}[]).every(o => !o.payload.ok), "no write succeeded");
  assert.equal(r.model.requests.length, 2);
});

test("a valid write-set at the first call is forwarded once and ends the run", async () => {
  const r = await run([[valid()]]);
  assert.equal(r.forwarded.length, 1);
  assert.deepEqual(r.logs.map(l => [l.success, l.attempt_consumed]), [[true, true]]);
  assert.equal(r.model.requests.length, 1);
});
