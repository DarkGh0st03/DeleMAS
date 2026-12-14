/**
 * Specialist prompt contract for test integrity:
 * - the Test agent keeps the intended strength of assertions for existing
 *   tests and for tests created or modified in the session, and reports an
 *   application defect through the existing outcome of its Task shape
 *   (single-file "no change needed"; write-set ends incomplete), so the
 *   completion semantics are unchanged;
 * - the shared rule distinguishes wrong expectations about existing data or
 *   behaviour from data or behaviour that the requirement asks for;
 * - the wording is scenario-, language-, framework- and provider-neutral.
 * Instructions only: no model is called.
 */
import assert from "node:assert/strict";
import test from "node:test";
import {BaseLlm, type BaseLlmConnection, type LlmRequest, type LlmResponse} from "@google/adk";
import {createAdkSpecializedAgent} from "../src/adk-specialized-agents.ts";

class Idle extends BaseLlm {
  constructor() { super({model: "integrity-contract-offline"}); }
  override async *generateContentAsync(_r: LlmRequest): AsyncGenerator<LlmResponse, void> {
    yield {content: {role: "model", parts: [{text: "report"}]}};
  }
  override async connect(_r: LlmRequest): Promise<BaseLlmConnection> { throw Error("offline"); }
}
const read = (path: string) => ({operation: "read_file", path});
const update = (path: string) => ({operation: "update_file", path});
function prompt(role: string, permissions: {operation: string; path: string}[], batch = false): string {
  const paths = [...new Set(permissions.map(p => p.path))];
  const built = createAdkSpecializedAgent({role: role as never, model: new Idle(),
    gatewayClient: {supportsBatchReads: batch, supportsBatchWrites: batch, invoke: async () => ({})} as never,
    trustedBranch: "feature/integrity-contract", trustedTaskPaths: paths, trustedFilePermissions: permissions as never,
    ...(batch ? {batchReads: true, batchWrites: true} : {})} as never);
  return (built as {profile: {system_prompt: string}}).profile.system_prompt;
}
const TEST_SHAPE = [read("service/a.src"), read("test/a.test.js"), update("test/a.test.js")];
// A write-set needs at least two signed writes.
const TEST_SET = [...TEST_SHAPE, read("test/b.test.js"), update("test/b.test.js")];
const NEUTRAL = [/account|suspen/iu, /\bHTTP\b/u, /\b[1-5]\d\d\b/u, /\bauth(entication)?\b/iu, /\b(login|sign[ -]?in|password)\b/iu,
  /Express|Vitest|Jest|Playwright|React|TypeScript|JavaScript|Python/u, /Gemini|Claude|Anthropic|Google/u,
  /\b(apps|src|tests)\//u];
const ADDED = /^(For tests already in the repository|If a failure is caused by the application|Never change existing data, seed records)/u;

for (const batch of [false, true]) {
  test(`Test agent (${batch ? "write-set" : "single-file"}): assertion strength is preserved for every test`, () => {
    const text = prompt("test", batch ? TEST_SET : TEST_SHAPE, batch);
    assert.match(text, /For tests already in the repository and tests created or modified in this session alike, preserve the requirement and the intended strength of every assertion/u);
    assert.match(text, /Never remove, skip, loosen or broaden an assertion, or accept an unexpected error or failure as a valid outcome, only because the application currently produces it/u);
    assert.match(text, /demonstrably inconsistent with the requirement, with existing behaviour that the requirement does not change, or with the correct use of an application interface/u);
    assert.match(text, /Keep existing test cases unchanged unless the requirement changes their behaviour/u, "existing rule kept");
    const added = text.split("\n").filter(l => ADDED.test(l));
    assert.equal(added.length, 3);
    for (const line of added) for (const pattern of NEUTRAL) assert.doesNotMatch(line, pattern);
  });
}

test("Test agent reports an application defect through the existing outcome of each Task shape", () => {
  const single = prompt("test", TEST_SHAPE, false), writeSet = prompt("test", TEST_SET, true);
  assert.match(single, /do not change the test: reply that no change is needed and name the behaviour the requirement expects/u);
  assert.match(single, /If, after reading, the file to edit already does exactly what the instruction asks, do NOT write it/u, "single-file no-change semantics unchanged");
  assert.match(writeSet, /never manufacture a change: report it truthfully.*the write-set then ends incomplete, as for any file that needs no change/u);
  assert.match(writeSet, /this Task ends incomplete \(it is not a successful no-change outcome\)/u, "write-set semantics unchanged");
  assert.doesNotMatch(writeSet, /reply that no change is needed/u);
});

test("shared rule separates wrong expectations from functionality the requirement asks for", () => {
  for (const role of ["backend", "frontend", "test", "docs", "data", "devops"]) {
    const text = prompt(role, [read("x/a.src"), update("x/a.src")]);
    assert.match(text, /Never change existing data, seed records, fixtures or behaviour that the requirement does not ask to change just to make a test pass\./u);
    assert.match(text, /If a test expects existing data or behaviour that the application does not have and the requirement does not add, the test is wrong; report it\./u);
    assert.match(text, /If a test expects data, records, fields or behaviour that the requirement asks for, the test is not wrong for that reason: the application is still incomplete; report it\./u);
    assert.doesNotMatch(text, /if a test expects data or behaviour the application does not have, the test is wrong/u, `${role}: ambiguous rule removed`);
  }
});

test("only the Test agent receives the assertion-strength rules", () => {
  for (const role of ["backend", "frontend", "docs", "data", "devops"])
    assert.doesNotMatch(prompt(role, [read("x/a.src"), update("x/a.src")]), /intended strength of every assertion/u);
});
