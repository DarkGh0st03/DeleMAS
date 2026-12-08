/**
 * Specialist prompt contract after the generalization review:
 * - no instruction derived from a demonstration scenario (filter widgets,
 *   'All' options, case-insensitive partial matching, filter layout, named
 *   domain fields) for any role or Task shape;
 * - implementation-correctness guidance is language-neutral but keeps its
 *   constraints (types where applicable, interfaces and contracts, imports
 *   and dependencies, valid syntax, repository conventions);
 * - the Frontend visual-consistency requirement and the styling Task are
 *   preserved, with both alternatives (separate styling file, or styling
 *   inside the components) and the existing no-change / write-set semantics.
 * These tests check the instructions given to the model only.
 */
import assert from "node:assert/strict";
import test from "node:test";
import {BaseLlm, type BaseLlmConnection, type LlmRequest, type LlmResponse} from "@google/adk";
import {createAdkSpecializedAgent} from "../src/adk-specialized-agents.ts";

const BRANCH = "feature/generalization-contract";
class Idle extends BaseLlm {
  constructor() { super({model: "generalization-contract-offline"}); }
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
    trustedBranch: BRANCH, trustedTaskPaths: paths, trustedFilePermissions: permissions as never,
    ...(batch ? {batchReads: true, batchWrites: true} : {})} as never);
  return (built as {profile: {system_prompt: string}}).profile.system_prompt;
}
const PAGE = "web/src/pages/list.view", STYLE = "web/src/styles/app.style", OTHER = "web/src/pages/other.view";
const SRC_A = "service/a.src", SRC_B = "service/b.src", DEF = "service/defs.src";
const shapes: Record<string, {operation: string; path: string}[][]> = {
  frontend: [[read(STYLE), read(OTHER), read(PAGE), update(PAGE)], [read(PAGE), read(OTHER), read(STYLE), update(STYLE)],
    [read(PAGE), read(STYLE), update(PAGE), update(STYLE)]],
  backend: [[read(DEF), read(SRC_A), update(SRC_A)], [read(SRC_A), read(SRC_B), update(SRC_A), update(SRC_B)]],
  test: [[read(SRC_A), read("test/a.test.js"), update("test/a.test.js")]],
  docs: [[read(SRC_A), read("README.md"), update("README.md")]],
  data: [[read(SRC_A), read("data/seed.json"), update("data/seed.json")]],
  devops: [[read("Dockerfile"), update("Dockerfile")]]
};
const SCENARIO = [/department/iu, /\bstatus, role\b/iu, /'All'|"All"|\ball option/iu, /case-insensitiv/iu,
  /partial text/iu, /in one row/iu, /above the list/iu, /placeholder/iu, /free-text search/iu, /\bselect with\b/iu];
const TECHNOLOGY = [/TypeScript/u, /Tailwind/iu, /\bReact\b/u, /\bVitest\b/u];

test("no role or Task shape carries demonstration-scenario rules or a fixed language", () => {
  for (const [role, list] of Object.entries(shapes)) for (const permissions of list) for (const batch of [false, true]) {
    const text = prompt(role, permissions, batch);
    for (const pattern of [...SCENARIO, ...TECHNOLOGY])
      assert.doesNotMatch(text, pattern, `${role} ${batch ? "batch" : "single"}: ${pattern}`);
  }
});

test("application roles keep language-neutral correctness constraints", () => {
  for (const role of ["backend", "frontend", "docs", "data", "devops"]) for (const batch of [false, true]) {
    const permissions = batch ? shapes[role]!.at(-1)! : shapes[role]![0]!;
    const text = prompt(role, permissions, batch);
    assert.match(text, /check that the proposed code (of every file )?is valid for its language and consistent with the approved source you have read/u);
    assert.match(text, /types \(where the language has them\), interfaces and contracts, function signatures, imports and dependencies, and the repository's conventions/u);
    assert.match(text, /use only enumeration, union or constant values that the source defines/u);
    assert.match(text, /Do not guess a type, interface, imported symbol, dependency or constant value/u);
  }
  assert.match(prompt("test", shapes.test![0]!), /File locations in compiler or test diagnostics do not grant file read or update permissions/u);
});

test("Frontend keeps the mandatory visual-consistency requirement in every Task shape", () => {
  for (const permissions of shapes.frontend!) for (const batch of [false, true]) {
    const text = prompt("frontend", permissions, batch);
    assert.match(text, /New or changed UI must look like the rest of the application/u);
    assert.match(text, /study how the files you read style the existing screens/u);
    assert.match(text, /typography, colours, spacing, dimensions, borders, layout and interaction states/u);
    assert.match(text, /Never leave new controls with the browser's default appearance where the existing screens style theirs/u);
    assert.match(text, /In a styling Task/u);
    assert.match(text, /reuse the existing variables or tokens/u);
    assert.match(text, /keep every existing rule and never change the look of the other screens/u);
    assert.match(text, /When the look is defined inside the components themselves .* the component edit itself must make the new elements visually consistent/u);
    assert.match(text, /visible, associated label/u);
    assert.match(text, /follows the requirement and the existing screens: do not add behaviour the requirement does not ask for/u);
  }
});

test("styling Task: single-file keeps the verified no-change outcome; a write-set never promises it", () => {
  const single = prompt("frontend", shapes.frontend![1]!, true);
  assert.match(single, /if the existing rules already make them consistent, no change is needed \(report it\)/u);
  assert.match(single, /This is a valid outcome that the Orchestrator takes into account/u);
  const writeSet = prompt("frontend", shapes.frontend![2]!, true);
  assert.doesNotMatch(writeSet, /no change is needed \(report it\)/u);
  assert.doesNotMatch(writeSet, /This is a valid outcome that the Orchestrator takes into account/u);
  assert.match(writeSet, /Add only what the new or changed elements need\./u);
  assert.match(writeSet, /complete ONLY after a successful write_files/u);
});

test("Backend follows existing conventions instead of assumed matching rules", () => {
  const text = prompt("backend", shapes.backend![0]!);
  assert.match(text, /follow the conventions of the existing ones you read/u);
  assert.match(text, /matching, filtering and sorting semantics follow the requirement and the existing behaviour, never assumptions/u);
  assert.doesNotMatch(prompt("test", shapes.test![0]!), /New or changed UI must look like/u);
});
