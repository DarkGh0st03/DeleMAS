// Campaign 2 scripted workloads (experimental branch): authorization scopes of
// the scripted proposal and their expansion into exact Child permissions.
import {test} from "node:test";
import assert from "node:assert/strict";
import {scriptedProposal, SCRIPTED_SCOPES} from "../src/scripted-planner-model.mjs";
import {simulatedExecutionPlan, directoryPath} from "../src/scripted-execution-models.mjs";
import {giteaPermissionCovers} from "../../packages/plan-contracts/src/gitea-permission-containment.mjs";

const FILES = ["apps/backend/src/users/user.controller.ts", "apps/backend/src/users/user.model.ts",
  "packages/shared/src/account-status.ts", "README.md"];
const DIRS = ["", "apps", "apps/backend", "apps/backend/src", "apps/backend/src/users",
  "packages", "packages/shared", "packages/shared/src"];
const REPO = "gitea://gitea.local/thesis/demo";
const B = REPO + "/branches/feature%2Fs-000000000000";
const uri = p => p.resource_type === "repository" ? REPO : p.resource_type === "branch" ? B :
  `${B}/${p.resource_type === "directory" ? "directories" : "files"}${p.path ? "/" + p.path.split("/").map(encodeURIComponent).join("/") : ""}`;

test("scripted scopes: exact, directory, mixed and shared ancestor grants", () => {
  assert.deepEqual(SCRIPTED_SCOPES, ["exact", "directory", "mixed", "ancestor"]);
  const kinds = scope => scriptedProposal(FILES, [], scope, DIRS).requested_permissions.slice(3)
    .map(p => `${p.operation}:${p.resource_type}:${p.path}`);
  assert.equal(kinds("exact").filter(k => k.includes(":directory:")).length, 0);
  assert.deepEqual(kinds("directory"), ["read_file:directory:apps/backend/src/users", "update_file:directory:apps/backend/src/users",
    "read_file:directory:packages/shared/src", "update_file:directory:packages/shared/src",
    "read_file:file:README.md", "update_file:file:README.md"]);
  assert.ok(kinds("mixed").includes("read_file:directory:apps/backend/src/users"));
  assert.ok(kinds("mixed").includes("update_file:file:apps/backend/src/users/user.model.ts"));
  assert.ok(kinds("ancestor").includes("read_file:directory:apps"));
  // Root-level files and unknown directories never become directory grants.
  for (const s of SCRIPTED_SCOPES) assert.ok(kinds(s).includes("read_file:file:README.md"));
  assert.throws(() => scriptedProposal(FILES, [], "everything", DIRS));
});

for (const scope of ["directory", "mixed", "ancestor"]) {
  test(`scope ${scope}: every Task permission is an exact file covered by the approved Root`, () => {
    const approved = scriptedProposal(FILES, [], scope, DIRS).requested_permissions
      .map(p => ({resource: uri(p), operation: p.operation}));
    const plan = simulatedExecutionPlan(approved, "s-000000000000", {roots: ["tests"], suffixes: [".test.ts"]},
      {batchWrites: true, scopeFiles: FILES});
    const perms = plan.tasks.flatMap(t => t.permissions).filter(p => p.operation !== "run_tests");
    assert.ok(perms.length >= 2 * FILES.length - 1);
    for (const p of perms) {
      assert.match(p.resource, /\/files\//u);
      assert.ok(approved.some(a => giteaPermissionCovers(a, p)), p.resource + " not covered");
    }
    // The same files are worked on in every scope.
    const touched = new Set(perms.filter(p => p.operation === "update_file").map(p => p.resource.split("/files/")[1]));
    assert.equal(touched.size, FILES.length);
  });
}

test("directoryPath parses directory URIs only", () => {
  assert.equal(directoryPath(`${B}/directories/apps/backend`), "apps/backend");
  assert.equal(directoryPath(`${B}/directories`), "");
  assert.equal(directoryPath(`${B}/files/README.md`), undefined);
});
