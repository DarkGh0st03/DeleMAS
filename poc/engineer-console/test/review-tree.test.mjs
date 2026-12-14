// Hierarchical permission review: presentation only. These tests check that
// every interaction yields a subset of the proposal ids, and that the signed
// grant built from those ids is exactly the selected canonical pairs.
import test from "node:test";
import assert from "node:assert/strict";
import {selectAuthorityOnlyGrant, AUTHORITY_ONLY_SCHEMA} from
  "../../packages/plan-contracts/src/authority-only-approval.mjs";
import "../public/review-tree.js";

const T = globalThis.ReviewTree;
const OPS = new Set(["create_branch", "create_pull_request", "read_repository", "read_file", "update_file",
  "create_file", "run_tests", "list_directory"]);
const repository = {authority: "gitea.local", owner: "thesis", repository: "sample-app"};
const branch = "feature/s-1";
const root = "gitea://gitea.local/thesis/sample-app";
const B = root + "/branches/feature%2Fs-1";
const F = path => B + "/files/" + path.split("/").map(encodeURIComponent).join("/");
const D = path => B + "/directories" + (path ? "/" + path : "");

const pairs = [
  {resource: root, operation: "create_branch"},
  {resource: root, operation: "create_pull_request"},
  {resource: B, operation: "run_tests"},
  {resource: F("src/users/user.service.ts"), operation: "read_file"},
  {resource: F("src/users/user.service.ts"), operation: "update_file"},
  {resource: F("src/users/user.routes.ts"), operation: "read_file"},
  {resource: F("src/api/client.ts"), operation: "update_file"},
  {resource: F("tests/users.test.ts"), operation: "create_file"},
  {resource: D("docs"), operation: "read_file"},
  {resource: F("README.md"), operation: "update_file"}
];
// The ids the review host assigns: position in the proposal.
const proposalPermissions = pairs.map((p, i) => ({id: "permission-" + (i + 1), ...p}));
const proposal = {schema_version: AUTHORITY_ONLY_SCHEMA, session_id: "s-1", repository, branch,
  base_revision: "a".repeat(40), requirement: "r", requested_permissions: structuredClone(pairs)};

/** What the approval server does with the submitted ids. */
function signedPairs(ids) {
  const rows = proposal.requested_permissions.map((row, i) => ({id: "permission-" + (i + 1), row}));
  const set = new Set(ids);
  return selectAuthorityOnlyGrant(proposal, rows.filter(r => set.has(r.id)).map(r => r.row),
    {allowedOperations: OPS}).permissions;
}
const pairOf = id => { const p = proposalPermissions.find(x => x.id === id); return {resource: p.resource, operation: p.operation}; };
const sorted = list => [...list].sort((a, b) => JSON.stringify([a.resource, a.operation])
  .localeCompare(JSON.stringify([b.resource, b.operation]), "en"));
const allIds = proposalPermissions.map(p => p.id);

test("tree places every proposal permission exactly once", () => {
  const t = T.build(proposalPermissions);
  assert.equal(t.total, pairs.length);
  const seen = T.permissionsUnder(t, "root");
  assert.deepEqual([...seen].sort(), [...allIds].sort());
  assert.deepEqual(T.permissionsUnder(t, "g:repository").sort(), ["permission-1", "permission-2"]);
  assert.deepEqual(T.permissionsUnder(t, "g:branch"), ["permission-3"]);
  assert.equal(t.nodes.get("g:branch").label, "Work branch feature/s-1");
  assert.deepEqual(T.permissionsUnder(t, "f:src/users/user.service.ts"), ["permission-4", "permission-5"]);
  // Repository and branch groups come first, in a fixed order.
  assert.deepEqual(t.root.children.map(n => n.id), ["g:repository", "g:branch", "d:"]);
  // Directories first, then files, by name.
  assert.deepEqual(t.nodes.get("d:").children.map(n => n.id), ["d:docs", "d:src", "d:tests", "f:README.md"]);
});

test("single-child directory chains are compacted without changing membership", () => {
  const t = T.build([
    {id: "permission-1", resource: F("apps/backend/src/users/a.ts"), operation: "read_file"},
    {id: "permission-2", resource: F("apps/backend/src/users/b.ts"), operation: "update_file"},
    {id: "permission-3", resource: F("apps/web/x.ts"), operation: "read_file"}]);
  const apps = t.nodes.get("d:apps");
  assert.deepEqual(apps.children.map(n => [n.id, n.label]),
    [["d:apps/backend/src/users", "backend/src/users"], ["d:apps/web", "web"]]);
  assert.ok(!t.nodes.has("d:apps/backend") && !t.nodes.has("d:apps/backend/src"));
  assert.deepEqual(T.permissionsUnder(t, "d:apps/backend/src/users"), ["permission-1", "permission-2"]);
  assert.deepEqual(T.permissionsUnder(t, "root").sort(), ["permission-1", "permission-2", "permission-3"]);
  // A directory holding an explicit directory-scoped permission is never merged away.
  const t2 = T.build([{id: "p1", resource: D("lib"), operation: "read_file"},
    {id: "p2", resource: F("lib/core/x.py"), operation: "read_file"}]);
  assert.deepEqual(t2.nodes.get("d:lib").scopePermissions, ["p1"]);
  assert.deepEqual(t2.nodes.get("d:lib").children.map(n => n.id), ["d:lib/core"]);
});

test("explicit directory-scoped permission is shown on its directory, grouping nodes add nothing", () => {
  const t = T.build(proposalPermissions);
  const docs = t.nodes.get("d:docs");
  assert.deepEqual(docs.scopePermissions, ["permission-9"]);
  assert.equal(t.permissions.get("permission-9").scope, "directory");
  // src/ is only a grouping node: no directory permission of its own.
  assert.deepEqual(t.nodes.get("d:src").scopePermissions, []);
  const only = T.setNode(t, "d:src", true, new Set());
  assert.deepEqual([...only].sort(), ["permission-4", "permission-5", "permission-6", "permission-7"]);
  // Signing the src/ group yields exactly those four file pairs, no directory grant.
  const signed = signedPairs([...only]);
  assert.deepEqual(signed, sorted([...only].map(pairOf)));
  assert.ok(signed.every(p => p.resource.includes("/files/")));
  // A whole-branch directory scope attaches to the Files root.
  const t2 = T.build([{id: "permission-1", resource: D(""), operation: "list_directory"}]);
  assert.deepEqual(t2.nodes.get("d:").scopePermissions, ["permission-1"]);
  assert.equal(t2.permissions.get("permission-1").label, "(entire branch)");
});

test("group selection, deselection and indeterminate state", () => {
  const t = T.build(proposalPermissions);
  let sel = new Set(allIds);
  sel = T.setNode(t, "d:src/users", false, sel);
  assert.equal(T.nodeState(t, "d:src/users", sel).state, "unchecked");
  assert.equal(T.nodeState(t, "d:src", sel).state, "indeterminate");
  assert.deepEqual(T.nodeState(t, "d:src", sel), {total: 4, selected: 1, state: "indeterminate"});
  assert.equal(T.nodeState(t, "d:tests", sel).state, "checked");
  sel = T.setPermission(t, "permission-5", true, sel);
  assert.equal(T.nodeState(t, "f:src/users/user.service.ts", sel).state, "indeterminate");
  const states = T.states(t, sel);
  for (const id of t.nodes.keys()) {
    if (id === "root") continue;
    const {state, total, selected} = T.nodeState(t, id, sel);
    assert.deepEqual(states.get(id), {state, total, selected}, id);
  }
  assert.throws(() => T.setPermission(t, "permission-999", true, sel), /not a proposed permission/);
  sel = T.setNode(t, "root", false, sel);
  assert.equal(sel.size, 0);
  assert.equal(T.nodeState(t, "root", sel).state, "unchecked");
});

test("selected ids sign exactly the selected canonical pairs", () => {
  const t = T.build(proposalPermissions);
  let sel = new Set(allIds);
  sel = T.setNode(t, "d:tests", false, sel);
  sel = T.setPermission(t, "permission-5", false, sel);
  const ids = T.selectedIds(t, sel);
  assert.deepEqual(ids, allIds.filter(id => id !== "permission-8" && id !== "permission-5"));
  assert.deepEqual(signedPairs(ids), sorted(ids.map(pairOf)));
  // The summary lists the same pairs, nothing more.
  const sum = T.summary(t, sel);
  assert.equal(sum.selected, ids.length); assert.equal(sum.removed, 2);
  assert.deepEqual(sorted(sum.operations.flatMap(g => g.items.map(i => ({resource: i.resource, operation: g.operation})))),
    sorted(ids.map(pairOf)));
  assert.equal(sum.directoryScoped, 1);
});

test("filtering and collapsing never change the selection; bulk actions affect only visible rows", () => {
  const t = T.build(proposalPermissions);
  const sel = new Set(allIds);
  const visible = T.filterIds(t, {query: "users"});
  assert.deepEqual([...visible].sort(), ["permission-4", "permission-5", "permission-6", "permission-8"]);
  assert.deepEqual([...T.filterIds(t, {query: "users read"})].sort(), ["permission-4", "permission-6"]);
  assert.deepEqual([...T.filterIds(t, {kind: "create"})], ["permission-8"]);
  assert.deepEqual([...T.filterIds(t, {kind: "update"})].sort(), ["permission-10", "permission-5", "permission-7"]);
  assert.deepEqual([...T.filterIds(t, {query: "directory-scope"})], ["permission-9"]);
  assert.equal(T.filterIds(t, {}).size, pairs.length);
  // Deselect everything that is visible: hidden permissions keep their state.
  const after = T.setNode(t, "root", false, sel, visible);
  assert.deepEqual(T.selectedIds(t, after), allIds.filter(id => !visible.has(id)));
  assert.equal(T.nodeState(t, "d:src", after, visible).state, "unchecked");
  assert.equal(T.nodeState(t, "d:src", after).state, "indeterminate");
  // States are computed over visible ids only while filtering.
  assert.equal(T.states(t, after, visible).get("g:repository").state, "empty");
});

test("canonical resources and operations are preserved verbatim", () => {
  const odd = [
    {id: "permission-1", resource: F("src/a b/ü.ts"), operation: "read_file"},
    {id: "permission-2", resource: F("src/a b/ü.ts"), operation: "update_file"}
  ];
  const t = T.build(odd);
  assert.equal(t.permissions.get("permission-1").label, "src/a b/ü.ts");
  assert.equal(t.permissions.get("permission-1").resource, odd[0].resource);
  assert.ok(t.nodes.has("d:src/a b"));
  // Unknown shapes are kept visible, never dropped or reinterpreted.
  const t2 = T.build([{id: "x", resource: "s3://bucket/k", operation: "read_file"}]);
  assert.deepEqual(T.permissionsUnder(t2, "g:other"), ["x"]);
  assert.throws(() => T.build([{id: "a", resource: root, operation: "create_branch"},
    {id: "a", resource: root, operation: "create_pull_request"}]), /unique/);
});

test("large proposal: 256 permissions over a deep tree stay exact and fast", () => {
  const list = [], big = [];
  for (let i = 0; list.length < 256; i++) {
    const path = `pkg${i % 7}/mod${i % 5}/sub${i % 3}/file${i}.py`;
    list.push({resource: F(path), operation: "read_file"});
    if (list.length < 256) list.push({resource: F(path), operation: "update_file"});
  }
  list.forEach((p, i) => big.push({id: "permission-" + (i + 1), ...p}));
  const started = performance.now();
  const t = T.build(big);
  let sel = new Set(big.map(p => p.id));
  for (let k = 0; k < 50; k++) {
    sel = T.setNode(t, "d:pkg3", k % 2 === 0, sel);
    T.states(t, sel, T.filterIds(t, {query: "mod2"}));
  }
  const ms = performance.now() - started;
  assert.ok(ms < 2000, `took ${ms} ms`);
  assert.equal(T.permissionsUnder(t, "root").length, 256);
  sel = T.setNode(t, "d:pkg3", false, new Set(big.map(p => p.id)));
  const expected = big.filter(p => !p.resource.includes("/files/pkg3/")).map(p => p.id);
  assert.deepEqual(T.selectedIds(t, sel), expected);
});

test("standalone review enables signing for any non-empty selection (no client-only bound)", async () => {
  const {readFileSync} = await import("node:fs");
  const app = readFileSync(new URL("../public/app.js", import.meta.url), "utf8");
  // Standalone DeleMAS has no server-side approval cap: the page must not invent one.
  assert.doesNotMatch(app, /MAX_APPROVED_PERMISSIONS/u);
  assert.match(app, /\$\("rv-approve"\)\.disabled = ids\.length === 0;/u);
  // The submitted ids come from the tree selection, never from page elements.
  assert.match(app, /const ids = ReviewTree\.selectedIds\(review\.tree, review\.selected\);\n  const password/u);
});
