// Console side of version-2 test-source profiles: explicit migration, change
// reporting, preview against the repository snapshot, legacy compatibility.
import test from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {mkdtempSync, rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {ConsoleAuth, hashPassword} from "../src/auth.mjs";
import {createConsoleHandler} from "../src/app.mjs";
import {defaultPolicy, validatePolicy, profileChanges, previewTestSources, repositoryDefaultPolicy,
  NPM_PROJECT_PROFILE_TEMPLATE, TEST_SOURCE_PREVIEW_LIMIT} from "../src/policy.mjs";
import {projectProfileDigest} from "../../packages/plan-contracts/src/project-profile.mjs";
import {ConsoleStore} from "../src/store.mjs";

const REPO = {owner: "thesis", name: "inventory-py", default_branch: "main", head_sha: "b".repeat(40),
  protected_branches: ["main"]};
const FILES = ["README.md", "pyproject.toml", "inventory/__init__.py", "inventory/stock.py", "inventory/api.py",
  "tests/test_stock.py", "tests/api_test.py", "tests/conftest.py", "tests/data/sample.json"];
const PY = {version: 2, roots: ["tests"], conventions: [{prefix: "test_", extension: ".py"}, {suffix: "_test", extension: ".py"}]};
const pyProfile = {version: 1, image: "python:3.12.8-slim", phases: [{name: "tests", command: "python -m pytest -q"}],
  test_sources: PY};

test("the npm template stays a version-1 profile with its historical digest", () => {
  assert.deepEqual(Object.keys(NPM_PROJECT_PROFILE_TEMPLATE.test_sources), ["roots", "suffixes"]);
  assert.equal(projectProfileDigest(NPM_PROJECT_PROFILE_TEMPLATE),
    "f24c22d1fa771cbf1d1732bfc6d879acae79ba5d8675bf4a7a8829f0c41804c0");
  // A saved policy with a version-1 profile is returned unchanged: no silent migration.
  const saved = validatePolicy(defaultPolicy(REPO), REPO);
  assert.deepEqual(saved.project_profile.test_sources, NPM_PROJECT_PROFILE_TEMPLATE.test_sources);
});

test("profile changes: version-1 wording unchanged, migration to version 2 always reported", () => {
  const v1 = structuredClone(NPM_PROJECT_PROFILE_TEMPLATE);
  const v1b = {...structuredClone(v1), test_sources: {roots: ["tests"], suffixes: [".test.ts"]}};
  assert.deepEqual(profileChanges(v1, v1b), ["Test folders: test, tests → tests",
    "Test file suffixes: .test.js, .test.ts, .spec.js, .spec.ts → .test.ts"]);
  const migrated = {...structuredClone(v1), test_sources: {version: 2, roots: ["test", "tests"], conventions: [
    {suffix: ".test", extension: ".js"}, {suffix: ".test", extension: ".ts"},
    {suffix: ".spec", extension: ".js"}, {suffix: ".spec", extension: ".ts"}]}};
  // Same decisions, but a different (explicit) profile: the change is reported.
  assert.deepEqual(profileChanges(v1, migrated), ["Test-source profile version: 1 → 2 (naming conventions)"]);
  assert.notEqual(projectProfileDigest(migrated), projectProfileDigest(v1));
  const python = validatePolicy({...defaultPolicy(REPO), project_profile: pyProfile}, REPO).project_profile;
  const changes = profileChanges(migrated, python);
  assert.ok(changes.includes("Test folders: test, tests → tests"), changes.join("\n"));
  assert.ok(changes.includes("Test file names: *.test.js, *.test.ts, *.spec.js, *.spec.ts → test_*.py, *_test.py"),
    changes.join("\n"));
  assert.ok(!changes.some(c => c.startsWith("Test-source profile version")));
  assert.deepEqual(profileChanges(python, v1).slice(-3), ["Test-source profile version: 2 → 1 (naming conventions)",
    "Test folders: tests → test, tests", "Test file names: test_*.py, *_test.py → *.test.js, *.test.ts, *.spec.js, *.spec.ts"]);
});

test("preview lists matching files, other files in the test folders and missing folders", () => {
  const p = previewTestSources(PY, FILES);
  assert.equal(p.valid, true);
  assert.equal(p.version, 2);
  assert.deepEqual(p.matched, ["tests/test_stock.py", "tests/api_test.py"]);
  assert.deepEqual(p.other_files_in_roots, ["tests/conftest.py", "tests/data/sample.json"]);
  assert.deepEqual(p.missing_roots, []);
  assert.equal(p.naming, "file names test_*.py, *_test.py");
  const go = previewTestSources({version: 2, roots: ["."], conventions: [{suffix: "_test", extension: ".go"}]},
    ["main.go", "pkg/a.go", "pkg/a_test.go", "vendor/x/b_test.go"]);
  assert.deepEqual(go.matched, ["pkg/a_test.go"]);
  assert.equal(go.roots, "anywhere in the repository");
  const missing = previewTestSources({version: 2, roots: ["tests"], conventions: [{extension: ".rs"}]}, ["src/lib.rs"]);
  assert.deepEqual(missing.missing_roots, ["tests"]);
  // Legacy profiles can be previewed too.
  assert.deepEqual(previewTestSources({roots: ["tests"], suffixes: [".test.ts"]}, ["tests/a.test.ts", "tests/b.ts"]).matched,
    ["tests/a.test.ts"]);
  // Invalid and unsupported configurations are explained, never partially applied.
  for (const bad of [{version: 2, roots: ["src"], conventions: [{extension: ".py"}]},
    {version: 2, roots: ["tests"], conventions: [{suffix: "_check", extension: ".py"}]},
    {version: 2, roots: ["tests"], conventions: [{suffix: "_test", extension: ".rb"}]},
    {version: 2, roots: [".", "tests"], conventions: [{suffix: "_test", extension: ".go"}]},
    {version: 2, roots: ["vendor"], conventions: [{suffix: "_test", extension: ".go"}]}, null, "tests/**/*.py"]) {
    const r = previewTestSources(bad, FILES);
    assert.equal(r.valid, false, JSON.stringify(bad));
    assert.match(r.error, /test/u);
  }
  const many = previewTestSources(PY, Array.from({length: 450}, (_, i) => `tests/test_${i}.py`));
  assert.equal(many.matched_count, 450);
  assert.equal(many.matched.length, TEST_SOURCE_PREVIEW_LIMIT);
});

test("a repository-declared version-2 profile is used only as validated data", async () => {
  const read = async () => JSON.stringify(pyProfile);
  const {policy, source} = await repositoryDefaultPolicy(REPO, read);
  assert.equal(source, "repository");
  assert.deepEqual(policy.project_profile.test_sources, PY);
  const bad = await repositoryDefaultPolicy(REPO, async () =>
    JSON.stringify({...pyProfile, test_sources: {version: 2, roots: ["src"], conventions: [{extension: ".py"}]}}));
  assert.equal(bad.source, "default (repository test profile not valid)");
  assert.deepEqual(Object.keys(bad.policy.project_profile.test_sources), ["roots", "suffixes"]);
});

class FakeGitea {
  org = "thesis";
  async listRepositories() { return [{owner: "thesis", name: REPO.name, default_branch: "main"}]; }
  async repositoryDetail(name) {
    if (name !== REPO.name) { const e = Error("missing"); e.status = 404; throw e; }
    return structuredClone(REPO);
  }
  async repositoryTree(name, sha) {
    assert.equal(name, REPO.name); assert.equal(sha, REPO.head_sha);
    return {files: [...FILES], directories: ["", "inventory", "tests", "tests/data"]};
  }
  async fileText() { return undefined; }
}

test("API: preview is read-only, saving a version-2 profile is explicit and validated", async (t) => {
  const dir = mkdtempSync(join(tmpdir(), "console-ts-"));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  let handler;
  const server = createServer((req, res) => handler(req, res));
  await new Promise(r => server.listen(0, "127.0.0.1", r));
  t.after(() => server.close());
  const port = server.address().port;
  handler = createConsoleHandler({auth: new ConsoleAuth({users: {engineer: hashPassword("correct-horse")}}),
    gitea: new FakeGitea(), store: new ConsoleStore(join(dir, "console")),
    health: async () => ({ready: true, checks: []}), port});
  const call = (method, path, {body, cookie} = {}) => fetch(`http://127.0.0.1:${port}${path}`, {method,
    headers: {...(body ? {"content-type": "application/json"} : {}), ...(method === "GET" ? {} : {"x-console-request": "1"}),
      ...(cookie ? {cookie} : {})}, ...(body ? {body: JSON.stringify(body)} : {})});
  assert.equal((await call("POST", `/api/repos/${REPO.name}/test-sources/preview`, {body: {test_sources: PY}})).status, 401);
  const login = await call("POST", "/api/login", {body: {username: "engineer", password: "correct-horse"}});
  const cookie = login.headers.get("set-cookie").split(";")[0];
  const preview = await (await call("POST", `/api/repos/${REPO.name}/test-sources/preview`,
    {cookie, body: {test_sources: PY}})).json();
  assert.equal(preview.head_sha, REPO.head_sha);
  assert.deepEqual(preview.matched, ["tests/test_stock.py", "tests/api_test.py"]);
  // Preview saved nothing: the repository still uses the default (version-1) profile.
  let detail = await (await call("GET", `/api/repos/${REPO.name}`, {cookie})).json();
  assert.equal(detail.policy_source, "default");
  assert.deepEqual(Object.keys(detail.policy.project_profile.test_sources), ["roots", "suffixes"]);
  // Explicit Engineer save of a version-2 profile.
  const saved = await call("PUT", `/api/repos/${REPO.name}/policy`, {cookie,
    body: {...defaultPolicy(REPO), project_profile: pyProfile}});
  assert.equal(saved.status, 200);
  detail = await (await call("GET", `/api/repos/${REPO.name}`, {cookie})).json();
  assert.deepEqual(detail.policy.project_profile.test_sources, PY);
  const invalid = await call("PUT", `/api/repos/${REPO.name}/policy`, {cookie,
    body: {...defaultPolicy(REPO), project_profile: {...pyProfile,
      test_sources: {version: 2, roots: ["tests"], conventions: [{pattern: "test_.*", extension: ".py"}]}}}});
  assert.equal(invalid.status, 400);
  assert.match((await invalid.json()).error, /Invalid test profile/u);
  // The review-tree script is served from the static allow-list.
  assert.equal((await call("GET", "/review-tree.js")).status, 200);
});
