/**
 * One-time semantics of the optional initial repository
 * (deploy/bootstrap/initial-repository.mjs) against an in-memory Gitea.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {mkdtempSync, writeFileSync, readFileSync, statSync, existsSync, readdirSync} from "node:fs";
import {tmpdir} from "node:os";
import {join, dirname} from "node:path";
import {fileURLToPath} from "node:url";
import {ensureInitialRepositoryOnce, initialRepositoryAction, MARKER_FILE,
  InitialRepositoryProtectionError} from "../../../deploy/bootstrap/initial-repository.mjs";

const root = join(dirname(fileURLToPath(import.meta.url)), "../../..");
const BASELINE = "a".repeat(40), ON_TOP = "b".repeat(40), OTHER = "c".repeat(40);
const CFG = {GITEA_ORG: "org", GITEA_REPOSITORY: "sample", GITEA_SOURCE_REPO: "https://github.com/someone/sample",
  GITEA_GATEWAY_USER: "gateway", GITEA_RUNNER_USER: "test-runner"};

/** Minimal Gitea API: repositories of one organisation. */
function fakeGitea({cloneFails = false, partialOnFailure = false, deleteFails = false, protectionFails = 0,
  defaultBranch = "main", head = BASELINE, history = [BASELINE], noBranch = false} = {}) {
  const repos = new Map(), calls = [];
  let protectionFailures = protectionFails;
  const fail = (status, text) => { throw Object.assign(Error(`HTTP ${status}: ${text}`), {status}); };
  const call = async (method, path, {body, ok = [200]} = {}) => {
    calls.push(`${method} ${path.split("?")[0]}`);
    const m = /^\/repos\/org\/([^/]+)(\/.*)?$/u.exec(path);
    const reply = (status, json) => ok.includes(status) ? {status, json} : fail(status, path);
    if (method === "POST" && path === "/repos/migrate") {
      if (cloneFails) {
        if (partialOnFailure) repos.set(body.repo_name, {branch: defaultBranch, head, history, protections: new Set(), collaborators: {}});
        return fail(500, "clone failed");
      }
      repos.set(body.repo_name, {branch: defaultBranch, head: noBranch ? undefined : head, history,
        protections: new Set(), collaborators: {}});
      return reply(201, {});
    }
    const repo = m && repos.get(m[1]);
    const rest = m?.[2] ?? "";
    if (method === "GET" && m && !rest) return repo ? reply(200, {default_branch: repo.branch}) : reply(404);
    if (!repo) return reply(404);
    if (method === "DELETE" && !rest) { if (deleteFails) fail(500, "delete"); repos.delete(m[1]); return reply(204); }
    if (method === "GET" && rest.startsWith("/branches/")) {
      const b = decodeURIComponent(rest.slice(10));
      return b === repo.branch && repo.head ? reply(200, {commit: {id: repo.head}}) : reply(404);
    }
    if (method === "GET" && rest.startsWith("/commits")) return reply(200, repo.history.map(sha => ({sha})));
    if (method === "GET" && rest.startsWith("/branch_protections/"))
      return repo.protections.has(decodeURIComponent(rest.slice(20))) ? reply(200, {}) : reply(404);
    if (method === "POST" && rest === "/branch_protections") {
      if (protectionFailures-- > 0) fail(500, "protection");
      repo.protections.add(body.branch_name); return reply(201, {});
    }
    if (method === "PUT" && rest.startsWith("/collaborators/")) {
      repo.collaborators[rest.slice(15)] = body.permission; return reply(204);
    }
    return fail(400, `unexpected ${method} ${path}`);
  };
  return {repos, calls, call};
}

const configDir = ({existing = false} = {}) => {
  const dir = mkdtempSync(join(tmpdir(), "delemas-initial-repo-"));
  if (existing) writeFileSync(join(dir, "gitea.env"), "GITEA_OWNER=org\n");
  return dir;
};
const run = (dir, gitea, cfg = CFG) => ensureInitialRepositoryOnce({cfg, configDir: dir, call: gitea.call,
  sleep: async () => {}, log: () => {}, waitAttempts: 3});
const marker = dir => JSON.parse(readFileSync(join(dir, MARKER_FILE), "utf8"));

test("action is derived from persistent state only", () => {
  assert.equal(initialRepositoryAction({markerPresent: true, bootstrapCompletedBefore: false, configured: true}), "already_recorded");
  assert.equal(initialRepositoryAction({markerPresent: false, bootstrapCompletedBefore: true, configured: true}), "record_existing_installation");
  assert.equal(initialRepositoryAction({markerPresent: false, bootstrapCompletedBefore: false, configured: false}), "record_not_configured");
  assert.equal(initialRepositoryAction({markerPresent: false, bootstrapCompletedBefore: false, configured: true}), "import");
});

test("fresh installation without an initial repository: no Gitea call, marker recorded", async () => {
  const dir = configDir(), gitea = fakeGitea();
  const {GITEA_REPOSITORY, GITEA_SOURCE_REPO, ...cfg} = CFG;
  await run(dir, gitea, cfg);
  assert.deepEqual(gitea.calls, []);
  assert.equal(marker(dir).state, "not_configured");
  assert.equal(statSync(join(dir, MARKER_FILE)).mode & 0o777, 0o600);
});

test("fresh installation with an initial repository: imported once, protected, recorded", async () => {
  const dir = configDir(), gitea = fakeGitea();
  await run(dir, gitea);
  const repo = gitea.repos.get("sample");
  assert.ok(repo.protections.has("main"));
  assert.deepEqual(repo.collaborators, {gateway: "write", "test-runner": "read"});
  assert.equal(marker(dir).state, "imported");
  assert.equal(marker(dir).head, BASELINE);
  assert.ok(!readdirSync(dir).some(f => f.endsWith(".tmp")));
});

test("restart after the import: a repository deleted by the Engineer is not recreated", async () => {
  const dir = configDir(), gitea = fakeGitea();
  await run(dir, gitea);
  gitea.repos.delete("sample");          // the Engineer deletes it from the console
  writeFileSync(join(dir, "gitea.env"), "GITEA_OWNER=org\n");
  const before = readFileSync(join(dir, MARKER_FILE), "utf8");
  gitea.calls.length = 0;
  for (let i = 0; i < 3; i++) assert.equal((await run(dir, gitea)).action, "already_recorded");
  assert.deepEqual(gitea.calls, []);
  assert.equal(gitea.repos.has("sample"), false);
  assert.equal(readFileSync(join(dir, MARKER_FILE), "utf8"), before);
});

test("existing installation (bootstrap completed before the marker): recorded without importing, idempotent", async () => {
  for (const present of [false, true]) {
    const dir = configDir({existing: true}), gitea = fakeGitea();
    if (present) gitea.repos.set("sample", {branch: "main", head: OTHER, history: [OTHER], protections: new Set(["main"]),
      collaborators: {gateway: "write", "test-runner": "read"}});
    const snapshot = JSON.stringify([...gitea.repos.keys()]);
    assert.equal((await run(dir, gitea)).state, "existing_installation");
    const first = readFileSync(join(dir, MARKER_FILE), "utf8");
    assert.equal((await run(dir, gitea)).action, "already_recorded");
    assert.deepEqual(gitea.calls, [], "no repository is read, created, verified or changed");
    assert.equal(JSON.stringify([...gitea.repos.keys()]), snapshot);
    assert.equal(readFileSync(join(dir, MARKER_FILE), "utf8"), first);
  }
});

test("clone failure is optional: startup continues, no repository left, never retried", async () => {
  const dir = configDir(), gitea = fakeGitea({cloneFails: true});
  const result = await run(dir, gitea);
  assert.equal(result.state, "import_failed");
  assert.match(marker(dir).reason, /clone failed/u);
  assert.equal(gitea.repos.size, 0);
  gitea.calls.length = 0;
  await run(dir, gitea);
  assert.deepEqual(gitea.calls, []);
});

test("a partial copy left by a failed clone is removed, never exposed unprotected", async () => {
  const dir = configDir(), gitea = fakeGitea({cloneFails: true, partialOnFailure: true});
  assert.equal((await run(dir, gitea)).state, "import_failed");
  assert.equal(gitea.repos.size, 0);
  assert.ok(gitea.calls.includes("DELETE /repos/org/sample"));
});

test("if the partial copy cannot be removed the bootstrap stops (no marker, retried next start)", async () => {
  const dir = configDir(), gitea = fakeGitea({cloneFails: true, partialOnFailure: true, deleteFails: true});
  await assert.rejects(run(dir, gitea), InitialRepositoryProtectionError);
  assert.equal(existsSync(join(dir, MARKER_FILE)), false);
});

test("pinned baseline: descendant accepted; mismatch removes the new copy and continues", async () => {
  const ok = configDir(), giteaOk = fakeGitea({head: ON_TOP, history: [ON_TOP, BASELINE]});
  assert.equal((await run(ok, giteaOk, {...CFG, GITEA_BASELINE_SHA: BASELINE})).state, "imported");
  assert.equal(marker(ok).baseline_sha, BASELINE);
  const bad = configDir(), giteaBad = fakeGitea({head: OTHER, history: [OTHER]});
  const result = await run(bad, giteaBad, {...CFG, GITEA_BASELINE_SHA: BASELINE});
  assert.equal(result.state, "import_failed");
  assert.match(result.reason, /pinned baseline/u);
  assert.equal(giteaBad.repos.size, 0);
});

test("missing default branch after the import: copy removed, startup continues", async () => {
  const dir = configDir(), gitea = fakeGitea({noBranch: true});
  assert.equal((await run(dir, gitea)).state, "import_failed");
  assert.equal(gitea.repos.size, 0);
});

test("protection failure stops the bootstrap; the next start secures the same copy", async () => {
  const dir = configDir(), gitea = fakeGitea({protectionFails: 1});
  await assert.rejects(run(dir, gitea), InitialRepositoryProtectionError);
  assert.equal(existsSync(join(dir, MARKER_FILE)), false);
  assert.ok(gitea.repos.has("sample"), "kept for the retry; the console has not started");
  gitea.calls.length = 0;
  assert.equal((await run(dir, gitea)).state, "imported");
  assert.ok(!gitea.calls.includes("POST /repos/migrate"), "not cloned twice");
  assert.ok(gitea.repos.get("sample").protections.has("main"));
});

test("the repository's own default branch is protected (not a fixed name)", async () => {
  const dir = configDir(), gitea = fakeGitea({defaultBranch: "trunk"});
  await run(dir, gitea);
  assert.deepEqual([...gitea.repos.get("sample").protections], ["trunk"]);
  assert.equal(marker(dir).branch, "trunk");
});

test("bootstrap code names no repository and imports only through the one-time step", () => {
  const files = ["deploy/bootstrap/setup.mjs", "deploy/bootstrap/gitea-bootstrap.mjs",
    "deploy/bootstrap/initial-repository.mjs", "compose.yaml", ".env.example"];
  for (const file of files) {
    const text = readFileSync(join(root, file), "utf8");
    assert.doesNotMatch(text, /iam-console|delemas-demo|github\.com\/[A-Za-z0-9-]+\/[A-Za-z0-9._-]+/iu, file);
  }
  const bootstrap = readFileSync(join(root, "deploy/bootstrap/gitea-bootstrap.mjs"), "utf8");
  assert.doesNotMatch(bootstrap, /repos\/migrate/u);
  assert.match(bootstrap, /ensureInitialRepositoryOnce\(/u);
});
