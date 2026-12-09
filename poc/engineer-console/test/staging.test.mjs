import test from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {execFileSync} from "node:child_process";
import {ConsoleAuth, hashPassword} from "../src/auth.mjs";
import {createConsoleHandler} from "../src/app.mjs";
import {ConsoleStore} from "../src/store.mjs";
import {StagingStore, stagingProfileDigest, validateStagingProfile} from "../src/staging.mjs";
import {StagingDeployer} from "../../../deploy/staging/deployer.mjs";

const SHA1 = "1".repeat(40), SHA2 = "2".repeat(40);
const PROFILE = {version: 1, enabled: true, image: "node:22.15.0-bookworm",
  build: "npm ci", start: "node server.js", port: 3000};
const tempDir = (t) => {
  const dir = mkdtempSync(join(tmpdir(), "staging-test-"));
  t.after(() => rmSync(dir, {recursive: true, force: true}));
  return dir;
};

test("staging profile: explicit image version, both commands, valid port", () => {
  assert.equal(validateStagingProfile(PROFILE).port, 3000);
  for (const bad of [
    {...PROFILE, image: "node:latest"}, {...PROFILE, image: "node"},
    {...PROFILE, build: " "}, {...PROFILE, start: ""}, {...PROFILE, port: 0}, {...PROFILE, port: 70000},
    {...PROFILE, enabled: "yes"}, {...PROFILE, extra: 1}, {...PROFILE, version: 2}
  ]) assert.throws(() => validateStagingProfile(bad), /Invalid staging profile/u);
  assert.notEqual(stagingProfileDigest(PROFILE), stagingProfileDigest({...PROFILE, port: 3001}));
});

test("staging store: no name-based default, saved profile kept, status read from the deployer", (t) => {
  const dir = tempDir(t);
  const store = new StagingStore(dir);
  assert.equal(store.profile("sample-app").source, "none");
  store.save("sample-app", {...PROFILE, enabled: false});
  assert.equal(store.profile("sample-app").profile.enabled, false);
  assert.equal(store.summary("greeter").configured, false);
  assert.throws(() => store.save("../x", PROFILE), /Invalid repository name/u);
  store.save("greeter", PROFILE);
  writeFileSync(join(dir, "status.json"), JSON.stringify({heartbeat_at: new Date().toISOString(),
    repositories: {greeter: {state: "running", live_sha: SHA1, url: "http://127.0.0.1:8801/",
      message: "ok", injected: "<b>"}}}));
  const status = store.summary("greeter").status;
  assert.equal(status.url, "http://127.0.0.1:8801/");
  assert.equal(status.deployer_alive, true);
  assert.equal(status.injected, undefined);
  // A URL that is not a local http address is never shown.
  writeFileSync(join(dir, "status.json"), JSON.stringify({repositories: {greeter: {state: "running",
    url: "https://evil.example/"}}}));
  assert.equal(store.status("greeter").url, null);
  assert.equal(store.status("greeter").deployer_alive, false);
});

/** Fake Docker CLI + Gitea: records commands, simulates containers/images. */
function fakeWorld({buildExit = 0, readyFor = () => true} = {}) {
  const calls = [], containers = new Map(), images = new Set();
  let mainSha = SHA1, repoExists = true;
  const ok = (stdout = "") => ({code: 0, stdout, stderr: ""});
  const docker = async (args) => {
    calls.push(args.join(" "));
    const [cmd] = args;
    if (cmd === "inspect") {
      const c = containers.get(args.at(-1));
      return c ? ok(`${c.running} ${c.sha}`) : {code: 1, stdout: "", stderr: "No such object"};
    }
    if (cmd === "image" && args[1] === "inspect") return images.has(args.at(-1)) ? ok("sha256:x") : {code: 1, stdout: "", stderr: ""};
    if (cmd === "image" && args[1] === "ls") return ok([...images].filter(i => i.startsWith(args.at(-1) + ":")).join("\n"));
    if (cmd === "image" && args[1] === "rm") { images.delete(args.at(-1)); return ok(); }
    if (cmd === "rm") { containers.delete(args.at(-1)); return ok(); }
    if (cmd === "create") { containers.set(args[2], {running: false, sha: ""}); return ok("id"); }
    if (cmd === "cp") return ok();
    if (cmd === "start") return buildExit === 0 ? ok("built") : {code: buildExit, stdout: "npm ERR! missing script", stderr: ""};
    if (cmd === "commit") { images.add(args.at(-1)); return ok("sha256:img"); }
    if (cmd === "run") {
      const name = args[args.indexOf("--name") + 1];
      const sha = args.find(a => a.startsWith("org.delemas.staging.sha=")).split("=")[1];
      containers.set(name, {running: true, sha, image: args.at(-1)}); return ok("cid");
    }
    if (cmd === "logs") return ok("Error: listen EADDRINUSE");
    return ok();
  };
  // A real tar.gz with one top-level folder, like Gitea's archive.
  const src = mkdtempSync(join(tmpdir(), "staging-archive-"));
  execFileSync("mkdir", ["-p", join(src, "repo")]);
  writeFileSync(join(src, "repo", "server.js"), "// app\n");
  execFileSync("tar", ["-czf", join(src, "a.tgz"), "-C", src, "repo"]);
  const archive = readFileSync(join(src, "a.tgz"));
  rmSync(src, {recursive: true, force: true});
  const requests = [];
  const fetchFn = async (url, init) => {
    requests.push({url, auth: init?.headers?.authorization});
    const json = body => ({ok: true, status: 200, json: async () => body});
    if (url.startsWith("http://delemas-staging-")) {
      if (readyFor(containers.get(new URL(url).hostname)?.sha)) return {ok: true, status: 200};
      throw Error("ECONNREFUSED");
    }
    if (!repoExists) return {ok: false, status: 404};
    if (/\/repos\/thesis\/[^/]+$/u.test(url)) return json({default_branch: "main"});
    if (url.endsWith("/branches/main")) return json({commit: {id: mainSha}});
    if (url.includes("/archive/")) return {ok: true, status: 200, arrayBuffer: async () => archive};
    return {ok: false, status: 404};
  };
  return {docker, fetchFn, calls, containers, images, requests,
    setMain(sha) { mainSha = sha; }, deleteRepo() { repoExists = false; }};
}

function deployerFor(t, world, dir) {
  return new StagingDeployer({stagingDir: dir, gitea: {baseUrl: "http://gitea:3000", org: "thesis", token: "deploy-token"},
    docker: world.docker, fetchFn: world.fetchFn, log: () => {}, readyTimeoutMs: 50, sleep: async () => {}});
}

test("deployer: merged main is built from the exact commit and published on 127.0.0.1", async (t) => {
  const dir = tempDir(t), world = fakeWorld();
  new StagingStore(dir).save("greeter", PROFILE);
  const deployer = deployerFor(t, world, dir);
  await deployer.tick();
  const entry = deployer.status.repositories.greeter;
  assert.equal(entry.state, "running");
  assert.equal(entry.live_sha, SHA1);
  assert.equal(entry.url, "http://127.0.0.1:8801/");
  assert.ok(world.requests.some(r => r.url.endsWith(`/archive/${SHA1}.tar.gz`) && r.auth === "token deploy-token"));
  const run = world.calls.find(c => c.startsWith("run "));
  assert.match(run, /--network delemas-staging/u);
  assert.match(run, /-p 127\.0\.0\.1:8801:3000/u);
  assert.match(run, /--cap-drop ALL/u);
  assert.doesNotMatch(world.calls.join("\n"), /deploy-token/u, "the token never reaches a container");
  // Nothing changes while main is the same.
  const before = world.calls.length;
  await deployer.tick();
  assert.equal(world.calls.filter((c, i) => i >= before && /^(create|run|commit)/u.test(c)).length, 0);
  // A merge (new main) triggers a new build; the old image is pruned later.
  world.setMain(SHA2);
  await deployer.tick();
  assert.equal(deployer.status.repositories.greeter.live_sha, SHA2);
  assert.equal(deployer.status.repositories.greeter.url, "http://127.0.0.1:8801/", "same port after redeploy");
  const status = JSON.parse(readFileSync(join(dir, "status.json"), "utf8"));
  assert.equal(status.repositories.greeter.live_sha, SHA2);
  assert.ok(status.heartbeat_at);
});

test("deployer: a failed build keeps the running version and is not retried in a loop", async (t) => {
  const dir = tempDir(t), world = fakeWorld();
  new StagingStore(dir).save("greeter", PROFILE);
  const deployer = deployerFor(t, world, dir);
  await deployer.tick();
  world.setMain(SHA2);
  const broken = fakeWorld({buildExit: 1});
  // Same containers/images, failing build.
  const deployer2 = new StagingDeployer({stagingDir: dir, gitea: {baseUrl: "http://gitea:3000", org: "thesis", token: "t"},
    docker: async (args) => args[0] === "start" ? broken.docker(args) : world.docker(args),
    fetchFn: world.fetchFn, log: () => {}, readyTimeoutMs: 50, sleep: async () => {}});
  await deployer2.tick();
  const entry = deployer2.status.repositories.greeter;
  assert.equal(entry.state, "failed");
  assert.equal(entry.live_sha, SHA1, "the previous version stays online");
  assert.match(entry.message, /Build failed/u);
  assert.match(entry.log, /missing script/u);
  assert.equal(world.containers.get("delemas-staging-greeter").sha, SHA1);
  const builds = world.calls.filter(c => c.startsWith("commit")).length;
  await deployer2.tick();
  assert.equal(world.calls.filter(c => c.startsWith("create")).length, 2, "no rebuild of the same failed commit");
  assert.equal(world.calls.filter(c => c.startsWith("commit")).length, builds);
  // Saving the profile again in the console is the explicit retry.
  await new Promise(r => setTimeout(r, 5));
  new StagingStore(dir).save("greeter", PROFILE);
  await deployer2.tick();
  assert.equal(world.calls.filter(c => c.startsWith("create")).length, 3, "retried after the save");
});

test("deployer: a new version that does not answer is rolled back to the previous one", async (t) => {
  const dir = tempDir(t), world = fakeWorld({readyFor: sha => sha === SHA1});
  new StagingStore(dir).save("greeter", PROFILE);
  const deployer = deployerFor(t, world, dir);
  await deployer.tick();
  world.setMain(SHA2);
  await deployer.tick();
  const entry = deployer.status.repositories.greeter;
  assert.equal(entry.state, "failed");
  assert.match(entry.message, /restored version 1111111/u);
  assert.equal(world.containers.get("delemas-staging-greeter").sha, SHA1);
  assert.match(entry.log, /EADDRINUSE/u);
});

test("deployer: disabling staging or deleting the repository stops the app", async (t) => {
  const dir = tempDir(t), world = fakeWorld();
  const store = new StagingStore(dir);
  store.save("greeter", PROFILE);
  const deployer = deployerFor(t, world, dir);
  await deployer.tick();
  assert.ok(world.containers.has("delemas-staging-greeter"));
  // An unreadable profile file leaves the running app untouched.
  writeFileSync(join(dir, "profiles", "greeter.json"), "{not json");
  await deployer.tick();
  assert.equal(world.containers.get("delemas-staging-greeter").running, true);
  store.delete("greeter");
  await deployer.tick();
  assert.equal(world.containers.has("delemas-staging-greeter"), false);
  assert.equal(deployer.status.repositories.greeter, undefined);
  assert.equal([...world.images].length, 0);
});

test("deployer: after a stack restart the built image starts again without a rebuild", async (t) => {
  const dir = tempDir(t), world = fakeWorld();
  new StagingStore(dir).save("greeter", PROFILE);
  const first = deployerFor(t, world, dir);
  await first.tick();
  await first.shutdown();
  assert.equal(world.containers.has("delemas-staging-greeter"), false);
  const second = deployerFor(t, world, dir);
  await second.tick();
  assert.equal(world.calls.filter(c => c.startsWith("commit")).length, 1);
  assert.equal(second.status.repositories.greeter.state, "running");
  assert.equal(world.containers.get("delemas-staging-greeter").running, true);
});

test("console API: App column, staging profile edit, delete removes the profile", async (t) => {
  const dir = tempDir(t);
  const staging = new StagingStore(join(dir, "staging"));
  const gitea = {org: "thesis", deleted: [],
    async listRepositories() { return [{owner: "thesis", name: "sample-app", default_branch: "main"}]; },
    async repositoryDetail(name) {
      if (name !== "sample-app") { const e = Error("missing"); e.status = 404; throw e; }
      return {owner: "thesis", name, default_branch: "main", head_sha: SHA1, protected_branches: ["main"]};
    },
    async deleteRepository(name) { this.deleted.push(name); }};
  let handler;
  const server = createServer((req, res) => handler(req, res));
  await new Promise(r => server.listen(0, "127.0.0.1", r));
  t.after(() => server.close());
  const port = server.address().port;
  handler = createConsoleHandler({auth: new ConsoleAuth({users: {engineer: hashPassword("correct-horse")}}),
    gitea, store: new ConsoleStore(join(dir, "console")), health: async () => ({}), port, staging});
  const call = (method, path, body, cookie) => fetch(`http://127.0.0.1:${port}${path}`, {method,
    headers: {...(body ? {"content-type": "application/json"} : {}), ...(method === "GET" ? {} : {"x-console-request": "1"}),
      ...(cookie ? {cookie} : {})}, ...(body ? {body: JSON.stringify(body)} : {})});
  const login = await call("POST", "/api/login", {username: "engineer", password: "correct-horse"});
  const cookie = login.headers.get("set-cookie").split(";")[0];
  assert.equal((await call("GET", "/api/repos/sample-app/staging")).status, 401);

  const repos = await (await call("GET", "/api/repos", undefined, cookie)).json();
  assert.equal(repos.staging_available, true);
  assert.equal(repos.repositories[0].staging.configured, false, "no name-based default");
  assert.equal(staging.profile("sample-app").source, "none");

  const bad = await call("PUT", "/api/repos/sample-app/staging", {...PROFILE, image: "node:latest"}, cookie);
  assert.equal(bad.status, 400);
  const saved = await (await call("PUT", "/api/repos/sample-app/staging", PROFILE, cookie)).json();
  assert.equal(saved.profile.start, "node server.js");
  assert.equal(staging.profile("sample-app").source, "saved");
  assert.equal((await call("PUT", "/api/repos/unknown/staging", PROFILE, cookie)).status, 404);

  assert.equal((await call("DELETE", "/api/repos/sample-app", undefined, cookie)).status, 200);
  assert.equal(staging.profile("sample-app").source, "none", "saved profile removed with the repository");
});

test("deployer: several repositories run side by side, each on its own port and image", async (t) => {
  const dir = tempDir(t), world = fakeWorld();
  const store = new StagingStore(dir);
  store.save("greeter", PROFILE);
  store.save("py-dashboard", {...PROFILE, image: "python:3.12.7-slim", build: "pip install -r requirements.txt",
    start: "python -m flask --app app run --host 0.0.0.0 --port 8000", port: 8000});
  const deployer = deployerFor(t, world, dir);
  await deployer.tick();
  const {greeter, "py-dashboard": py} = deployer.status.repositories;
  assert.equal(greeter.state, "running"); assert.equal(py.state, "running");
  assert.deepEqual([greeter.url, py.url].sort(), ["http://127.0.0.1:8801/", "http://127.0.0.1:8802/"]);
  assert.ok(world.containers.get("delemas-staging-greeter").running);
  assert.ok(world.containers.get("delemas-staging-py-dashboard").running);
  assert.ok(world.calls.some(c => /^create .* python:3\.12\.7-slim sh -c/u.test(c)), "any image/language");
  assert.ok(world.calls.some(c => /-p 127\.0\.0\.1:880[12]:8000/u.test(c)));
  // Removing one leaves the other running.
  store.delete("greeter");
  await deployer.tick();
  assert.equal(world.containers.has("delemas-staging-greeter"), false);
  assert.ok(world.containers.get("delemas-staging-py-dashboard").running);
});

import {detectStaging} from "../src/staging-detect.mjs";
const detect = (files, contents = {}) => detectStaging({files: Object.keys(contents).concat(files),
  read: async path => contents[path]});

test("detection: web interfaces get a start proposal, libraries/CLIs/APIs are 'not available'", async () => {
  const vite = await detect(["index.html", "src/main.tsx", "package-lock.json"], {"package.json": JSON.stringify({
    scripts: {build: "vite build"}, dependencies: {react: "19"}, devDependencies: {vite: "6"}})});
  assert.equal(vite.interface, "web");
  assert.match(vite.proposal.build, /npm ci --include=dev.*npm run build/u);
  assert.match(vite.proposal.start, /vite preview --host 0\.0\.0\.0 --port 4173/u);

  const express = await detect(["public/index.html", "server.js"], {"package.json": JSON.stringify({
    scripts: {start: "node server.js"}, dependencies: {express: "5"}})});
  assert.equal(express.interface, "web");
  assert.equal(express.proposal.port, 3000);
  assert.match(express.proposal.start, /PORT=3000 npm start/u);

  const plainNode = await detect(["server.js", "public/index.html", "public/app.js"], {"package.json":
    JSON.stringify({scripts: {start: "node server.js", test: "node --test"}})});
  assert.equal(plainNode.interface, "web", "Node's own http server + public/ pages");
  assert.match(plainNode.reason, /web pages/u);

  const api = await detect(["src/index.js"], {"package.json": JSON.stringify({
    scripts: {start: "node src/index.js"}, dependencies: {express: "5"}})});
  assert.equal(api.interface, "none");
  assert.match(api.reason, /API only/u);
  assert.equal(api.proposal.enabled, false, "an API can still be enabled by hand");

  const library = await detect(["src/index.js", "test/index.test.js"], {"package.json": JSON.stringify({
    name: "unit-convert", scripts: {test: "node --test"}})});
  assert.equal(library.interface, "none");
  assert.match(library.reason, /no graphical interface/u);
  assert.equal(library.proposal, undefined);

  const cli = await detect([], {"package.json": JSON.stringify({bin: {conv: "cli.js"}})});
  assert.match(cli.reason, /Command-line/u);

  const flask = await detect(["app.py", "templates/index.html"], {"requirements.txt": "flask==3.0.3\n"});
  assert.equal(flask.interface, "web");
  assert.match(flask.proposal.start, /flask --app app run --host 0\.0\.0\.0 --port 8000/u);
  assert.equal(flask.proposal.image, "python:3.12.7-slim");

  const fastapi = await detect(["main.py"], {"requirements.txt": "fastapi\nuvicorn\n"});
  assert.equal(fastapi.interface, "none");

  const site = await detect(["index.html", "style.css"]);
  assert.equal(site.interface, "web");
  assert.equal((await detect(["README.md", "notes.txt"])).interface, "none");
  // A broken manifest is reported, never executed.
  assert.equal((await detect([], {"package.json": "{not json"})).interface, "none");
});

test("console API: detection is stored per repository and drives the App column", async (t) => {
  const dir = tempDir(t);
  const staging = new StagingStore(join(dir, "staging"));
  const files = {"package.json": JSON.stringify({scripts: {build: "vite build"},
    dependencies: {react: "19"}, devDependencies: {vite: "6"}}), "index.html": "<!doctype html>"};
  const gitea = {org: "thesis",
    async listRepositories() { return [{owner: "thesis", name: "shop", default_branch: "main"},
      {owner: "thesis", name: "lib", default_branch: "main"}]; },
    async repositoryDetail(name) { return {owner: "thesis", name, default_branch: "main", head_sha: SHA1,
      protected_branches: ["main"]}; },
    async repositoryTree(name) { return {files: name === "shop" ? Object.keys(files) : ["src/index.js"],
      directories: [""]}; },
    async fileText(name, sha, path) { return name === "shop" ? files[path] : undefined; }};
  let handler;
  const server = createServer((req, res) => handler(req, res));
  await new Promise(r => server.listen(0, "127.0.0.1", r));
  t.after(() => server.close());
  const port = server.address().port;
  handler = createConsoleHandler({auth: new ConsoleAuth({users: {engineer: hashPassword("correct-horse")}}),
    gitea, store: new ConsoleStore(join(dir, "console")), health: async () => ({}), port, staging});
  const call = (method, path, body, cookie) => fetch(`http://127.0.0.1:${port}${path}`, {method,
    headers: {...(body ? {"content-type": "application/json"} : {}), ...(method === "GET" ? {} : {"x-console-request": "1"}),
      ...(cookie ? {cookie} : {})}, ...(body ? {body: JSON.stringify(body)} : {})});
  const login = await call("POST", "/api/login", {username: "engineer", password: "correct-horse"});
  const cookie = login.headers.get("set-cookie").split(";")[0];
  const repos = await (await call("GET", "/api/repos", undefined, cookie)).json();
  const byName = Object.fromEntries(repos.repositories.map(r => [r.name, r.staging]));
  assert.deepEqual(byName.shop.detection, {interface: "web", reason: "Web interface built with Vite", proposal: true});
  assert.equal(byName.shop.configured, false, "a proposal is not a deployment until confirmed");
  assert.equal(byName.lib.detection.interface, "none");
  const detail = await (await call("GET", "/api/repos/shop/staging", undefined, cookie)).json();
  assert.equal(detail.detection.proposal.port, 4173);
  // Confirming = saving the proposal; the deployer then publishes it.
  await call("PUT", "/api/repos/shop/staging", {...detail.detection.proposal, enabled: true}, cookie);
  const after = await (await call("GET", "/api/repos", undefined, cookie)).json();
  assert.equal(after.repositories.find(r => r.name === "shop").staging.enabled, true);
  const redetect = await call("POST", "/api/repos/lib/staging/detect", undefined, cookie);
  assert.equal((await redetect.json()).detection.interface, "none");
});

test("deployer: Gitea briefly unreachable never marks the running app as failed, and a stale failure clears", async (t) => {
  const dir = tempDir(t), world = fakeWorld();
  new StagingStore(dir).save("greeter", PROFILE);
  let offline = false;
  const fetchFn = async (url, init) => {
    if (offline && url.startsWith("http://gitea:3000")) throw new TypeError("fetch failed");
    return world.fetchFn(url, init);
  };
  const deployer = new StagingDeployer({stagingDir: dir, gitea: {baseUrl: "http://gitea:3000", org: "thesis", token: "deploy-token"},
    docker: world.docker, fetchFn, log: () => {}, readyTimeoutMs: 50, sleep: async () => {}});
  await deployer.tick();
  assert.equal(deployer.status.repositories.greeter.state, "running");
  offline = true;
  await deployer.tick();
  assert.equal(deployer.status.repositories.greeter.state, "running");
  assert.match(deployer.status.repositories.greeter.message, /Gitea unreachable/u);
  offline = false;
  await deployer.tick();
  assert.equal(deployer.status.repositories.greeter.state, "running");
  assert.equal(deployer.status.repositories.greeter.message, "Version " + SHA1.slice(0, 7) + " is live");

  // A failure recorded earlier (e.g. before a restart) for the version that
  // now runs is cleared on the next pass, without rebuilding.
  const status = JSON.parse(readFileSync(join(dir, "status.json"), "utf8"));
  Object.assign(status.repositories.greeter, {state: "failed", message: "fetch failed",
    failed_sha: SHA1, failed_profile_sha256: status.repositories.greeter.profile_sha256});
  writeFileSync(join(dir, "status.json"), JSON.stringify(status));
  const restarted = new StagingDeployer({stagingDir: dir, gitea: {baseUrl: "http://gitea:3000", org: "thesis", token: "deploy-token"},
    docker: world.docker, fetchFn, log: () => {}, readyTimeoutMs: 50, sleep: async () => {}});
  const before = world.calls.length;
  await restarted.tick();
  const entry = restarted.status.repositories.greeter;
  assert.equal(entry.state, "running");
  assert.equal(entry.failed_sha, null);
  assert.equal(world.calls.filter((c, i) => i >= before && /^(create|run|commit)/u.test(c)).length, 0);
});

test("deployer: an archive download that fails because Gitea is not ready is retried, not pinned as failed", async (t) => {
  const dir = tempDir(t), world = fakeWorld();
  new StagingStore(dir).save("greeter", PROFILE);
  let archiveDown = true;
  const fetchFn = async (url, init) => {
    if (archiveDown && url.includes("/archive/")) throw new TypeError("fetch failed");
    return world.fetchFn(url, init);
  };
  const deployer = new StagingDeployer({stagingDir: dir, gitea: {baseUrl: "http://gitea:3000", org: "thesis", token: "deploy-token"},
    docker: world.docker, fetchFn, log: () => {}, readyTimeoutMs: 50, sleep: async () => {}});
  await deployer.tick();
  let entry = deployer.status.repositories.greeter;
  assert.notEqual(entry.state, "failed");
  assert.equal(entry.failed_sha ?? null, null);
  archiveDown = false;
  await deployer.tick();
  entry = deployer.status.repositories.greeter;
  assert.equal(entry.state, "running");
  assert.equal(entry.live_sha, SHA1);
});

test("deployer: after a stack restart the version recorded as failed is restarted and reported as running", async (t) => {
  const dir = tempDir(t), world = fakeWorld();
  new StagingStore(dir).save("greeter", PROFILE);
  const make = () => new StagingDeployer({stagingDir: dir, gitea: {baseUrl: "http://gitea:3000", org: "thesis", token: "deploy-token"},
    docker: world.docker, fetchFn: world.fetchFn, log: () => {}, readyTimeoutMs: 50, sleep: async () => {}});
  await make().tick();
  // Stack stopped (app container removed) with a stale failure for this main.
  world.containers.delete("delemas-staging-greeter");
  const status = JSON.parse(readFileSync(join(dir, "status.json"), "utf8"));
  Object.assign(status.repositories.greeter, {state: "failed", message: "fetch failed",
    failed_sha: SHA1, failed_profile_sha256: status.repositories.greeter.profile_sha256,
    failed_at: new Date(Date.now() + 60_000).toISOString()});
  writeFileSync(join(dir, "status.json"), JSON.stringify(status));
  const restarted = make();
  await restarted.tick();
  const entry = restarted.status.repositories.greeter;
  assert.equal(world.containers.get("delemas-staging-greeter")?.running, true);
  assert.equal(entry.state, "running");
  assert.equal(entry.failed_sha, null);
});

test("detection: an npm monorepo with a Vite UI and an API server workspace is a web app", async () => {
  const result = await detect(["package-lock.json", "apps/frontend/index.html"], {
    "package.json": JSON.stringify({workspaces: ["apps/*", "packages/*"], scripts: {test: "vitest run"}}),
    "apps/frontend/package.json": JSON.stringify({name: "@iam/frontend",
      scripts: {build: "tsc --noEmit && vite build", preview: "vite preview"},
      dependencies: {react: "19", "react-dom": "19"}, devDependencies: {vite: "6"}}),
    "apps/backend/package.json": JSON.stringify({name: "@iam/backend",
      scripts: {start: "tsx src/server.ts"}, dependencies: {express: "5"}}),
    "packages/shared/package.json": JSON.stringify({name: "@iam/shared"})});
  assert.equal(result.interface, "web");
  assert.equal(result.proposal.build, "npm ci --include=dev --no-audit --no-fund && npm run build -w @iam/frontend");
  assert.equal(result.proposal.start, "npm run start -w @iam/backend & exec npm run preview -w @iam/frontend -- --host 0.0.0.0 --port 4173 --strictPort");
  assert.equal(result.proposal.port, 4173);
  // A monorepo of libraries only is still "not available".
  const libs = await detect([], {"package.json": JSON.stringify({workspaces: ["packages/*"]}),
    "packages/a/package.json": JSON.stringify({name: "a", scripts: {build: "tsc"}})});
  assert.equal(libs.interface, "none");
});

test("deployer: the head of an open Draft PR gets an isolated preview, removed once the PR is merged", async (t) => {
  const dir = tempDir(t), world = fakeWorld();
  const store = new StagingStore(dir);
  store.save("greeter", PROFILE);
  store.requestPreview("greeter", {pr_number: 7, branch: "feature/s-0123456789ab", session_id: "s-0123456789ab"});
  let pr = {state: "open", merged: false, head: {ref: "feature/s-0123456789ab", sha: SHA2}};
  const fetchFn = async (url, init) => url.endsWith("/repos/thesis/greeter/pulls/7")
    ? {ok: true, status: 200, json: async () => pr} : world.fetchFn(url, init);
  const deployer = new StagingDeployer({stagingDir: dir, gitea: {baseUrl: "http://gitea:3000", org: "thesis", token: "deploy-token"},
    docker: world.docker, fetchFn, log: () => {}, readyTimeoutMs: 50, sleep: async () => {}});
  await deployer.tick();
  // main and the PR head run side by side, each in its own container.
  assert.equal(world.containers.get("delemas-staging-greeter")?.sha, SHA1);
  assert.equal(world.containers.get("delemas-preview-greeter")?.sha, SHA2);
  const run = world.calls.find(c => c.startsWith("run ") && c.includes("delemas-preview-greeter"));
  assert.match(run, /--network delemas-staging/u);
  assert.match(run, /-p 127\.0\.0\.1:8901:3000/u);
  assert.doesNotMatch(world.calls.join("\n"), /deploy-token/u, "the token never reaches a container");
  const preview = store.previewStatus("greeter", 7);
  assert.equal(preview.state, "running");
  assert.equal(preview.url, "http://127.0.0.1:8901/");
  assert.equal(store.previewStatus("greeter", 8), undefined, "only the requested PR");
  // An older PR does not replace the newer request.
  store.requestPreview("greeter", {pr_number: 5, branch: "feature/s-aaaaaaaaaaaa"});
  assert.equal(store.previewRequest("greeter").pr_number, 7);
  // The human merges the PR: the preview goes away.
  pr = {...pr, state: "closed", merged: true};
  await deployer.tick();
  assert.equal(world.containers.has("delemas-preview-greeter"), false);
  assert.equal(store.previewRequest("greeter"), undefined);
  assert.equal(store.previewStatus("greeter", 7), undefined);
  assert.equal(world.containers.get("delemas-staging-greeter")?.sha, SHA1, "main untouched");
});

test("console API: a failed detection is not repeated for the same head commit", async (t) => {
  const dir = tempDir(t);
  const staging = new StagingStore(join(dir, "staging"));
  let head = SHA1, trees = 0;
  const gitea = {org: "thesis",
    async listRepositories() { return [{owner: "thesis", name: "huge", default_branch: "main"}]; },
    async repositoryDetail(name) { return {owner: "thesis", name, default_branch: "main", head_sha: head,
      protected_branches: ["main"]}; },
    async repositoryTree() { trees++; throw Error("The repository has more than 4096 paths: too large for Planning"); },
    async fileText() { return undefined; }};
  let handler;
  const server = createServer((req, res) => handler(req, res));
  await new Promise(r => server.listen(0, "127.0.0.1", r));
  t.after(() => server.close());
  const port = server.address().port;
  handler = createConsoleHandler({auth: new ConsoleAuth({users: {engineer: hashPassword("correct-horse")}}),
    gitea, store: new ConsoleStore(join(dir, "console")), health: async () => ({}), port, staging});
  const call = (method, path, cookie) => fetch(`http://127.0.0.1:${port}${path}`, {method,
    headers: {...(method === "GET" ? {} : {"x-console-request": "1"}), ...(cookie ? {cookie} : {}),
      ...(method === "POST" && !cookie ? {"content-type": "application/json"} : {})},
    ...(path === "/api/login" ? {body: JSON.stringify({username: "engineer", password: "correct-horse"}),
      headers: {"content-type": "application/json", "x-console-request": "1"}} : {})});
  const cookie = (await call("POST", "/api/login")).headers.get("set-cookie").split(";")[0];
  for (let i = 0; i < 3; i++) assert.equal((await call("GET", "/api/repos", cookie)).status, 200);
  assert.equal(trees, 1, "the same failing tree is fetched once");
  head = "c".repeat(40);
  await call("GET", "/api/repos", cookie);
  assert.equal(trees, 2, "a new head commit retries");
  assert.equal((await call("POST", "/api/repos/huge/staging/detect", cookie)).status, 502);
  assert.equal(trees, 3, "an explicit analysis always retries");
});
