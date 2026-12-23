/**
 * The staging deployer's team (deploy/bootstrap/gitea-bootstrap.mjs) against an
 * in-memory Gitea: read-only on code and pull requests, for new and existing
 * installations, and no request when it is already right.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {createServer} from "node:http";
import {mkdtempSync, writeFileSync, rmSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {spawn} from "node:child_process";
import {fileURLToPath} from "node:url";

const SCRIPT = fileURLToPath(new URL("../../../deploy/bootstrap/gitea-bootstrap.mjs", import.meta.url));
const TEAM = {id: 7, name: "staging-deploy", description: "Read-only", permission: "read",
  includes_all_repositories: true, can_create_org_repo: false};
const EXPECTED = {"repo.code": "read", "repo.pulls": "read"};

/** Runs the real bootstrap `times` times on one fake server; returns the team and its writes. */
async function bootstrap(initial, times = 1) {
  let team = initial && structuredClone(initial);
  const writes = [], members = [];
  const server = createServer(async (request, response) => {
    let text = "";
    for await (const chunk of request) text += chunk;
    const body = text ? JSON.parse(text) : null, {url, method} = request;
    const send = (status, value) => { response.writeHead(status, {"content-type": "application/json"});
      response.end(value === undefined ? "" : JSON.stringify(value)); };
    if (url === "/api/healthz") return send(200, {});
    if (/\/members\//u.test(url)) { members.push(decodeURIComponent(url.split("/").at(-1))); return send(204); }
    if (/\/orgs\/[^/]+\/teams/u.test(url)) {
      if (method === "GET") return send(200, team ? [{id: 1, name: "Owners"}, team] : [{id: 1, name: "Owners"}]);
      writes.push([method, body]); team = {id: 7, ...body}; return send(201, team);
    }
    if (/\/teams\/7$/u.test(url)) { writes.push([method, body]); team = {...team, ...body}; return send(200, team); }
    if (/\/orgs\/[^/]+$/u.test(url)) return send(200, {});
    if (/\/tokens$/u.test(url)) return send(201, {sha1: "fake"});
    if (/\/api\/v1\/user$/u.test(url)) return send(200, {});
    return send(404, {});
  });
  await new Promise(ok => server.listen(0, "127.0.0.1", ok));
  const dir = mkdtempSync(join(tmpdir(), "bootstrap-team-"));
  try {
    writeFileSync(join(dir, "local.env"), ["GITEA_ORG=org", ...["ADMIN", "GATEWAY", "RUNNER", "DEPLOYER"]
      .flatMap(x => [`GITEA_${x}_USER=${x.toLowerCase()}`, `GITEA_${x}_PASSWORD=p`])].join("\n") + "\n");
    for (let i = 0; i < times; i++) {
      const child = spawn(process.execPath, [SCRIPT], {env: {PATH: process.env.PATH, CONFIG_DIR: dir,
        GITEA_URL: `http://127.0.0.1:${server.address().port}`}});
      let errors = "";
      child.stderr.on("data", chunk => { errors += chunk; });
      const code = await new Promise(ok => child.on("close", ok));
      assert.equal(code, 0, errors);
    }
  } finally { server.close(); server.closeAllConnections(); rmSync(dir, {recursive: true, force: true}); }
  return {team, writes, members};
}

test("new installation: the team reads code and pull requests, nothing else; a restart changes nothing", async () => {
  const {team, writes, members} = await bootstrap(null, 2);
  assert.deepEqual(writes.map(w => w[0]), ["POST"]);
  assert.deepEqual(team.units_map, EXPECTED);
  assert.deepEqual([team.permission, team.can_create_org_repo], ["read", false]);
  assert.deepEqual(new Set(members), new Set(["deployer"]), "only the staging deployer is a member");
});

test("existing installation: only the read-only pull request unit is added, once", async () => {
  const {team, writes} = await bootstrap({...TEAM, units_map: {"repo.code": "read"}}, 2);
  assert.deepEqual(writes.map(w => w[0]), ["PATCH"]);
  assert.deepEqual(team.units_map, EXPECTED);
  assert.deepEqual([team.permission, team.can_create_org_repo], ["read", false]);
});

test("permission already added by hand: no change", async () => {
  assert.deepEqual((await bootstrap({...TEAM, units_map: EXPECTED})).writes, []);
});
