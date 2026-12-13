// Drives one scripted (free, no AI) DeleMAS session through the console API,
// exactly like the browser: login, policy, request, Planning, password-signed
// approval of ALL proposed permissions, polling to a terminal phase.
// Optional: stopAfterMs -> press Stop and revoke during execution.
// Usage (from the repository root, stack running with deploy/compose.scripted.yaml):
//   [ENVFILE=.env] [OUT=e2e-out] node docs/reproducibility/w3c-alignment/tools/e2e-driver.mjs \
//     <label> <repo> <requirement> [stopAfterMs]
import {readFileSync, writeFileSync, mkdirSync} from "node:fs";
const [label, repo, requirement, stopAfter] = process.argv.slice(2);
const BASE = "http://127.0.0.1:8700";
const env = Object.fromEntries(readFileSync(process.env.ENVFILE ?? ".env", "utf8").split("\n")
  .filter(l => l.includes("=")).map(l => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));
let cookie = "";
async function api(method, path, body) {
  const res = await fetch(BASE + path, {method, headers: {"content-type": "application/json",
    "x-console-request": "1", ...(cookie ? {cookie} : {})}, body: body ? JSON.stringify(body) : undefined});
  const set = res.headers.get("set-cookie"); if (set) cookie = set.split(";")[0];
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw Error(`${method} ${path} -> ${res.status} ${json.error ?? ""}`);
  return json;
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
const t0 = Date.now();
await api("POST", "/api/login", {username: env.ENGINEER_USERNAME, password: env.ENGINEER_PASSWORD});
const detail = await api("GET", `/api/repos/${repo}`);
if (detail.policy_source !== "saved") await api("PUT", `/api/repos/${repo}/policy`, detail.policy);
const {request} = await api("POST", "/api/requests", {repository: repo, requirement});
let {session} = await api("POST", `/api/requests/${request.id}/planning`, {mode: "scripted"});
const id = session.id;
for (;;) {
  ({session} = await api("GET", `/api/sessions/${id}`));
  if (session.phase !== "planning") break;
  await sleep(2000);
}
if (session.phase !== "awaiting_review") throw Error(`Planning ended in ${session.phase}`);
const ids = session.proposal.permissions.map(p => p.id);
await api("POST", `/api/sessions/${id}/approve`, {password: env.ENGINEER_PASSWORD, permission_ids: ids});
const tApproved = Date.now();
let stopped = false;
for (;;) {
  ({session} = await api("GET", `/api/sessions/${id}`));
  if (["completed", "failed", "stopped", "interrupted"].includes(session.phase)) break;
  if (stopAfter && !stopped && Date.now() - tApproved > Number(stopAfter) && session.phase === "executing") {
    await api("POST", `/api/sessions/${id}/stop`, {}); stopped = true;
  }
  await sleep(3000);
}
const out = process.env.OUT ?? "e2e-out";
mkdirSync(out, {recursive: true});
writeFileSync(`${out}/${label}.json`, JSON.stringify(session, null, 1));
const decisions = session.decisions ?? session.gateway_decisions ?? [];
console.log(JSON.stringify({label, id, phase: session.phase, seconds: Math.round((Date.now() - t0) / 1000),
  proposed: ids.length, pull_request: session.pull_request ?? null,
  keys: Object.keys(session).slice(0, 40), decisions: Array.isArray(decisions) ? decisions.length : typeof decisions}));
