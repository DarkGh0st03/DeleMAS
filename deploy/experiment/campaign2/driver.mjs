// Campaign 2 (complete architecture): drives ONE session through the console
// API exactly like the browser (login, saved policy, request, Planning,
// password-signed approval of every proposed permission, polling to a terminal
// phase), then saves the session record and the versioned export bundle.
//
// Protocol P1 (default): mode "scripted", free, no model, no cost.
// Protocol P2 (real models): mode "live" with an explicit model selection. It
// can cost money, so it refuses to start unless CAMPAIGN2_PAID_CONSENT has the
// exact value below AND --max-usd is given; the console additionally requires
// its own cost consent. Never used by run-p1.sh.
//
// Usage (repository root, stack running):
//   node deploy/experiment/campaign2/driver.mjs --label L --mechanism delemas|capagent \
//     --repo R --requirement-file F --out DIR [--campaign C --repetition N --requirement-id ID]
//     [--expected success|negative] [--mode scripted|live --provider P --model M --effort REASONING --max-usd X]
import {readFileSync, writeFileSync, mkdirSync} from "node:fs";
import {join} from "node:path";

const PAID_CONSENT = "I-accept-model-costs";
const args = Object.fromEntries(process.argv.slice(2).reduce((a, v, i, all) =>
  v.startsWith("--") ? [...a, [v.slice(2), all[i + 1]?.startsWith("--") || all[i + 1] === undefined ? "1" : all[i + 1]]] : a, []));
const need = k => { if (!args[k]) { console.error("missing --" + k); process.exit(2); } return args[k]; };
const label = need("label"), mechanism = need("mechanism"), repo = need("repo"), out = need("out");
if (!["delemas", "capagent"].includes(mechanism)) { console.error("mechanism must be delemas or capagent"); process.exit(2); }
const requirement = readFileSync(need("requirement-file"), "utf8").trim();
const mode = args.mode ?? "scripted";
if (mode !== "scripted") {
  if (process.env.CAMPAIGN2_PAID_CONSENT !== PAID_CONSENT || !(Number(args["max-usd"]) > 0)) {
    console.error("P2 (real models) needs CAMPAIGN2_PAID_CONSENT=" + PAID_CONSENT + " and --max-usd");
    process.exit(3);
  }
}
const BASE = process.env.CONSOLE_URL ?? "http://127.0.0.1:8700";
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
const TERMINAL = ["completed", "failed", "stopped", "interrupted"];
const deadline = Date.now() + Number(args["timeout-s"] ?? 3600) * 1000;

const t0 = Date.now();
await api("POST", "/api/login", {username: env.ENGINEER_USERNAME, password: env.ENGINEER_PASSWORD});
const detail = await api("GET", `/api/repos/${repo}`);
if (detail.policy_source !== "saved") await api("PUT", `/api/repos/${repo}/policy`, detail.policy);
const {request} = await api("POST", "/api/requests", {repository: repo, requirement});
const experiment = {run_class: args["run-class"] ?? "final",
  ...(args.campaign ? {campaign_id: args.campaign} : {}),
  ...(args.repetition ? {repetition: Number(args.repetition)} : {}),
  ...(args["requirement-id"] ? {requirement_id: args["requirement-id"]} : {}),
  ...(args.expected ? {expected_outcome: args.expected} : {}),
  ...(args.note ? {note: args.note} : {})};
const planning = {mode, delegation_mechanism: mechanism, experiment,
  ...(mode !== "scripted" ? {model: {provider: args.provider, model: args.model, ...(args.effort ? {reasoning: args.effort} : {})},
    cost_consent: true} : {})};
let {session} = await api("POST", `/api/requests/${request.id}/planning`, planning);
const id = session.id;
while (session.phase === "planning" && Date.now() < deadline) {
  await sleep(2000);
  ({session} = await api("GET", `/api/sessions/${id}`));
}
let approved = 0;
if (session.phase === "awaiting_review") {
  const ids = session.proposal.permissions.map(p => p.id);
  approved = ids.length;
  await api("POST", `/api/sessions/${id}/approve`, {password: env.ENGINEER_PASSWORD, permission_ids: ids});
  while (Date.now() < deadline) {
    ({session} = await api("GET", `/api/sessions/${id}`));
    if (TERMINAL.includes(session.phase)) break;
    await sleep(3000);
  }
}
const dir = join(out, label);
mkdirSync(dir, {recursive: true});
writeFileSync(join(dir, "session.json"), JSON.stringify(session, null, 1));
let exportOk = false;
try {
  const bundle = await api("GET", `/api/sessions/${id}/export`);
  writeFileSync(join(dir, "export.json"), JSON.stringify(bundle));
  exportOk = true;
} catch (error) { writeFileSync(join(dir, "export.error.txt"), String(error.message)); }
const line = {label, id, mechanism, variant: session.delegation_mechanism_variant ?? null,
  membership_verification: session.experiment_manifest?.optimizations?.membership_verification ?? null,
  capagent_requests: session.experiment_manifest?.optimizations?.capagent_requests ?? null,
  phase: session.phase, approved, decisions: (session.gateway_decisions ?? []).length,
  denied: (session.gateway_decisions ?? []).filter(d => d.allowed === false || d.decision === "deny").length,
  pull_request: session.pull_request?.number ?? null, export: exportOk,
  wall_s: Math.round((Date.now() - t0) / 1000)};
writeFileSync(join(dir, "result.json"), JSON.stringify(line));
console.log(JSON.stringify(line));
process.exit(TERMINAL.includes(session.phase) || session.phase === "awaiting_review" ? 0 : 1);
