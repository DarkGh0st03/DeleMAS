// Campaign 2: read or replace the saved repository policy through the console
// API (the policy carries the Engineer-approved project profile).
//
//   node deploy/experiment/campaign2/policy.mjs get REPO > policy.json
//   node deploy/experiment/campaign2/policy.mjs put REPO policy.json
//   node deploy/experiment/campaign2/policy.mjs profile REPO phases.json   (replace only project_profile.phases)
// Prints the SHA-256 of the canonical policy that is in force afterwards.
import {readFileSync} from "node:fs";
import {createHash} from "node:crypto";

const [cmd, repo, file] = process.argv.slice(2);
const BASE = process.env.CONSOLE_URL ?? "http://127.0.0.1:8700";
const env = Object.fromEntries(readFileSync(process.env.ENVFILE ?? ".env", "utf8").split("\n")
  .filter(l => l.includes("=")).map(l => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));
let cookie = "";
async function api(method, path, body) {
  const res = await fetch(BASE + path, {method, headers: {"content-type": "application/json", "x-console-request": "1",
    ...(cookie ? {cookie} : {})}, body: body ? JSON.stringify(body) : undefined});
  const set = res.headers.get("set-cookie"); if (set) cookie = set.split(";")[0];
  const json = await res.json().catch(() => ({}));
  if (!res.ok) throw Error(`${method} ${path} -> ${res.status} ${json.error ?? ""}`);
  return json;
}
const strip = p => { const {saved_at, ...rest} = p; return rest; };
const digest = p => createHash("sha256").update(JSON.stringify(strip(p))).digest("hex");
await api("POST", "/api/login", {username: env.ENGINEER_USERNAME, password: env.ENGINEER_PASSWORD});
const current = (await api("GET", `/api/repos/${repo}`)).policy;
if (cmd === "get") { console.log(JSON.stringify(strip(current), null, 1)); process.exit(0); }
let next;
if (cmd === "put") next = JSON.parse(readFileSync(file, "utf8"));
else if (cmd === "profile") next = {...strip(current), project_profile: {...current.project_profile, phases: JSON.parse(readFileSync(file, "utf8"))}};
else { console.error("usage: policy.mjs get|put|profile REPO [FILE]"); process.exit(2); }
await api("PUT", `/api/repos/${repo}/policy`, strip(next));
const after = (await api("GET", `/api/repos/${repo}`)).policy;
console.error(digest(after));
