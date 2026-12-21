// Preliminary offline comparison (before/after the adaptation). One process per (root, workload, granularity).
// node --experimental-strip-types perf.mjs <repoRoot> <workload> <granularity> <reps>
import {readFileSync} from "node:fs";
const [root, wl, gran, repsArg] = process.argv.slice(2);
const REPS = Number(repsArg ?? 5);
const M = await import(root + "/poc/packages/capagent-mechanism/src/mechanism.mjs");
const {CapAgentVerifier} = await import(root + "/poc/apps/gateway/src/capagent-verifier.ts");
const ids = {engineer: "did:example:engineer", orchestrator: "did:example:orchestrator", backend: "did:example:backend"};
const status = {type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "1", statusListCredential: "x"};
const base = "gitea://gitea.local/thesis/delemas-demo-iam-console/branches/feature%2Fs-0123456789ab";
const fileOf = (len, i) => { const h = `${base}/files/src/f${String(i).padStart(3, "0")}/`; return h + "p".repeat(Math.max(1, len - h.length - 3)) + ".ts"; };

let rootPerms, childPerms;
if (wl === "iam") {
  rootPerms = JSON.parse(readFileSync(new URL("./iam-perms.json", import.meta.url)));
  // A specialist Child as in the session: the exact reads and updates of the backend files.
  childPerms = rootPerms.filter(p => /apps\/backend|packages\/shared/.test(p.resource) && /read_file|update_file/.test(p.operation));
} else {
  const [, n, len] = /^n(\d+)l(\d+)$/.exec(wl).map(Number);
  rootPerms = Array.from({length: n}, (_, i) => ({resource: fileOf(len, i), operation: "read_file"}));
  childPerms = rootPerms;
}
const med = a => { const s = [...a].sort((x, y) => x - y); return s[Math.floor(s.length / 2)]; };
const ms = t0 => Number(process.hrtime.bigint() - t0) / 1e6;
const times = {issue_root: [], issue_child: [], present: [], verify: []};
let sizes = {};
for (let rep = -1; rep < REPS; rep++) {
  const binding = M.loadCapAgentBinding();
  const provider = new M.CapAgentProvider(binding);
  const eng = M.createCapAgentEngineerPort({binding, provider, identities: ids});
  const orch = new M.CapAgentWallet({binding, role: "orchestrator", identities: ids, requestGranularity: gran});
  const be = new M.CapAgentWallet({binding, role: "backend", identities: ids, requestGranularity: gran});
  const v = new CapAgentVerifier(binding, provider, ids, {requestGranularity: gran});
  const rid = "root-" + (rep + 1);
  let t = process.hrtime.bigint();
  const rootCred = await eng.issueScopedOrchestratorRoot({credential_id: rid, valid_from: new Date().toISOString(),
    validity_seconds: 600, credential_status: status, permissions: rootPerms});
  const tRoot = ms(t);
  orch.storeCredential({credential: rootCred});
  t = process.hrtime.bigint();
  const child = orch.issueChild({parent_credential_id: rid, credential_id: rid + "-c", delegatee: "backend",
    valid_from: new Date().toISOString(), validity_seconds: 300, credential_status: status, permissions: childPerms});
  const tChild = ms(t);
  t = process.hrtime.bigint();
  const vp = be.createPresentation({credential_id: child.id, credential: child, disclosed_permissions: childPerms,
    audience: "gateway", challenge: "c" + rep}).signed_vp;
  const tPres = ms(t);
  let tVer = null, verdict = "accepted";
  t = process.hrtime.bigint();
  try { await v.verifyMultiple({presenter: "backend", audience: "gateway", challenge: "c" + rep, required_permissions: childPerms, signed_vp: vp}); tVer = ms(t); }
  catch (e) { verdict = "rejected:" + String(e?.message ?? e).slice(0, 60); }
  if (rep >= 0) { times.issue_root.push(tRoot); times.issue_child.push(tChild); times.present.push(tPres); if (tVer !== null) times.verify.push(tVer); }
  sizes = {
    root_permissions: rootPerms.length, child_permissions: childPerms.length,
    root_capabilities: rootCred.capagent.capabilities.length, child_capabilities: child.capagent.capabilities.length,
    root_envelope_bytes: Buffer.byteLength(JSON.stringify(rootCred)), child_envelope_bytes: Buffer.byteLength(JSON.stringify(child)),
    max_child_capability_bytes: Math.max(...child.capagent.capabilities.map(c => Buffer.byteLength(c.cap))),
    requests: JSON.parse(vp).requests.length, presentation_bytes: Buffer.byteLength(vp), verdict
  };
}
const ru = process.resourceUsage();
console.log(JSON.stringify({root: root.includes("before") ? "before" : "after", workload: wl, granularity: gran, ...sizes,
  issue_root_ms: med(times.issue_root), issue_child_ms: med(times.issue_child), present_ms: med(times.present),
  verify_ms: times.verify.length ? med(times.verify) : null, max_rss_mb: Math.round(ru.maxRSS / 1024)}));
