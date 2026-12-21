// Differential check: same deterministic scenarios on two installations (before/after),
// decisions written as JSON. Usage: node --experimental-strip-types differential.mjs <repoRoot> <out.json> [scenarios]
import {writeFileSync} from "node:fs";
const [root, out, nArg] = process.argv.slice(2);
const N = Number(nArg ?? 300);
const M = await import(root + "/poc/packages/capagent-mechanism/src/mechanism.mjs");
const E = await import(root + "/poc/packages/capagent-mechanism/src/encoding.mjs");
const {CapAgentVerifier} = await import(root + "/poc/apps/gateway/src/capagent-verifier.ts");

let seed = 20261221;
const rnd = () => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed / 0x7fffffff; };
const pick = a => a[Math.floor(rnd() * a.length)];
const ids = {engineer: "did:example:engineer", orchestrator: "did:example:orchestrator", backend: "did:example:backend"};
const status = {type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "1", statusListCredential: "x"};
const base = "gitea://gitea.local/acme/app/branches/feature%2Fs-0123456789ab";
const repo = "gitea://gitea.local/acme/app";
const iso = () => new Date().toISOString();
const DIRS = ["src", "src/server", "src/client", "docs", "tests", "packages/shared/src"];
const fileIn = d => `${base}/files/${d}/${pick(["a", "b", "c", "user", "index", "routes"])}${Math.floor(rnd() * 40)}.${pick(["ts", "js", "md"])}`;

function scenario() {
  const ops = ["read_file", "update_file", "create_file"];
  const root = new Map();
  const add = p => root.set(p.operation + "\n" + p.resource, p);
  const nExact = 1 + Math.floor(rnd() * 30);
  for (let i = 0; i < nExact; i++) add({resource: fileIn(pick(DIRS)), operation: pick(ops)});
  if (rnd() < 0.6) add({resource: `${base}/directories/${pick(DIRS)}`, operation: pick(["read_file", "update_file"])});
  if (rnd() < 0.3) add({resource: base, operation: "run_tests"});
  if (rnd() < 0.3) add({resource: repo, operation: "create_branch"});
  const rootPerms = [...root.values()];
  // Child: subset of the Root, plus exact files and subdirectories under directory grants.
  const child = new Map();
  for (const p of rootPerms) if (rnd() < 0.5) child.set(p.operation + "\n" + p.resource, p);
  for (const p of rootPerms) if (p.resource.includes("/directories/") && rnd() < 0.7) {
    const d = p.resource.split("/directories/")[1];
    const f = {resource: fileIn(d), operation: p.operation};
    child.set(f.operation + "\n" + f.resource, f);
    if (rnd() < 0.3) { const sd = {resource: `${base}/directories/${d}/sub`, operation: p.operation}; child.set(sd.operation + "\n" + sd.resource, sd); }
  }
  if (!child.size) child.set(rootPerms[0].operation + "\n" + rootPerms[0].resource, rootPerms[0]);
  const childPerms = [...child.values()];
  // Unauthorized candidates for the Child.
  const bad = [
    {resource: fileIn("outside"), operation: "read_file"},
    {resource: childPerms[0].resource, operation: childPerms[0].operation === "read_file" ? "update_file" : "read_file"},
    ...rootPerms.filter(p => !child.has(p.operation + "\n" + p.resource)).slice(0, 2)
  ];
  // A widening Child request (not in the Root).
  const widen = [...childPerms.slice(0, 2), {resource: fileIn("elsewhere"), operation: "update_file"}];
  return {rootPerms, childPerms, bad, widen};
}

const decisions = [];
const record = (id, what, v) => decisions.push({id, what, v});
for (let i = 0; i < N; i++) {
  const sc = scenario();
  const binding = M.loadCapAgentBinding();
  const provider = new M.CapAgentProvider(binding);
  const eng = M.createCapAgentEngineerPort({binding, provider, identities: ids});
  const wallets = g => ({orch: new M.CapAgentWallet({binding, role: "orchestrator", identities: ids, requestGranularity: g}),
    be: new M.CapAgentWallet({binding, role: "backend", identities: ids, requestGranularity: g})});
  const W = {"per-permission": wallets("per-permission"), "grouped": wallets("grouped")};
  const rootId = "root-" + i;
  const root = await eng.issueScopedOrchestratorRoot({credential_id: rootId, valid_from: iso(), validity_seconds: 600,
    credential_status: status, permissions: sc.rootPerms});
  for (const g of Object.keys(W)) W[g].orch.storeCredential({credential: root});
  let child;
  try {
    child = W["per-permission"].orch.issueChild({parent_credential_id: rootId, credential_id: rootId + "-c", delegatee: "backend",
      valid_from: iso(), validity_seconds: 300, credential_status: status, permissions: sc.childPerms});
    record(i, "issue_child", "ok");
  } catch { record(i, "issue_child", "refused"); continue; }
  try {
    W["per-permission"].orch.issueChild({parent_credential_id: rootId, credential_id: rootId + "-w", delegatee: "backend",
      valid_from: iso(), validity_seconds: 300, credential_status: status, permissions: sc.widen});
    record(i, "issue_widening_child", "ok");
  } catch { record(i, "issue_widening_child", "refused"); }
  for (const g of Object.keys(W)) {
    const v = new CapAgentVerifier(binding, provider, ids, {requestGranularity: g});
    // Authorized subsets (deterministic): whole Child, first, every second.
    const subsets = [sc.childPerms, sc.childPerms.slice(0, 1), sc.childPerms.filter((_, k) => k % 2 === 0)];
    for (const [k, perms] of subsets.entries()) {
      const ch = `${g}-${i}-${k}`;
      let d;
      try {
        const vp = W[g].be.createPresentation({credential_id: child.id, credential: child, disclosed_permissions: perms,
          audience: "gateway", challenge: ch}).signed_vp;
        await v.verifyMultiple({presenter: "backend", audience: "gateway", challenge: ch, required_permissions: perms, signed_vp: vp});
        d = "accepted";
      } catch (e) { d = "rejected:" + (/not held/.test(String(e?.message)) ? "not_held" : "verify"); }
      record(i, `${g}:subset${k}`, d);
    }
    // Unauthorized: the wallet refuses, and a forged request on every Child capability is refused by the verifier.
    for (const [k, bad] of sc.bad.entries()) {
      let walletDecision;
      try { W[g].be.createPresentation({credential_id: child.id, credential: child, disclosed_permissions: [bad],
        audience: "gateway", challenge: "b"}); walletDecision = "presented"; } catch { walletDecision = "not_held"; }
      record(i, `${g}:bad${k}:wallet`, walletDecision);
      let anyAccepted = false;
      const cids = {rootId, rootHolder: ids.orchestrator, childId: child.id, childHolder: ids.backend};
      for (const [c, capEntry] of child.capagent.capabilities.entries()) {
        const ch = `f-${g}-${i}-${k}-${c}`;
        try {
          const params = E.requestParamsBound(bad, cids, E.requestBinding("gateway", ch));
          const req = binding.request(null, capEntry.cap, params);
          const vp = g === "per-permission"
            ? JSON.stringify({mechanism: "capagent", version: 1, credential_id: child.id, root_credential_id: rootId, depth: 1, requests: [req]})
            : JSON.stringify({mechanism: "capagent", version: 2, granularity: "grouped", credential_id: child.id, root_credential_id: rootId, depth: 1,
                requests: [{covers: [0], request: req}]});
          await v.verifyMultiple({presenter: "backend", audience: "gateway", challenge: ch, required_permissions: [bad], signed_vp: vp});
          anyAccepted = true;
        } catch { /* refused */ }
      }
      record(i, `${g}:bad${k}:forged`, anyAccepted ? "ACCEPTED" : "refused");
    }
  }
}
writeFileSync(out, JSON.stringify(decisions));
const count = {};
for (const d of decisions) count[d.v] = (count[d.v] ?? 0) + 1;
console.log(root, decisions.length, JSON.stringify(count));
