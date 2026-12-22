/**
 * Size, count and time of grouped CapAgent evidence for one checkout.
 *
 *   node --experimental-strip-types measure.mjs CHECKOUT [REPS] > result.json
 *
 * CHECKOUT is the root of a checkout whose binding is built (native/). Running
 * it on the commit before and after the change compares them on the same
 * workloads. Everything runs in one process: no network, Gateway, OPA or
 * database. Each presentation is verified twice, like a write-set: admission
 * and revalidation; both call cap_verify once per request.
 * The permissions are those of the IAM scenario of the resource-size
 * measurements (iam-perms.json), as exact files or as directory grants.
 */
import {readFileSync} from "node:fs";
const [root, repsArg] = process.argv.slice(2), REPS = Number(repsArg ?? 40);
const M = await import(root + "/poc/packages/capagent-mechanism/src/mechanism.mjs");
const E = await import(root + "/poc/packages/capagent-mechanism/src/encoding.mjs");
const {CapAgentVerifier} = await import(root + "/poc/apps/gateway/src/capagent-verifier.ts");
const ids = {engineer: "did:example:engineer", orchestrator: "did:example:orchestrator", backend: "did:example:backend"};
const status = {type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "1", statusListCredential: "x"};
const iam = JSON.parse(readFileSync(new URL("../../capagent-resource-size-2026-12-21/tools/iam-perms.json", import.meta.url)));
const isFile = p => p.resource.includes("/files/");
const uniq = a => [...new Map(a.map(p => [p.operation + " " + p.resource, p])).values()];
const lift = depth => uniq(iam.map(p => { if (!isFile(p) || !/^(read|update)_file$/.test(p.operation)) return p;
  const [b, f] = p.resource.split("/files/"), s = f.split("/").slice(0, -1);
  return {resource: b + "/directories/" + s.slice(0, depth).join("/"), operation: p.operation}; }));
const base = iam.find(isFile).resource.split("/files/")[0];
const many = n => Array.from({length: n}, (_, i) => ({resource: `${base}/files/src/server/module-${String(i).padStart(3, "0")}.ts`, operation: "read_file"}));
const src = [{resource: base + "/directories/src", operation: "read_file"}];
const work = iam.filter(p => isFile(p) && /^(read|update)_file$/.test(p.operation));
const reads = work.filter(p => p.operation === "read_file"), updates = work.filter(p => p.operation === "update_file");
const WORKLOADS = [
  ["IAM, exact Root", iam, work, [reads, updates]],
  ["IAM, parent directories", lift(99), work, [reads, updates]],
  ["IAM, top-level directories", lift(1), work, [reads, updates]],
  ...[2, 8, 32, 128].map(n => [`${n} files, directory Root and Child`, src, src, [many(n)]]),
  ...[2, 8, 32, 128].map(n => [`${n} files, exact Root and Child`, many(n), many(n), [many(n)]])
];
const us = t => Number(process.hrtime.bigint() - t) / 1000, B = s => Buffer.byteLength(typeof s === "string" ? s : JSON.stringify(s));
const q = (a, p) => { const s = [...a].sort((x, y) => x - y); return +s[Math.min(s.length - 1, Math.floor(p * s.length))].toFixed(1); };
const binding = M.loadCapAgentBinding(), out = [];
for (const [name, rootPerms, childPerms, presentations] of WORKLOADS) {
  const T = {present: [], admission: [], revalidation: []}; let z;
  for (let r = -5; r < REPS; r++) {
    const provider = new M.CapAgentProvider(binding), eng = M.createCapAgentEngineerPort({binding, provider, identities: ids});
    let calls = 0; const counted = {...binding, verify: (...a) => (calls++, binding.verify(...a))};
    const orch = new M.CapAgentWallet({binding, role: "orchestrator", identities: ids, requestGranularity: "grouped"});
    const agent = new M.CapAgentWallet({binding, role: "backend", identities: ids, requestGranularity: "grouped"});
    const v = new CapAgentVerifier(counted, provider, ids, {requestGranularity: "grouped"});
    const rc = await eng.issueScopedOrchestratorRoot({credential_id: "root", validity_seconds: 900, credential_status: status, permissions: rootPerms});
    orch.storeCredential({credential: rc});
    const cc = orch.issueChild({parent_credential_id: "root", credential_id: "child", delegatee: "backend", validity_seconds: 600, credential_status: status, permissions: childPerms});
    let p = 0, a = 0, x = 0, requests = 0, bytes = 0, max = 0, admission = 0, revalidation = 0;
    for (const [i, perms] of presentations.entries()) {
      const challenge = `c${r}-${i}`; let t = process.hrtime.bigint();
      const vp = agent.createPresentation({credential_id: "child", credential: cc, disclosed_permissions: perms, audience: "gateway", challenge}).signed_vp; p += us(t);
      const req = {presenter: "backend", audience: "gateway", challenge, required_permissions: perms, signed_vp: vp};
      calls = 0; t = process.hrtime.bigint(); await v.verifyMultiple(req); a += us(t); admission += calls;
      calls = 0; t = process.hrtime.bigint(); await v.revalidateAdmittedMultiple(req); x += us(t); revalidation += calls;
      requests += JSON.parse(vp).requests.length; bytes += B(vp); max = Math.max(max, B(vp));
    }
    if (r >= 0) { T.present.push(p); T.admission.push(a); T.revalidation.push(x); }
    z = {workload: name, root_permissions: rootPerms.length, root_capabilities: rc.capagent.capabilities.length, root_bytes: B(rc),
      child_permissions: childPerms.length, child_capabilities: cc.capagent.capabilities.length, child_bytes: B(cc),
      presentations: presentations.length, presented_permissions: presentations.flat().length, requests,
      cap_verify_admission: admission, cap_verify_revalidation: revalidation, presentation_bytes: bytes, max_presentation_bytes: max};
  }
  // Cost of the common directory alone (computed once by the wallet and once by each verification).
  if (E.commonScope) { const g = presentations[0].map(p => p.resource), N = 2000; for (let i = 0; i < N; i++) E.commonScope(g);
    const t = process.hrtime.bigint(); for (let i = 0; i < N; i++) E.commonScope(g); z.common_scope_us = +(us(t) / N).toFixed(2); }
  for (const [k, a] of Object.entries(T)) z[k + "_us"] = {median: q(a, 0.5), p25: q(a, 0.25), p75: q(a, 0.75)};
  out.push(z);
}
console.log(JSON.stringify({schema: "capagent-common-directory-measure/v1", binding_patches: binding.capagentPatch, reps: REPS, node: process.version, workloads: out}, null, 1));
