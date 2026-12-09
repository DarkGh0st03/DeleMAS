/**
 * Level 1 (mechanism in isolation) for CapAgent, aligned with the DeleMAS core
 * microbenchmark (examples/multi_permission_benchmark.rs, see docs/VALIDATION.md): n = 1, 4, 16, 64 permissions, Root (depth 0) and
 * Root+Child (depth 1), all n permissions presented and verified.
 *
 * Perimeter: the INTEGRATED mechanism (original library + adapter encoding,
 * bundles of <= 15 tokens per capability), in process, without Gateway, OPA,
 * Gitea, wallets or IPC. Operations and their DeleMAS counterpart in the
 * DeleMAS benchmark (examples/multi_permission_benchmark.rs, in-memory resolvers):
 *   issue_root        provider C0 + Engineer derivation of the Root bundle
 *                     <-> 3_credential_issuance/issue_root_vc (+ 1_/2_ accumulator, witnesses)
 *   issue_child       Orchestrator derivation of the Child bundle (depth 1)
 *                     <-> 4_authority_derivation/issue_child_vc_from_root
 *   present           one request per permission (Alg. 2)
 *                     <-> 5_presentation_construction/issue_vp_jwt_total
 *   verify_mechanism  parameter construction + binding verify per permission
 *                     (cap_verify, leaf-expiry correction), no replay registry
 *                     <-> 0_end_to_end_inmem/verify_verifiable_presentation
 *   verify_admission  CapAgentVerifier admission: verify_mechanism + request
 *                     inspection + uid replay registry (Gateway adapter; DeleMAS
 *                     has no counterpart in the core: its replay protection is
 *                     the Gateway challenge, common infrastructure)
 *   cap_verify_c      sum of the original cap_verify() alone, timed in C
 *   deserialize_c     C deserialization inside the binding
 * Primitives of the library alone (no adapter) are outside this script.
 *
 *   node --experimental-strip-types bench/level1.mjs OUT_DIR [warmup=10] [reps=100]
 * Writes raw.csv (op,n,depth,iter,us), summary.csv and environment.json.
 */
import {mkdirSync, writeFileSync} from "node:fs";
import {join} from "node:path";
import os from "node:os";
import {CapAgentProvider, CapAgentWallet, createCapAgentEngineerPort, loadCapAgentBinding} from "../src/mechanism.mjs";
import {CapAgentVerifier} from "../../../apps/gateway/src/capagent-verifier.ts";
import {requestParams} from "../src/encoding.mjs";

const [out, warm = "10", reps = "100"] = process.argv.slice(2);
if (!out) throw Error("usage: level1.mjs OUT_DIR [warmup] [reps]");
mkdirSync(out, {recursive: true});
const binding = loadCapAgentBinding();
const ids = {engineer: "did:example:engineer", orchestrator: "did:example:orchestrator", backend: "did:example:backend"};
const ids_ = ids;
const status = {type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "1", statusListCredential: "x"};
const perms = n => Array.from({length: n}, (_, i) => ({
  resource: `gitea://gitea.local/thesis/sample-app/branches/feature%2Fx/files/src/f${i}.ts`, operation: "read_file"}));
const rows = [];
const t = () => process.hrtime.bigint();
const us = a => Number(process.hrtime.bigint() - a) / 1000;
let seq = 0;
// NS (permissions in the credential) and KS (permissions
// presented/requested; "all" = n) via environment; defaults as before.
const NS = (process.env.NS ?? "1,4,16,64").split(",").map(Number);
const KS = (process.env.KS ?? "all").split(",");
for (const n of NS) for (const kspec of KS) for (const depth of [0, 1]) {
  const k = kspec === "all" ? n : Number(kspec);
  if (k > n) continue;
  for (let it = -Number(warm); it < Number(reps); it++) {
    const provider = new CapAgentProvider(binding);
    const engineer = createCapAgentEngineerPort({binding, provider, identities: ids});
    const orch = new CapAgentWallet({binding, role: "orchestrator", identities: ids});
    const backend = new CapAgentWallet({binding, role: "backend", identities: ids});
    const verifier = new CapAgentVerifier(binding, provider, ids);
    const p = perms(n), rootId = `root-${++seq}`;
    const now = new Date().toISOString();
    let a = t();
    const root = await engineer.issueScopedOrchestratorRoot({credential_id: rootId, valid_from: now,
      validity_seconds: 600, credential_status: status, permissions: p});
    const issueRoot = us(a);
    orch.storeCredential({credential: root});
    let issueChild, cred = root, wallet = orch, role = "orchestrator";
    if (depth === 1) {
      a = t();
      cred = orch.issueChild({parent_credential_id: rootId, credential_id: rootId + "-c", delegatee: "backend",
        valid_from: now, validity_seconds: 300, credential_status: status, permissions: p});
      issueChild = us(a); wallet = backend; role = "backend";
    }
    a = t();
    const q = p.slice(0, k);
    const vp = wallet.createPresentation({credential_id: cred.id, credential: depth ? cred : undefined,
      disclosed_permissions: q, audience: "gw", challenge: "ch-" + seq}).signed_vp;
    const present = us(a);
    // verify_mechanism: the same checks without the Gateway adapter state.
    const pres = JSON.parse(vp), root0 = provider.rootFor(rootId);
    const pids = depth === 0 ? {rootId, rootHolder: ids_.orchestrator}
      : {rootId, rootHolder: ids_.orchestrator, childId: cred.id, childHolder: ids_.backend};
    let capC = 0, deserC = 0;
    a = t();
    for (let i = 0; i < q.length; i++) {
      const v = binding.verify(root0, pres.requests[i], requestParams(q[i], pids, "gw", "ch-" + seq), true);
      if (v.status !== 0) throw Error("verify_mechanism rejected " + v.status);
      capC += v.cap_verify_ns / 1000; deserC += v.deserialize_ns / 1000;
    }
    const verifyMech = us(a);
    a = t();
    await verifier.verifyMultiple({presenter: role, audience: "gw", challenge: "ch-" + seq, required_permissions: q, signed_vp: vp});
    const verify = us(a);
    if (it < 0) continue;
    rows.push(["issue_root", n, k, depth, it, issueRoot, root.capagent.capabilities.length]);
    if (depth === 1) rows.push(["issue_child", n, k, depth, it, issueChild, cred.capagent.capabilities.length]);
    rows.push(["credential_bytes", n, k, depth, it, 0, Buffer.byteLength(JSON.stringify(cred))]);
    rows.push(["present", n, k, depth, it, present, Buffer.byteLength(vp)]);
    rows.push(["verify_mechanism", n, k, depth, it, verifyMech, Buffer.byteLength(vp)]);
    rows.push(["cap_verify_c", n, k, depth, it, capC, ""]);
    rows.push(["deserialize_c", n, k, depth, it, deserC, ""]);
    rows.push(["verify_admission", n, k, depth, it, verify, Buffer.byteLength(vp)]);
  }
}
writeFileSync(join(out, "raw.csv"), "op,n,k,depth,iter,us,extra\n" + rows.map(r => r.join(",")).join("\n") + "\n");
const groups = new Map();
for (const [op, n, kk, depth, , v, extra] of rows) {
  const k = `${op},${n},${kk},${depth}`;
  if (!groups.has(k)) groups.set(k, {v: [], extra});
  groups.get(k).v.push(v);
}
const q = (s, p) => s[Math.min(s.length - 1, Math.max(0, Math.round(p * (s.length - 1))))];
const lines = ["op,n,k,depth,count,mean_us,sd_us,median_us,p5_us,p95_us,extra(caps|bytes)"];
for (const [k, {v, extra}] of groups) {
  const s = [...v].sort((x, y) => x - y), m = s.reduce((a, b) => a + b, 0) / s.length;
  const sd = Math.sqrt(s.reduce((a, b) => a + (b - m) ** 2, 0) / s.length);
  lines.push([k, s.length, m.toFixed(1), sd.toFixed(1), q(s, .5).toFixed(1), q(s, .05).toFixed(1), q(s, .95).toFixed(1), extra].join(","));
}
writeFileSync(join(out, "summary.csv"), lines.join("\n") + "\n");
writeFileSync(join(out, "environment.json"), JSON.stringify({
  date: new Date().toISOString(), capagent_commit: binding.capagentCommit, node: process.version,
  openssl: process.versions.openssl, cpu: os.cpus()[0]?.model, cpus: os.cpus().length, loadavg: os.loadavg(),
  warmup: Number(warm), reps: Number(reps), note: "Preliminary: shared VM. Fresh provider/wallets per iteration."
}, null, 1));
console.log(lines.join("\n"));
