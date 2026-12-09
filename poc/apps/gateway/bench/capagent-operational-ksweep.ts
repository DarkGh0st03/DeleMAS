// Operational k-sweep of the INTEGRATED CapAgent verifier (the one
// the Gateway uses), comparable to the DeleMAS EVM benchmark: N permissions
// conferred, k presented in one presentation, depth 0 (Root by the
// Orchestrator) and 1 (Child by a specialist). Per verification it records
// the verifier's own perimeters (parse, binding, C deserialization, original
// cap_verify, replay registry) and the wall time of verifyMultiple as seen by
// the caller (adapter included). No DID, registry or status list exists on
// this path (CapAgent does not use them). Measurement tool only.
//   node --experimental-strip-types bench/capagent-operational-ksweep.ts OUT.csv NS KS REPS WARMUP
import {writeFileSync} from "node:fs";
import {
  CapAgentProvider, CapAgentWallet, createCapAgentEngineerPort, loadCapAgentBinding
} from "../../../packages/capagent-mechanism/src/mechanism.mjs";
import {CapAgentVerifier} from "../src/capagent-verifier.ts";

const [out, nsArg = "16,128", ksArg = "1,2,4,8,16,32,64,128", repsArg = "30", warmArg = "5"] = process.argv.slice(2);
const NS = nsArg.split(",").map(Number), KS = ksArg.split(",").map(Number);
const REPS = Number(repsArg), WARMUP = Number(warmArg);
const binding = loadCapAgentBinding();
const ids = {engineer: "did:example:engineer", orchestrator: "did:example:orchestrator", backend: "did:example:backend"};
const repo = "gitea://gitea.local/thesis/sample-app/branches/feature%2Fx";
const status = {type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "1", statusListCredential: "x"};
const iso = () => new Date().toISOString();
const rows = ["n,k,depth,rep,wall_us,parse_us,verify_us,binding_us,deserialize_us,cap_verify_us,replay_us,presentation_bytes,credential_bytes,ok"];
let seq = 0;

for (const n of NS) {
  const perms = Array.from({length: n}, (_, i) => ({resource: `${repo}/files/src/f${i}.ts`, operation: "read_file"}));
  for (const depth of [0, 1]) for (const k of KS.filter(k => k <= n)) {
    for (let rep = 0; rep < WARMUP + REPS; rep++) {
      const samples: Record<string, number>[] = [];
      const provider = new CapAgentProvider(binding);
      const engineer = createCapAgentEngineerPort({binding, provider, identities: ids});
      const orch = new CapAgentWallet({binding, role: "orchestrator", identities: ids});
      const backend = new CapAgentWallet({binding, role: "backend", identities: ids});
      const rootId = `root-${++seq}`;
      const root = await engineer.issueScopedOrchestratorRoot({credential_id: rootId, valid_from: iso(),
        validity_seconds: 600, credential_status: status, permissions: perms});
      orch.storeCredential({credential: root});
      let cred = root, wallet = orch, presenter = "orchestrator";
      if (depth === 1) {
        cred = orch.issueChild({parent_credential_id: rootId, credential_id: `child-${seq}`, delegatee: "backend",
          valid_from: iso(), validity_seconds: 300, credential_status: status, permissions: perms});
        backend.storeCredential({credential: cred}); wallet = backend; presenter = "backend";
      }
      const verifier = new CapAgentVerifier(binding, provider, ids, {timing: {record: s => samples.push(s as never)}});
      const required = perms.slice(0, k);
      const challenge = `challenge-${seq}`;
      const vp = wallet.createPresentation({credential_id: cred.id, credential: cred, disclosed_permissions: required,
        audience: "cloud-access-gateway", challenge}).signed_vp;
      const t0 = process.hrtime.bigint();
      let ok = true;
      try { await verifier.verifyMultiple({presenter: presenter as never, audience: "cloud-access-gateway", challenge,
        required_permissions: required, signed_vp: vp}); } catch { ok = false; }
      const wall = Number(process.hrtime.bigint() - t0) / 1000;
      if (rep < WARMUP) continue;
      const s = samples[0] ?? {};
      rows.push([n, k, depth, rep - WARMUP, wall.toFixed(1), s.parse_us, s.verify_us, s.binding_us, s.deserialize_us,
        s.cap_verify_us, s.replay_us, Buffer.byteLength(vp), Buffer.byteLength(JSON.stringify(cred)), ok].join(","));
    }
    console.error(`n=${n} depth=${depth} k=${k} done`);
  }
}
writeFileSync(out, rows.join("\n") + "\n");
