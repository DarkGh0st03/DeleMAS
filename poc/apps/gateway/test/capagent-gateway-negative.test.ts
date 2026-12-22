// Negative tests through the REAL Gateway Prepare/Execute with the CapAgent
// verifier (original library). The executor must never be reached.
import {test} from "node:test";
import assert from "node:assert/strict";
import {existsSync} from "node:fs";
import {
  CapAgentProvider, CapAgentWallet, createCapAgentEngineerPort, loadCapAgentBinding, NATIVE_ADDON
} from "../../../packages/capagent-mechanism/src/mechanism.mjs";
import {CapAgentVerifier} from "../src/capagent-verifier.ts";
import {executeAuthorization} from "../src/execute.ts";
import {InMemoryAuditSink, InMemoryRequestStore, prepareAuthorization} from "../src/prepare.ts";
import {MockExecutor} from "./fixtures/mock-executor.ts";

const skip = existsSync(NATIVE_ADDON) ? false : "CapAgent binding not built";
const config = {audience: "cloud-access-gateway", request_ttl_ms: 120_000,
  repository: {authority: "gitea.local", owner: "thesis", repository: "sample-app"}};
const ids = {engineer: "did:example:engineer", orchestrator: "did:example:orchestrator",
  backend: "did:example:backend", test: "did:example:test"};
const repo = "gitea://gitea.local/thesis/sample-app/branches/feature%2Fx";
const fileA = {resource: `${repo}/files/src/a.ts`, operation: "read_file"};
const fileB = {resource: `${repo}/files/src/b.ts`, operation: "read_file"};
const iso = () => new Date().toISOString();
const status = {type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "1", statusListCredential: "x"};

async function world() {
  const binding = loadCapAgentBinding();
  const provider = new CapAgentProvider(binding);
  const engineer = createCapAgentEngineerPort({binding, provider, identities: ids});
  const orch = new CapAgentWallet({binding, role: "orchestrator", identities: ids});
  const backend = new CapAgentWallet({binding, role: "backend", identities: ids});
  const testW = new CapAgentWallet({binding, role: "test", identities: ids});
  const root = await engineer.issueScopedOrchestratorRoot({credential_id: "root-g", valid_from: iso(),
    validity_seconds: 600, credential_status: status, permissions: [fileA, fileB]});
  orch.storeCredential({credential: root});
  const child = (id: string, role: string, perms: object[]) => orch.issueChild({parent_credential_id: "root-g",
    credential_id: id, delegatee: role, valid_from: iso(), validity_seconds: 300, credential_status: status, permissions: perms});
  const cBackend = child("child-backend", "backend", [fileA]);
  const cTest = child("child-test", "test", [fileA, fileB]);
  const store = new InMemoryRequestStore(), audit = new InMemoryAuditSink(), executor = new MockExecutor();
  const verifier = new CapAgentVerifier(binding, provider, ids);
  const deps = {store, audit, verifier, executor, repository: config.repository,
    policy: {evaluate: async () => ({allow: true, policy_version: "test"})},
    nowMs: () => Date.now(), durationNowMs: () => performance.now()};
  let n = 0;
  const prepare = (role: string, path: string) => prepareAuthorization(
    {task_id: "t-" + role, agent_role: role, tool: "read_file", arguments: {branch: "feature/x", path}},
    config, {store, audit, nowMs: () => Date.now(), durationNowMs: () => 1,
      requestId: () => "req-" + (++n), challenge: () => "challenge-" + n});
  const present = (w: CapAgentWallet, c: {id: string}, perm: object, p: {audience: string; challenge: string}) =>
    w.createPresentation({credential_id: c.id, credential: c, disclosed_permissions: [perm],
      audience: p.audience, challenge: p.challenge}).signed_vp;
  return {engineer, backend, testW, cBackend, cTest, deps, executor, prepare, present};
}
const execute = (w: Awaited<ReturnType<typeof world>>, request_id: string, signed_vp: string) =>
  executeAuthorization({request_id, signed_vp}, w.deps as never);

test("control: an honest presentation is executed once", {skip}, async () => {
  const w = await world();
  const p = w.prepare("backend", "src/a.ts");
  const r = await execute(w, p.request_id, w.present(w.backend, w.cBackend, p.required_permission, p));
  assert.equal(r.decision, "allow");
  assert.equal(w.executor.callCount, 1);
  // Common infrastructure: the prepared request is one-shot.
  await assert.rejects(execute(w, p.request_id, w.present(w.backend, w.cBackend, p.required_permission, p)),
    (e: {code?: string}) => e.code === "replay_detected");
  assert.equal(w.executor.callCount, 1);
});

test("negatives never reach the executor", {skip}, async () => {
  const w = await world();
  const denied = async (request_id: string, vp: string) => {
    await assert.rejects(execute(w, request_id, vp));
  };
  // 1. presentation bound to another challenge (another prepared request)
  const p1 = w.prepare("backend", "src/a.ts"), p2 = w.prepare("backend", "src/a.ts");
  await denied(p2.request_id, w.present(w.backend, w.cBackend, p1.required_permission, p1));
  // 2. a resource outside the Child: a request made against the Child's capability for b.ts
  const p3 = w.prepare("backend", "src/b.ts");
  assert.throws(() => w.present(w.backend, w.cBackend, p3.required_permission, p3));
  const forged = JSON.parse(w.present(w.backend, w.cBackend, fileA, p3));
  await denied(p3.request_id, JSON.stringify(forged));
  // 3. another agent's Child presented for the backend's request
  const p4 = w.prepare("backend", "src/a.ts");
  await denied(p4.request_id, w.present(w.testW, w.cTest, p4.required_permission, p4));
  // 4. tampered request (one hex digit of the request flipped)
  const p5 = w.prepare("backend", "src/a.ts");
  const t = JSON.parse(w.present(w.backend, w.cBackend, p5.required_permission, p5));
  t.requests[0].request = t.requests[0].request.replace(/"([0-9a-f]{16})/u, (_: string, h: string) =>
    '"' + (h[0] === "a" ? "b" : "a") + h.slice(1));
  await denied(p5.request_id, JSON.stringify(t));
  // 5. malformed presentation
  const p6 = w.prepare("backend", "src/a.ts");
  await denied(p6.request_id, "not a presentation");
  // 6. Root withdrawn at the provider after the presentation was made
  const p7 = w.prepare("backend", "src/a.ts");
  const vp7 = w.present(w.backend, w.cBackend, p7.required_permission, p7);
  await w.engineer.revokeRoot("root-g");
  await denied(p7.request_id, vp7);
  assert.equal(w.executor.callCount, 0);
});
