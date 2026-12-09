/**
 * CapAgent integration, read batch order (checked after the write-set order
 * defect): the items returned by Prepare and the batch required_permissions
 * follow the SAME order (the request order), so the presentation the agent
 * builds from the items is verified positionally against the same sequence.
 * Real CapAgentVerifier over every permutation of three paths; a presentation
 * in another order is still refused.
 */
import {existsSync} from "node:fs";
import test from "node:test";
import assert from "node:assert/strict";
import {InMemoryAuditSink, InMemoryRequestStore} from "../src/prepare.ts";
import {TrustedAuthorityOnlyGatewayAdmissions} from "../src/trusted-authority-only-admissions.ts";
import {TrustedReadBatchStore, prepareReadBatch, verifyReadBatchItem} from "../src/trusted-read-batch.ts";
import {CapAgentVerifier} from "../src/capagent-verifier.ts";
import {CapAgentProvider, CapAgentWallet, createCapAgentEngineerPort, loadCapAgentBinding,NATIVE_ADDON}
  from "../../../packages/capagent-mechanism/src/mechanism.mjs";

const SHA = "a".repeat(40), branch = "feature/s-batch";
const config = {audience: "cloud-access-gateway", request_ttl_ms: 120_000,
  repository: {authority: "gitea.local", owner: "team", repository: "app"}};
const ids = {engineer: "did:example:engineer", orchestrator: "did:example:orchestrator", backend: "did:example:backend"};
// Skipped when the binding is not built (packages/capagent-mechanism/native).
const skip=existsSync(NATIVE_ADDON)?false:"CapAgent binding not built";
const binding=(skip?null:loadCapAgentBinding()) as any;
const status = {type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "1", statusListCredential: "x"};
const admissions = () => Object.assign(Object.create(TrustedAuthorityOnlyGatewayAdmissions.prototype), {
  preflightCanonicalRequest() {
    return {status: "gateway_permission_preflight_only", authority_digest: "d".repeat(64), runtime_task_id: "dispatch_batch",
      agent_did: ids.backend, plan_task_id: "B-1", pinned_revision: SHA, work_branch: branch, gateway_execution_authorized: false};
  }}) as TrustedAuthorityOnlyGatewayAdmissions;
const permute = <T,>(xs: T[]): T[][] => xs.length <= 1 ? [xs] : xs.flatMap((x, i) => permute([...xs.slice(0, i), ...xs.slice(i + 1)]).map(r => [x, ...r]));
const F = (p: string) => ({resource: `gitea://gitea.local/team/app/branches/feature%2Fs-batch/files/${p}`, operation: "read_file"});
let n = 0;

async function world(paths: string[]) {
  const provider = new CapAgentProvider(binding);
  const engineer = createCapAgentEngineerPort({binding, provider, identities: ids});
  const orch = new CapAgentWallet({binding, role: "orchestrator", identities: ids});
  const backend = new CapAgentWallet({binding, role: "backend", identities: ids});
  const perms = paths.map(F);
  const root = await engineer.issueScopedOrchestratorRoot({credential_id: "urn:root", valid_from: new Date().toISOString(),
    validity_seconds: 600, credential_status: status, permissions: perms});
  orch.storeCredential({credential: root});
  const child = orch.issueChild({parent_credential_id: "urn:root", credential_id: "urn:child", delegatee: "backend",
    valid_from: new Date().toISOString(), validity_seconds: 300, credential_status: status, permissions: perms});
  backend.storeCredential({credential: child});
  return {verifier: new CapAgentVerifier(binding, provider, ids),
    present: (d: object[], a: string, c: string) => backend.createPresentation({credential_id: "urn:child", credential: child,
      disclosed_permissions: d, audience: a, challenge: c}).signed_vp as string};
}

for (const order of permute(["src/a.ts", "src/b.ts", "src/c.ts"])) {
  test("CapAgent read batch accepted in request order " + order.join(","), {skip}, async () => {
    const w = await world(order);
    const store = new InMemoryRequestStore(), batches = new TrustedReadBatchStore();
    const out = prepareReadBatch({task_id: "dispatch_batch", agent_role: "backend", tool: "read_files", arguments: {branch, paths: order}},
      config, {store, audit: new InMemoryAuditSink(), batches, authorityOnlyAdmissions: admissions(), requestId: () => `req_${n++}`});
    const batch = batches.forRequest(out.items[0]!.request_id)!;
    assert.deepEqual(out.items.map(i => i.request_id), [...batch.request_ids]);
    assert.deepEqual(out.items.map(i => i.required_permission), batch.required_permissions.map(x => ({...x})));
    const vp = w.present(out.items.map(i => i.required_permission), out.audience, out.challenge);
    const r = await verifyReadBatchItem(batch, store.get(out.items[0]!.request_id)!, vp, w.verifier, Date.now());
    assert.equal(r.batch_verification, "performed");
  });
}

test("CapAgent read batch: a presentation in another order than the items is refused",{skip},async () => {
  const order = ["src/b.ts", "src/a.ts", "src/c.ts"];
  const w = await world(order);
  const store = new InMemoryRequestStore(), batches = new TrustedReadBatchStore();
  const out = prepareReadBatch({task_id: "dispatch_batch", agent_role: "backend", tool: "read_files", arguments: {branch, paths: order}},
    config, {store, audit: new InMemoryAuditSink(), batches, authorityOnlyAdmissions: admissions(), requestId: () => `req_${n++}`});
  const batch = batches.forRequest(out.items[0]!.request_id)!;
  const vp = w.present([...out.items].reverse().map(i => i.required_permission), out.audience, out.challenge);
  await assert.rejects(verifyReadBatchItem(batch, store.get(out.items[0]!.request_id)!, vp, w.verifier, Date.now()));
});
