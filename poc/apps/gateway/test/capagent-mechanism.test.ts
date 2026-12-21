// CapAgent mechanism: delegation subsystem with the original library.
// Skipped when the binding is not built (packages/capagent-mechanism/native).
import {test} from "node:test";
import assert from "node:assert/strict";
import {existsSync} from "node:fs";
import {
  CapAgentProvider, CapAgentWallet, createCapAgentEngineerPort, loadCapAgentBinding, NATIVE_ADDON
} from "../../../packages/capagent-mechanism/src/mechanism.mjs";
import {groupPermissions, scopeForm} from "../../../packages/capagent-mechanism/src/encoding.mjs";
import {CapAgentVerifier} from "../src/capagent-verifier.ts";
import {VerificationRejectedError} from "../src/errors.ts";

const skip = existsSync(NATIVE_ADDON) ? false : "CapAgent binding not built";
const ids = {
  engineer: "did:example:engineer", orchestrator: "did:example:orchestrator",
  backend: "did:example:backend", test: "did:example:test"
};
const repo = "gitea://gitea.local/acme/app/branches/main";
const file = (p: string) => `${repo}/files/${p}`;
const dir = (p: string) => p ? `${repo}/directories/${p}` : `${repo}/directories`;
const iso = (s = 0) => new Date(Date.now() + s * 1000).toISOString();
const status = {type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "1", statusListCredential: "x"};

function setup() {
  const binding = loadCapAgentBinding();
  const provider = new CapAgentProvider(binding);
  const engineer = createCapAgentEngineerPort({binding, provider, identities: ids});
  const orch = new CapAgentWallet({binding, role: "orchestrator", identities: ids});
  const backend = new CapAgentWallet({binding, role: "backend", identities: ids});
  const testWallet = new CapAgentWallet({binding, role: "test", identities: ids});
  const verifier = new CapAgentVerifier(binding, provider, ids);
  return {binding, provider, engineer, orch, backend, testWallet, verifier};
}
const rootPerms = [
  {resource: file("src/a.ts"), operation: "read_file"},
  {resource: file("src/a.ts"), operation: "update_file"},
  {resource: file("src/b.ts"), operation: "read_file"},
  {resource: dir("docs"), operation: "read_file"}
];
async function issued(s: ReturnType<typeof setup>, rootId = "root-1") {
  const root = await s.engineer.issueScopedOrchestratorRoot({
    credential_id: rootId, valid_from: iso(), validity_seconds: 600, credential_status: status, permissions: rootPerms
  });
  s.orch.storeCredential({credential: root});
  const child = s.orch.issueChild({
    parent_credential_id: rootId, credential_id: rootId + "-child-backend", delegatee: "backend",
    valid_from: iso(), validity_seconds: 300, credential_status: status,
    permissions: [rootPerms[1], {resource: file("docs/guide.md"), operation: "read_file"}]
  });
  return {root, child};
}
const present = (w: CapAgentWallet, credential: unknown, credential_id: string, perms: object[], challenge = "c-1") =>
  w.createPresentation({credential_id, disclosed_permissions: perms, audience: "gateway", challenge, credential}).signed_vp;

test("Root and Child flow is accepted with the exact permissions", {skip}, async () => {
  const s = setup();
  const {root, child} = await issued(s);
  assert.equal(root.credentialSubject.sub, ids.orchestrator);
  assert.equal(child.credentialSubject.sub, ids.backend);
  const vp0 = present(s.orch, undefined, "root-1", [rootPerms[0]]);
  const v0 = await s.verifier.verify({presenter: "orchestrator", audience: "gateway", challenge: "c-1",
    required_permission: rootPerms[0], signed_vp: vp0});
  assert.deepEqual([v0.hierarchy_depth, v0.credential_id, v0.issuer_id, v0.presenter_id],
    [0, "root-1", ids.engineer, ids.orchestrator]);
  const perms = [rootPerms[1], {resource: file("docs/guide.md"), operation: "read_file"}];
  const vp1 = present(s.backend, child, child.id, perms);
  const v1 = await s.verifier.verifyMultiple({presenter: "backend", audience: "gateway", challenge: "c-1",
    required_permissions: perms, signed_vp: vp1});
  assert.deepEqual([v1.hierarchy_depth, v1.credential_id, v1.root_credential_id, v1.issuer_id],
    [1, child.id, "root-1", ids.orchestrator]);
});

test("no widening: operation, resource, sibling directory and Child derivation", {skip}, async () => {
  const s = setup();
  const {root, child} = await issued(s);
  // update on b.ts was never granted (read on b.ts and update on a.ts were).
  assert.throws(() => present(s.orch, undefined, "root-1", [{resource: file("src/b.ts"), operation: "update_file"}]));
  assert.throws(() => s.orch.issueChild({parent_credential_id: "root-1", credential_id: "c2", delegatee: "test",
    valid_from: iso(), validity_seconds: 60, credential_status: status,
    permissions: [{resource: file("docs2/x.md"), operation: "read_file"}]}));
  // A forged presentation for a permission outside the Child: the wallet refuses,
  // and a hand-made request against the right capability fails in the library.
  const vp = present(s.backend, child, child.id, [rootPerms[1]]);
  await assert.rejects(s.verifier.verify({presenter: "backend", audience: "gateway", challenge: "c-1",
    required_permission: {resource: file("src/b.ts"), operation: "update_file"}, signed_vp: vp}), VerificationRejectedError);
  assert.ok(root);
});

test("binding: challenge, audience, presenter name, depth and replay", {skip}, async () => {
  const s = setup();
  const {child} = await issued(s);
  const p = [rootPerms[1]];
  const ctx = (signed_vp: string, over: object = {}) => ({presenter: "backend" as const, audience: "gateway",
    challenge: "c-1", required_permission: p[0]!, signed_vp, ...over});
  await assert.rejects(s.verifier.verify(ctx(present(s.backend, child, child.id, p), {challenge: "c-2"})), VerificationRejectedError);
  await assert.rejects(s.verifier.verify(ctx(present(s.backend, child, child.id, p), {audience: "other"})), VerificationRejectedError);
  // Another role presenting the backend's Child is identified as a different holder.
  await assert.rejects(s.verifier.verify(ctx(present(s.backend, child, child.id, p), {presenter: "test"})), VerificationRejectedError);
  // Claiming another credential id or depth breaks the locked ids or the chain length.
  const forged = JSON.parse(present(s.backend, child, child.id, p));
  await assert.rejects(s.verifier.verify(ctx(JSON.stringify({...forged, credential_id: "root-1-child-test"}))), VerificationRejectedError);
  await assert.rejects(s.verifier.verify(ctx(JSON.stringify({...forged, depth: 0, credential_id: "root-1"}),
    {presenter: "orchestrator"})), VerificationRejectedError);
  const ok = present(s.backend, child, child.id, p);
  await s.verifier.verify(ctx(ok));
  await assert.rejects(s.verifier.verify(ctx(ok)), /replayed/u);
});

test("root revocation at the provider invalidates the Root and every Child", {skip}, async () => {
  const s = setup();
  const {child} = await issued(s);
  const vp = present(s.backend, child, child.id, [rootPerms[1]]);
  await s.engineer.revokeRoot("root-1");
  await assert.rejects(s.verifier.verify({presenter: "backend", audience: "gateway", challenge: "c-1",
    required_permission: rootPerms[1], signed_vp: vp}), /unknown or withdrawn/u);
  await assert.rejects(s.engineer.issueScopedOrchestratorRoot({credential_id: "root-1", valid_from: iso(),
    validity_seconds: 60, credential_status: status, permissions: rootPerms}));
});

test("encoding: directory scope, one exact capability per operation and fail-closed limits", {skip}, () => {
  assert.equal(scopeForm(dir("")), "gitea://gitea.local/acme/app/branches/main/~/");
  assert.equal(scopeForm(file("docs/a.md")), "gitea://gitea.local/acme/app/branches/main/~/docs/a.md");
  assert.ok(!scopeForm(file("docs2/a.md")).startsWith(scopeForm(dir("docs"))));
  const many = Array.from({length: 40}, (_, i) => ({resource: file(`f${i}.ts`), operation: "read_file"}));
  const g = groupPermissions(many);
  // Adaptation delemas-resource-size-v1: canonical URIs, no split at 15 resources.
  assert.equal(g.length, 1);
  assert.deepEqual(g[0].resources, many.map(p => p.resource));
  // A scope form longer than a canonical resource has none (fail closed, no hash).
  assert.equal(scopeForm(file("x/".repeat(520) + "a.ts")), "-");
});

test("internal revalidation: once, same admitted presentation and context, fresh verification", {skip}, async () => {
  const s = setup();
  const {child} = await issued(s);
  const perms = [rootPerms[1], {resource: file("docs/guide.md"), operation: "read_file"}];
  const req = (signed_vp: string, over: object = {}) => ({presenter: "backend" as const, audience: "gateway",
    challenge: "c-1", required_permissions: perms, signed_vp, ...over});
  const vp = present(s.backend, child, child.id, perms);
  // Never admitted: denied.
  await assert.rejects(s.verifier.revalidateAdmittedMultiple(req(vp)), /not an admitted/u);
  await s.verifier.verifyMultiple(req(vp));
  // External replay is still rejected.
  await assert.rejects(s.verifier.verifyMultiple(req(vp)), /replayed/u);
  // Different context: denied (and the admission stays usable).
  await assert.rejects(s.verifier.revalidateAdmittedMultiple(req(vp, {challenge: "c-2"})), /not an admitted/u);
  const again = await s.verifier.revalidateAdmittedMultiple(req(vp));
  assert.equal(again.credential_id, child.id);
  // Single use.
  await assert.rejects(s.verifier.revalidateAdmittedMultiple(req(vp)), /not an admitted/u);
  // Fresh verification: a Root withdrawn after admission makes the revalidation fail.
  const vp2 = present(s.backend, child, child.id, perms, "c-3");
  await s.verifier.verifyMultiple(req(vp2, {challenge: "c-3"}));
  await s.engineer.revokeRoot("root-1");
  await assert.rejects(s.verifier.revalidateAdmittedMultiple(req(vp2, {challenge: "c-3"})), /withdrawn/u);
});

// Since the W3C alignment the shared owner path sends no valid_from: CapAgent
// then takes its own issuance second (mechanism-specific), keeps expiry =
// issuance second + validity, and renders the descriptive envelope times in
// the canonical form the owner contract parses.
test("owner-path issuance without valid_from keeps CapAgent expiry semantics", {skip}, async () => {
  const {canonicalInstantMs} = await import("../../../packages/orchestrator-runtime/src/credential-validity.ts");
  const s = setup();
  const before = Math.floor(Date.now() / 1000);
  const root = await s.engineer.issueScopedOrchestratorRoot({
    credential_id: "root-o", validity_seconds: 600, credential_status: status, permissions: rootPerms
  });
  const after = Math.floor(Date.now() / 1000);
  const from = canonicalInstantMs(root.validFrom, "floor") / 1000;
  const until = canonicalInstantMs(root.validUntil, "ceil") / 1000;
  assert.ok(from >= before && from <= after);
  assert.equal(until, from + 600);
  s.orch.storeCredential({credential: root});
  const child = s.orch.issueChild({
    parent_credential_id: "root-o", credential_id: "root-o-child", delegatee: "backend",
    validity_seconds: 300, credential_status: status, permissions: [rootPerms[1]]
  });
  const cFrom = canonicalInstantMs(child.validFrom, "floor") / 1000;
  assert.equal(canonicalInstantMs(child.validUntil, "ceil") / 1000, cFrom + 300);
  s.backend.storeCredential({credential: child});
  const vp = present(s.backend, undefined, "root-o-child", [rootPerms[1]]);
  assert.ok(vp);
  // An explicit valid_from (benchmarks, mechanism tests) is still honoured.
  const pinned = await s.engineer.issueScopedOrchestratorRoot({
    credential_id: "root-p", valid_from: "2030-01-01T00:00:00Z", validity_seconds: 60,
    credential_status: status, permissions: rootPerms
  });
  assert.equal(pinned.validFrom, "2030-01-01T00:00:00.000000000Z");
  assert.equal(pinned.validUntil, "2030-01-01T00:01:00.000000000Z");
});
