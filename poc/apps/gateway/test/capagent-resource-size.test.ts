// CapAgent dimensional adaptation delemas-resource-size-v1 (21/12/2026):
// exact resources are represented by their canonical URIs, with no truncated
// hash and no split at 15 resources per capability. Adapter + original
// library semantics; skipped when the binding is not built.
import {test} from "node:test";
import assert from "node:assert/strict";
import {existsSync, mkdtempSync, writeFileSync} from "node:fs";
import {tmpdir} from "node:os";
import {join} from "node:path";
import {
  CapAgentProvider, CapAgentWallet, createCapAgentEngineerPort, loadCapAgentBinding, NATIVE_ADDON
} from "../../../packages/capagent-mechanism/src/mechanism.mjs";
import {
  exactResourceValue, groupPermissions, scopeForm, LIMITS, MAX_GROUPED_PERMISSIONS, MAX_RESOURCE_BYTES
} from "../../../packages/capagent-mechanism/src/encoding.mjs";
import {CapAgentVerifier} from "../src/capagent-verifier.ts";
import {VerificationRejectedError} from "../src/errors.ts";

const skip = existsSync(NATIVE_ADDON) ? false : "CapAgent binding not built";
const ids = {engineer: "did:example:engineer", orchestrator: "did:example:orchestrator", backend: "did:example:backend"};
const branch = "gitea://gitea.local/acme/app/branches/feature%2Fs-0123456789ab";
const iso = () => new Date().toISOString();
const status = {type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "1", statusListCredential: "x"};
type Perm = {resource: string; operation: string};

/** A canonical file URI of exactly `bytes` bytes (path segments of the platform grammar). */
function fileOf(bytes: number, tag: string): string {
  const head = `${branch}/files/${tag}/`;
  let path = "";
  while (head.length + path.length < bytes - 3) path += "seg/".slice(0, Math.min(4, bytes - 3 - head.length - path.length));
  const r = head + path.replace(/\/$/u, "x") + ".ts";
  return r.length > bytes ? r.slice(0, bytes - 3) + ".ts" : r.padEnd(bytes, "s");
}
const file = (p: string) => `${branch}/files/${p}`;
const dir = (p: string) => `${branch}/directories/${p}`;
const reads = (n: number, bytes = 0) => Array.from({length: n}, (_, i) =>
  ({resource: bytes ? fileOf(bytes, "r" + i) : file(`src/r${i}.ts`), operation: "read_file"}));

function setup() {
  const binding = loadCapAgentBinding();
  const provider = new CapAgentProvider(binding);
  const engineer = createCapAgentEngineerPort({binding, provider, identities: ids});
  const w = (g: string) => ({orch: new CapAgentWallet({binding, role: "orchestrator", identities: ids, requestGranularity: g}),
    backend: new CapAgentWallet({binding, role: "backend", identities: ids, requestGranularity: g})});
  return {binding, provider, engineer, per: w("per-permission"), grp: w("grouped"),
    verifier: (g: string) => new CapAgentVerifier(binding, provider, ids, {requestGranularity: g})};
}
async function issue(s: ReturnType<typeof setup>, rootPerms: Perm[], childPerms: Perm[], rootId = "root-s") {
  const root = await s.engineer.issueScopedOrchestratorRoot({credential_id: rootId, valid_from: iso(),
    validity_seconds: 600, credential_status: status, permissions: rootPerms});
  for (const x of [s.per.orch, s.grp.orch]) x.storeCredential({credential: root});
  const child = s.per.orch.issueChild({parent_credential_id: rootId, credential_id: rootId + "-c", delegatee: "backend",
    valid_from: iso(), validity_seconds: 300, credential_status: status, permissions: childPerms});
  return {root, child};
}
const present = (w: CapAgentWallet, cred: {id: string} | undefined, id: string, perms: Perm[], challenge: string, audience = "gateway") =>
  w.createPresentation({credential_id: id, credential: cred, disclosed_permissions: perms, audience, challenge}).signed_vp as string;
const verify = (v: CapAgentVerifier, presenter: string, perms: Perm[], vp: string, challenge: string, audience = "gateway") =>
  v.verifyMultiple({presenter: presenter as never, audience, challenge, required_permissions: perms, signed_vp: vp});
const rejected = (p: Promise<unknown>) => assert.rejects(p, VerificationRejectedError);

/* ---------------------------------------------------------- A. representation */

test("A: canonical URIs are used verbatim; separators and oversize fail closed", () => {
  const u = file("apps/backend/src/users/user.controller.ts");
  assert.equal(exactResourceValue(u), u);
  for (const n of [255, 256, 257, 600, MAX_RESOURCE_BYTES]) assert.equal(exactResourceValue(fileOf(n, "x")).length, n);
  assert.throws(() => exactResourceValue(fileOf(MAX_RESOURCE_BYTES + 1, "x")), /invalid resource/u);
  for (const bad of [file("a;b.ts"), file("a,b.ts"), file("a b.ts"), file("a\tb.ts"), "https://x/y", ""])
    assert.throws(() => exactResourceValue(bad), /invalid resource/u, bad);
  // '=' and percent-encoded branches are not separators for CapAgent: accepted.
  assert.equal(exactResourceValue(file("a=b.ts")), file("a=b.ts"));
  assert.deepEqual(LIMITS, {restrictValueMax: 131199, infoValuePool: 135168, paramValueMax: 131199});
  assert.equal(MAX_GROUPED_PERMISSIONS, 128);
});

test("A: one exact capability per operation for 1, 15, 16, 31, 64 and 128 resources", () => {
  for (const n of [1, 15, 16, 31, 64, 128]) {
    const perms = reads(n, 1024);
    const g = groupPermissions(perms);
    assert.equal(g.length, 1, `${n} resources`);
    assert.deepEqual(g[0].resources, perms.map(p => p.resource));
  }
  // Mixed operations and a directory grant keep their own capabilities.
  const mixed = [...reads(20), {resource: file("src/r0.ts"), operation: "update_file"}, {resource: dir("docs"), operation: "read_file"}];
  assert.deepEqual(groupPermissions(mixed).map(g => [g.op, g.kind]), [["read_file", "exact"], ["update_file", "exact"], ["read_file", "prefix"]]);
  assert.throws(() => groupPermissions(reads(129)), /permission list/u);
  // A directory scope keeps its readable form up to the canonical bound (no hash fallback).
  assert.equal(scopeForm(dir("docs")), `${branch}/~/docs/`);
  assert.equal(scopeForm(file("x/".repeat(520) + "a.ts")), "-");
});

test("A/B: Root and Child over 1..128 long URIs, per-permission and grouped, no truncation", {skip}, async () => {
  for (const n of [1, 15, 16, 31, 64, 128]) {
    const s = setup();
    const rootPerms = reads(n, n > 64 ? 300 : 1024);
    const childPerms = rootPerms.slice(0, Math.max(1, Math.floor(n / 2)));
    const {child} = await issue(s, rootPerms, childPerms, "root-" + n);
    assert.equal(child.capagent.capabilities.length, 1);
    for (const [g, w] of [["per-permission", s.per.backend], ["grouped", s.grp.backend]] as const) {
      const vp = present(w, child, child.id, childPerms, `${g}-${n}`);
      // Every per-permission request carries the whole chain, whitelists included,
      // so its size grows with n * (total URI bytes): beyond the Gateway's 2 MB
      // presentation bound (common infrastructure, unchanged) it fails closed.
      if (Buffer.byteLength(vp) > 2_000_000) {
        assert.equal(g, "per-permission");
        await rejected(verify(s.verifier(g), "backend", childPerms, vp, `${g}-${n}`));
        continue;
      }
      const r = await verify(s.verifier(g), "backend", childPerms, vp, `${g}-${n}`);
      assert.equal(r.permissions.length, childPerms.length);
      if (g === "grouped") assert.equal(JSON.parse(vp).requests.length, 1);
    }
    // A resource of the Root that is not in the Child: refused (whitelist shrink).
    if (n > 1) {
      const outside = rootPerms[n - 1]!;
      assert.throws(() => s.per.backend.createPresentation({credential_id: child.id, credential: child,
        disclosed_permissions: [outside], audience: "gateway", challenge: "o"}), /not held/u);
    }
  }
});

test("A: URIs that differ only after a long common prefix stay distinct", {skip}, async () => {
  const s = setup();
  const a = fileOf(1000, "same") , b = a.slice(0, -4) + "y.ts";
  assert.notEqual(a, b);
  const {child} = await issue(s, [{resource: a, operation: "read_file"}, {resource: b, operation: "read_file"}],
    [{resource: a, operation: "read_file"}]);
  const v = s.verifier("per-permission");
  await verify(v, "backend", [{resource: a, operation: "read_file"}], present(s.per.backend, child, child.id,
    [{resource: a, operation: "read_file"}], "d-1"), "d-1");
  // A forged request for b with the Child capability: whitelist refuses it.
  const params = (await import("../../../packages/capagent-mechanism/src/encoding.mjs")).requestParamsBound;
  const bind = (await import("../../../packages/capagent-mechanism/src/encoding.mjs")).requestBinding("gateway", "d-2");
  const ids2 = {rootId: "root-s", rootHolder: ids.orchestrator, childId: child.id, childHolder: ids.backend};
  const req = s.binding.request(null, child.capagent.capabilities[0].cap, params({resource: b, operation: "read_file"}, ids2, bind));
  const vp = JSON.stringify({mechanism: "capagent", version: 1, credential_id: child.id, root_credential_id: "root-s", depth: 1, requests: [req]});
  await rejected(verify(v, "backend", [{resource: b, operation: "read_file"}], vp, "d-2"));
});

/* ------------------------------------------------- B. authorization decisions */

test("B: operations stay separate; directories and exact resources combine as before", {skip}, async () => {
  const s = setup();
  const rootPerms: Perm[] = [...reads(40), ...reads(5).map(p => ({...p, operation: "update_file"})),
    {resource: dir("docs"), operation: "read_file"}];
  const childPerms: Perm[] = [...reads(20), {resource: file("src/r1.ts"), operation: "update_file"},
    {resource: file("docs/a.md"), operation: "read_file"}, {resource: dir("docs/sub"), operation: "read_file"}];
  const {child} = await issue(s, rootPerms, childPerms);
  for (const [g, w] of [["per-permission", s.per.backend], ["grouped", s.grp.backend]] as const) {
    const v = s.verifier(g);
    const vp = present(w, child, child.id, childPerms, "b-" + g);
    assert.equal((await verify(v, "backend", childPerms, vp, "b-" + g)).permissions.length, childPerms.length);
    // Same resource, other operation: not held.
    assert.throws(() => w.createPresentation({credential_id: child.id, credential: child, audience: "gateway", challenge: "x",
      disclosed_permissions: [{resource: file("src/r2.ts"), operation: "update_file"}]}), /not held/u);
    // A presentation for some permissions cannot be used for others.
    await rejected(verify(v, "backend", [{resource: file("src/r21.ts"), operation: "read_file"}],
      present(w, child, child.id, [reads(1)[0]!], "b2-" + g), "b2-" + g));
  }
  // A Child cannot widen: a resource outside the Root is refused at issuance.
  assert.throws(() => s.per.orch.issueChild({parent_credential_id: "root-s", credential_id: "root-s-x", delegatee: "backend",
    valid_from: iso(), validity_seconds: 60, credential_status: status,
    permissions: [{resource: file("src/outside.ts"), operation: "read_file"}]}), /not covered/u);
  // A directory under an exact grant is refused (unchanged rule).
  assert.throws(() => s.per.orch.issueChild({parent_credential_id: "root-s", credential_id: "root-s-y", delegatee: "backend",
    valid_from: iso(), validity_seconds: 60, credential_status: status,
    permissions: [{resource: dir("src"), operation: "update_file"}]}), /not covered|directory scope/u);
});

/* -------------------------------------------------------------- C. integration */

test("C: replay, audience, challenge, presenter, revalidation and withdrawal on long chains", {skip}, async () => {
  const s = setup();
  // grouped: 128 resources of 300 bytes; per-permission: 40 resources of 120 bytes
  // (the size of a per-permission presentation grows quadratically, see above).
  const sizes = {"grouped": reads(128, 300), "per-permission": reads(40, 120)};
  let child: {id: string} = {id: ""};
  for (const [g, w] of [["per-permission", s.per.backend], ["grouped", s.grp.backend]] as const) {
    const perms = sizes[g];
    ({child} = await issue(s, perms, perms, "root-" + g));
    const v = s.verifier(g);
    const vp = present(w, child, child.id, perms, "c-" + g);
    assert.ok(Buffer.byteLength(vp) < 2_000_000, `${g}: ${Buffer.byteLength(vp)} bytes`);
    await rejected(verify(v, "backend", perms, vp, "other-" + g));
    await rejected(verify(v, "backend", perms, vp, "c-" + g, "other-audience"));
    await rejected(verify(v, "orchestrator", perms, vp, "c-" + g));
    const ok = await verify(v, "backend", perms, vp, "c-" + g);
    assert.equal(ok.permissions.length, perms.length);
    await rejected(verify(v, "backend", perms, vp, "c-" + g)); // replay
    const again = await v.revalidateAdmittedMultiple({presenter: "backend", audience: "gateway", challenge: "c-" + g,
      required_permissions: perms, signed_vp: vp});
    assert.equal(again.permissions.length, perms.length);
  }
  const vp = present(s.grp.backend, child, child.id, sizes.grouped.slice(0, 10), "w-1");
  s.provider.withdrawRoot("root-grouped");
  await rejected(verify(s.verifier("grouped"), "backend", sizes.grouped.slice(0, 10), vp, "w-1"));
});

test("C: an expired Child on a long chain is refused", {skip}, async () => {
  const s = setup();
  const perms = reads(16, 600);
  const root = await s.engineer.issueScopedOrchestratorRoot({credential_id: "root-e", valid_from: iso(),
    validity_seconds: 600, credential_status: status, permissions: perms});
  s.grp.orch.storeCredential({credential: root});
  const child = s.grp.orch.issueChild({parent_credential_id: "root-e", credential_id: "root-e-c", delegatee: "backend",
    valid_from: new Date(Date.now() - 3000).toISOString(), validity_seconds: 1, credential_status: status, permissions: perms});
  let vp: string | undefined;
  try { vp = present(s.grp.backend, child, child.id, perms, "e-1"); } catch { vp = undefined; }
  if (vp !== undefined) await rejected(verify(s.verifier("grouped"), "backend", perms, vp, "e-1"));
});

test("C: a binding without the adaptation is refused at load", () => {
  const d = mkdtempSync(join(tmpdir(), "capagent-old-"));
  const fake = join(d, "binding.cjs");
  writeFileSync(fake, "for (const f of ['keyGenerate','generate','derive','request','verify','inspect']) exports[f] = () => {};" +
    "exports.capagentCommit = 'b335d83cfb7e5ad069062d13386f9fa710cd31d6';");
  assert.throws(() => loadCapAgentBinding(fake), /not built with the declared patches/u);
  writeFileSync(join(d, "other.cjs"), "for (const f of ['keyGenerate','generate','derive','request','verify','inspect']) exports[f] = () => {};" +
    "exports.capagentPatch = 'delemas-resource-size-v1 sha256:' + '0'.repeat(64);" +
    "exports.limits = {restrictValueMax: 255, infoValuePool: 135168, paramValueMax: 131199};");
  assert.throws(() => loadCapAgentBinding(join(d, "other.cjs")), /not built with/u);
  // Declared patches and limits, but without the conformance checks of Alg. 3.
  const zeros = "' + '0'.repeat(64)";
  const stub = "for (const f of ['keyGenerate','generate','derive','request','verify','inspect']) exports[f] = () => {};" +
    `exports.capagentPatch = 'delemas-resource-size-v1 sha256:${zeros} + '; delemas-pool-init-v1 sha256:${zeros};` +
    "exports.limits = {restrictValueMax: 131199, infoValuePool: 135168, paramValueMax: 131199};";
  writeFileSync(join(d, "checks.cjs"), stub);
  assert.throws(() => loadCapAgentBinding(join(d, "checks.cjs")), /without the conformance checks/u);
  writeFileSync(join(d, "full.cjs"), stub + "exports.conformanceChecks = ['root-node', 'leaf-validity'];");
  assert.doesNotThrow(() => loadCapAgentBinding(join(d, "full.cjs")));
});
