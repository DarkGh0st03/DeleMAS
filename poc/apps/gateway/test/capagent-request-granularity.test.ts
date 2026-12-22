// CapAgent request granularity (15/12/2026; grouping under a prefix restriction
// since 22/12/2026, see also capagent-common-directory.test.ts). The "grouped"
// presentation must be accepted exactly when the "per-permission" presentation
// of the same permissions is accepted, and must never authorize anything that
// single requests would not.
// skipped when the binding is not built (packages/capagent-mechanism/native).
import {test} from "node:test";
import assert from "node:assert/strict";
import {existsSync} from "node:fs";
import {
  CapAgentProvider, CapAgentWallet, createCapAgentEngineerPort, loadCapAgentBinding, NATIVE_ADDON
} from "../../../packages/capagent-mechanism/src/mechanism.mjs";
import {
  KEY, requestBinding, requestParamsBound, groupedRequestParams, exactResourceValue, parseRequestGranularity, MAX_GROUPED_PERMISSIONS
} from "../../../packages/capagent-mechanism/src/encoding.mjs";
import {CapAgentVerifier} from "../src/capagent-verifier.ts";
import {VerificationRejectedError} from "../src/errors.ts";

const skip = existsSync(NATIVE_ADDON) ? false : "CapAgent binding not built";
const ids = {engineer: "did:example:engineer", orchestrator: "did:example:orchestrator", backend: "did:example:backend"};
const repo = "gitea://gitea.local/acme/app/branches/main";
const file = (p: string) => `${repo}/files/${p}`;
const dir = (p: string) => `${repo}/directories/${p}`;
const iso = () => new Date().toISOString();
const status = {type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "1", statusListCredential: "x"};
type Perm = {resource: string; operation: string};

function setup() {
  const binding = loadCapAgentBinding();
  const provider = new CapAgentProvider(binding);
  const engineer = createCapAgentEngineerPort({binding, provider, identities: ids});
  const wallets = (g: string) => ({
    orch: new CapAgentWallet({binding, role: "orchestrator", identities: ids, requestGranularity: g}),
    backend: new CapAgentWallet({binding, role: "backend", identities: ids, requestGranularity: g})
  });
  const verifier = (g: string) => new CapAgentVerifier(binding, provider, ids, {requestGranularity: g});
  return {binding, provider, engineer, per: wallets("per-permission"), grp: wallets("grouped"), verifier};
}

// 20 exact reads, 6 exact updates, one directory read grant.
const reads = Array.from({length: 20}, (_, i) => ({resource: file(`src/f${i}.ts`), operation: "read_file"}));
const updates = Array.from({length: 6}, (_, i) => ({resource: file(`src/f${i}.ts`), operation: "update_file"}));
const docsDir = {resource: dir("docs"), operation: "read_file"};
const rootPerms: Perm[] = [...reads, ...updates, docsDir];

async function issue(s: ReturnType<typeof setup>, childPerms: Perm[], rootId = "root-g") {
  const root = await s.engineer.issueScopedOrchestratorRoot({credential_id: rootId, valid_from: iso(),
    validity_seconds: 600, credential_status: status, permissions: rootPerms});
  for (const w of [s.per.orch, s.grp.orch]) w.storeCredential({credential: root});
  const child = s.per.orch.issueChild({parent_credential_id: rootId, credential_id: rootId + "-c", delegatee: "backend",
    valid_from: iso(), validity_seconds: 300, credential_status: status, permissions: childPerms});
  return {root, child};
}
const present = (w: CapAgentWallet, cred: {id: string} | undefined, id: string, perms: Perm[], challenge: string) =>
  w.createPresentation({credential_id: id, credential: cred, disclosed_permissions: perms,
    audience: "gateway", challenge}).signed_vp as string;
const verify = (v: CapAgentVerifier, presenter: string, perms: Perm[], vp: string, challenge: string) =>
  v.verifyMultiple({presenter: presenter as never, audience: "gateway", challenge, required_permissions: perms, signed_vp: vp});
const rejected = async (p: Promise<unknown>) => assert.rejects(p, VerificationRejectedError);

test("configuration: two granularities, default grouped, anything else refused", () => {
  assert.equal(parseRequestGranularity(undefined), "grouped");
  assert.equal(parseRequestGranularity("per-permission"), "per-permission");
  assert.equal(parseRequestGranularity("grouped"), "grouped");
  assert.throws(() => parseRequestGranularity("batched"));
});

test("equivalence on exact-only chains: same verified result, fewer requests", {skip}, async () => {
  const s = setup();
  const childPerms = [...reads.slice(0, 18), ...updates.slice(0, 4)];
  const {child} = await issue(s, childPerms);
  const vPer = s.verifier("per-permission"), vGrp = s.verifier("grouped");
  // Deterministic subsets: prefixes, a stride, mixed operations, a single permission.
  const subsets: Perm[][] = [childPerms.slice(0, 1), childPerms.slice(0, 2), childPerms.slice(0, 16),
    childPerms.filter((_, i) => i % 3 === 0), [childPerms[17]!, childPerms[18]!, childPerms[2]!], childPerms];
  let n = 0;
  for (const perms of subsets) {
    const a = present(s.per.backend, child, child.id, perms, "p-" + n);
    const b = present(s.grp.backend, child, child.id, perms, "g-" + n);
    const ra = await verify(vPer, "backend", perms, a, "p-" + n);
    const rb = await verify(vGrp, "backend", perms, b, "g-" + n);
    n++;
    assert.deepEqual(rb, ra);
    const pa = JSON.parse(a), pb = JSON.parse(b);
    assert.equal(pa.requests.length, perms.length);
    assert.ok(pb.requests.length <= pa.requests.length);
    // Every grouped request covers one operation and at most MAX_GROUPED_PERMISSIONS
    // permissions (adaptation delemas-resource-size-v1: no split at 15).
    for (const r of pb.requests) {
      assert.ok(r.covers.length >= 1 && r.covers.length <= MAX_GROUPED_PERMISSIONS);
      assert.equal(new Set(r.covers.map((i: number) => perms[i]!.operation)).size, 1);
    }
    // Fewer requests -> smaller evidence. With as many requests as permissions
    // (each on a different capability) only the `covers` fields are added.
    if (pb.requests.length < pa.requests.length) assert.ok(Buffer.byteLength(b) < Buffer.byteLength(a));
    else assert.ok(Buffer.byteLength(b) - Buffer.byteLength(a) <= 40 + 20 * perms.length);
  }
  // The Root (depth 0, exact groups) as well.
  const rp = reads.slice(0, 15);
  const r0 = present(s.grp.orch, undefined, "root-g", rp, "r-1");
  assert.equal(JSON.parse(r0).requests.length, 1);
  const v0 = await verify(vGrp, "orchestrator", rp, r0, "r-1");
  assert.equal(v0.hierarchy_depth, 0);
});

test("prefix chains: one request per capability, same verified result as single requests", {skip}, async () => {
  const s = setup();
  const inDocs = ["docs/a.md", "docs/guide/b.md", "docs/guide/c.md"].map(p => ({resource: file(p), operation: "read_file"}));
  const perms = [...inDocs, reads[0]!, reads[1]!];
  const {child} = await issue(s, perms);
  const vp = present(s.grp.backend, child, child.id, perms, "x-1");
  const p = JSON.parse(vp);
  // The files under the directory grant share its capability; the exact reads share theirs.
  assert.deepEqual(p.requests.map((r: {covers: number[]}) => r.covers), [[0, 1, 2], [3, 4]]);
  // The presentation carries neither the files nor their common directory.
  assert.deepEqual(Object.keys(p.requests[0]).sort(), ["covers", "request"]);
  const grouped = await verify(s.verifier("grouped"), "backend", perms, vp, "x-1");
  const single = await verify(s.verifier("per-permission"), "backend", perms,
    present(s.per.backend, child, child.id, perms, "x-2"), "x-2");
  assert.deepEqual(grouped, single);
  assert.deepEqual(grouped.permissions.map(x => x.resource), perms.map(x => x.resource));
});

test("an out-of-scope token under a prefix grant is refused in both granularities", {skip}, async () => {
  // A dishonest Orchestrator derives, under the docs/ prefix capability, a Child
  // whose rid whitelist also names src/f0.ts (the library cannot relate tokens
  // to prefixes). Per-permission: the res parameter of src/f0.ts fails the
  // prefix. Grouped: res is the common directory of the two files, the branch
  // root, which is outside docs/ and fails the same prefix.
  const s = setup();
  const {root} = await issue(s, [{resource: file("docs/a.md"), operation: "read_file"}]);
  const docsCap = root.capagent.capabilities.find((c: {kind: string}) => c.kind === "prefix").cap;
  const key = s.binding.keyGenerate();
  const victim = reads[0]!, inside = {resource: file("docs/a.md"), operation: "read_file"};
  const forged = s.binding.derive(key, docsCap, JSON.stringify({expires_at: Math.floor(Date.now() / 1000) + 60,
    flags: ["verifyable"], restrictions: [
      {key: KEY.rid, mode: "whitelist", value: [exactResourceValue(inside.resource), exactResourceValue(victim.resource)].join(";")},
      {key: KEY.ccid, mode: "lock", value: "forged"}, {key: KEY.csub, mode: "lock", value: ids.backend}]}));
  const cids = {rootId: "root-g", rootHolder: ids.orchestrator, childId: "forged", childHolder: ids.backend};
  const bind = requestBinding("gateway", "f-1");
  const single = JSON.stringify({mechanism: "capagent", version: 1, credential_id: "forged", root_credential_id: "root-g",
    depth: 1, requests: [s.binding.request(null, forged, requestParamsBound(victim, cids, bind))]});
  await rejected(verify(s.verifier("per-permission"), "backend", [victim], single, "f-1"));
  const grouped = JSON.stringify({mechanism: "capagent", version: 2, granularity: "grouped", credential_id: "forged",
    root_credential_id: "root-g", depth: 1, requests: [{covers: [0, 1],
      request: s.binding.request(null, forged, groupedRequestParams([inside, victim], cids, bind))}]});
  await rejected(verify(s.verifier("grouped"), "backend", [inside, victim], grouped, "f-1"));
});

test("grouped presentations: structural, binding and replay checks", {skip}, async () => {
  const s = setup();
  const childPerms = reads.slice(0, 6);
  const {child} = await issue(s, childPerms);
  const v = s.verifier("grouped");
  const perms = childPerms.slice(0, 4);
  const good = present(s.grp.backend, child, child.id, perms, "s-1");
  const mutate = (f: (p: {requests: {covers: number[]; request: string}[]}) => void) => {
    const p = JSON.parse(good); f(p); return JSON.stringify(p);
  };
  // covers must partition the required permissions, ascending, in range
  for (const bad of [
    mutate(p => { p.requests[0]!.covers = [0, 1, 2]; }),            // one permission uncovered
    mutate(p => { p.requests[0]!.covers = [0, 1, 2, 3, 3]; }),      // duplicate
    mutate(p => { p.requests[0]!.covers = [1, 0, 2, 3]; }),         // not ascending
    mutate(p => { p.requests[0]!.covers = [0, 1, 2, 4]; }),         // out of range
    mutate(p => { (p as Record<string, unknown>).extra = 1; })      // unexpected field
  ]) await rejected(verify(v, "backend", perms, bad, "s-1"));
  // the same request presented for other permissions: parameter hash mismatch
  const others = [childPerms[4]!, childPerms[5]!, childPerms[2]!, childPerms[3]!];
  await rejected(verify(v, "backend", others, good, "s-1"));
  // another challenge or audience
  await rejected(verify(v, "backend", perms, good, "s-2"));
  await rejected(v.verifyMultiple({presenter: "backend", audience: "other", challenge: "s-1",
    required_permissions: perms, signed_vp: good}));
  // wrong presenter (holder lock)
  await rejected(verify(v, "orchestrator", perms, good, "s-1"));
  // accepted once, then replay refused; internal revalidation once
  await verify(v, "backend", perms, good, "s-1");
  await rejected(verify(v, "backend", perms, good, "s-1"));
  const again = await v.revalidateAdmittedMultiple({presenter: "backend", audience: "gateway", challenge: "s-1",
    required_permissions: perms, signed_vp: good});
  assert.equal(again.permissions.length, 4);
  await rejected(v.revalidateAdmittedMultiple({presenter: "backend", audience: "gateway", challenge: "s-1",
    required_permissions: perms, signed_vp: good}));
});

test("no silent fallback between granularities", {skip}, async () => {
  const s = setup();
  const {child} = await issue(s, reads.slice(0, 3));
  const perms = reads.slice(0, 3);
  const v1 = present(s.per.backend, child, child.id, perms, "n-1");
  const v2 = present(s.grp.backend, child, child.id, perms, "n-2");
  await rejected(verify(s.verifier("grouped"), "backend", perms, v1, "n-1"));
  await rejected(verify(s.verifier("per-permission"), "backend", perms, v2, "n-2"));
});

test("withdrawn Root: grouped requests fail like single ones", {skip}, async () => {
  const s = setup();
  const {child} = await issue(s, reads.slice(0, 4));
  const perms = reads.slice(0, 4);
  const vp = present(s.grp.backend, child, child.id, perms, "w-1");
  s.provider.withdrawRoot("root-g");
  await rejected(verify(s.verifier("grouped"), "backend", perms, vp, "w-1"));
});

test("a grouped request cannot mix operations", {skip}, () => {
  const bind = requestBinding("gateway", "m-1");
  assert.throws(() => groupedRequestParams([reads[0]!, updates[1]!], {rootId: "r"}, bind), /mixes operations/);
  const many = Array.from({length: MAX_GROUPED_PERMISSIONS + 1}, (_, i) => ({resource: `${repo}/files/g${i}.ts`, operation: "read_file"}));
  assert.throws(() => groupedRequestParams(many, {rootId: "r"}, bind), /size/);
});
