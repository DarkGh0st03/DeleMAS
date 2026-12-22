// Grouped CapAgent requests under a directory (prefix) restriction: the common
// directory computed by the adapter and, independently, by the verifier from
// the prepared permissions (docs/CAPAGENT_REQUEST_GRANULARITY.md). Seeded
// random comparison: docs/reproducibility/capagent-common-directory-2026-12-22.
import {test} from "node:test";
import assert from "node:assert/strict";
import {existsSync} from "node:fs";
import {
  CapAgentProvider, CapAgentWallet, createCapAgentEngineerPort, loadCapAgentBinding, NATIVE_ADDON
} from "../../../packages/capagent-mechanism/src/mechanism.mjs";
import {
  NO_SCOPE, commonScope, scopeForm, requestBinding, groupedRequestParams
} from "../../../packages/capagent-mechanism/src/encoding.mjs";
import {CapAgentVerifier} from "../src/capagent-verifier.ts";
import {VerificationRejectedError} from "../src/errors.ts";

const skip = existsSync(NATIVE_ADDON) ? false : "CapAgent binding not built";
const ids = {engineer: "did:example:engineer", orchestrator: "did:example:orchestrator", backend: "did:example:backend"};
const repo = "gitea://gitea.local/acme/app/branches/feature%2Fs-1";
const base = repo + "/~/";
const file = (p: string, r = repo) => `${r}/files/${p}`;
const dir = (p: string, r = repo) => p ? `${r}/directories/${p}` : `${r}/directories`;
const status = {type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "1", statusListCredential: "x"};
type Perm = {resource: string; operation: string};
const read = (...paths: string[]): Perm[] => paths.map(p => ({resource: file(p), operation: "read_file"}));

test("commonScope: deepest common directory on whole path segments", () => {
  const cases: [string[], string][] = [
    [[file("src/a.ts"), file("src/b.ts")], base + "src/"],
    [[file("src/server/a.ts"), file("src/server/routes/b.ts")], base + "src/server/"],   // nested
    [[file("src/server/a.ts"), file("src/client/a.ts")], base + "src/"],                  // siblings
    [[file("src/a.ts"), file("src/server/b.ts")], base + "src/"],                         // file directly under it
    [[file("src/a.ts"), file("src-old/a.ts")], base],                                     // textually similar
    [[file("src/server/a.ts"), file("src/server-old/a.ts")], base + "src/"],
    [[file("src/abc.ts"), file("src/abd.ts")], base + "src/"],                            // similar names
    [[file("a.ts"), file("b.ts")], base],                                                 // repository root
    [[file("a.ts"), file("src/a.ts")], base],
    [[dir("src"), file("src/a.ts")], base + "src/"],
    [[dir("src/server"), dir("src/client")], base + "src/"],
    [[dir(""), file("src/a.ts")], base],
    [[file("src/a.ts")], base + "src/"]
  ];
  for (const [resources, expected] of cases) {
    assert.equal(commonScope(resources), expected, resources.join(" "));
    assert.equal(commonScope([...resources].reverse()), expected);
  }
});

test("commonScope: repository, host, branch and non-hierarchical resources fail closed, never empty", () => {
  const other = ["gitea://gitea.local/acme/app/branches/feature%2Fs-10", "gitea://gitea.local/acme/app/branches/main",
    "gitea://gitea.local/acme/app2/branches/feature%2Fs-1", "gitea://gitea.local/other/app/branches/feature%2Fs-1",
    "gitea://gitea.other/acme/app/branches/feature%2Fs-1"];
  for (const r of other) assert.equal(commonScope([file("src/a.ts"), file("src/a.ts", r)]), NO_SCOPE, r);
  for (const r of [repo, "gitea://gitea.local/acme/app", repo + "/files", repo + "/pulls/1",
    file("src//a.ts"), file("src/../docs/a.ts"), file("src/./a.ts"), file("src%2Fa.ts"), file("src/a.ts?x")]) {
    assert.equal(scopeForm(r), NO_SCOPE, r);
    assert.equal(commonScope([file("src/a.ts"), r]), NO_SCOPE, r);
  }
  assert.ok(NO_SCOPE.length > 0 && !base.startsWith(NO_SCOPE));
  assert.throws(() => commonScope([]));
  assert.throws(() => commonScope(["", file("a.ts")]));
});

function world() {
  const binding = loadCapAgentBinding(), provider = new CapAgentProvider(binding);
  const engineer = createCapAgentEngineerPort({binding, provider, identities: ids});
  const orch = new CapAgentWallet({binding, role: "orchestrator", identities: ids});
  const backend = new CapAgentWallet({binding, role: "backend", identities: ids});
  const verifier = new CapAgentVerifier(binding, provider, ids);   // default configuration
  return {binding, provider, engineer, orch, backend, verifier};
}
async function delegate(w: ReturnType<typeof world>, root: Perm[], child: Perm[], id = "root-d") {
  const r = await w.engineer.issueScopedOrchestratorRoot({credential_id: id, validity_seconds: 600, credential_status: status, permissions: root});
  w.orch.storeCredential({credential: r});
  const c = w.orch.issueChild({parent_credential_id: id, credential_id: id + "-c", delegatee: "backend",
    validity_seconds: 300, credential_status: status, permissions: child});
  return {root: r, child: c};
}
const show = (w: ReturnType<typeof world>, c: {id: string}, perms: Perm[], challenge: string) =>
  w.backend.createPresentation({credential_id: c.id, credential: c, disclosed_permissions: perms, audience: "gateway", challenge}).signed_vp as string;
const ask = (w: ReturnType<typeof world>, perms: Perm[], vp: string, challenge: string) =>
  w.verifier.verifyMultiple({presenter: "backend", audience: "gateway", challenge, required_permissions: perms, signed_vp: vp});
const refused = (p: Promise<unknown>) => assert.rejects(p, VerificationRejectedError);

test("decision: directory Child, exact Child under a directory, and both kinds together", {skip}, async () => {
  const w = world();
  const srcDir = {resource: dir("src"), operation: "read_file"};
  const files = read("src/a.ts", "src/server/b.ts", "src/server/routes/c.ts");
  // prefix > prefix (inherited and narrowed)
  const a = await delegate(w, [srcDir], [{resource: dir("src/server"), operation: "read_file"}], "root-1");
  const inner = files.slice(1), vp = show(w, a.child, inner, "d-1");
  assert.equal(JSON.parse(vp).requests.length, 1);
  assert.deepEqual((await ask(w, inner, vp, "d-1")).permissions, inner);
  // src/a.ts is inside the Root's directory but outside the Child's: the wallet does not present it.
  assert.throws(() => show(w, a.child, files, "d-2"));
  // prefix > exact list
  const b = await delegate(w, [srcDir], files, "root-2");
  const vb = show(w, b.child, files, "d-3");
  assert.equal(JSON.parse(vb).requests.length, 1);
  assert.equal((await ask(w, files, vb, "d-3")).permissions.length, 3);
  // two directory grants and one other operation: capabilities stay separate, each permission covered once
  const docs = {resource: dir("docs"), operation: "read_file"}, upd = {resource: file("src/a.ts"), operation: "update_file"};
  const c = await delegate(w, [srcDir, docs, upd], [srcDir, docs, upd], "root-3");
  const mixed = [...read("src/a.ts", "docs/x.md", "src/server/b.ts", "docs/y.md"), upd];
  const vc = show(w, c.child, mixed, "d-4"), covers = JSON.parse(vc).requests.map((r: {covers: number[]}) => r.covers);
  assert.deepEqual(covers, [[0, 2], [1, 3], [4]]);
  assert.deepEqual((await ask(w, mixed, vc, "d-4")).permissions, mixed);
});

test("binding: the exact files, their order and the challenge stay bound under one common directory", {skip}, async () => {
  const w = world();
  const {child} = await delegate(w, [{resource: dir("src"), operation: "read_file"}], [{resource: dir("src"), operation: "read_file"}]);
  const perms = read("src/a.ts", "src/b.ts", "src/c.ts"), vp = show(w, child, perms, "b-1");
  // All of these have the same common directory and lie inside the granted one:
  // only the exact list distinguishes them.
  for (const others of [read("src/a.ts", "src/b.ts", "src/d.ts"), read("src/b.ts", "src/a.ts", "src/c.ts"),
    read("src/a.ts", "src/b.ts", "src/c.tsx")]) {
    assert.equal(commonScope(others.map(p => p.resource)), commonScope(perms.map(p => p.resource)));
    await refused(ask(w, others, vp, "b-1"));
  }
  await refused(ask(w, read("src/a.ts", "src/b.ts"), vp, "b-1"));                       // fewer
  await refused(ask(w, read("src/a.ts", "src/b.ts", "src/c.ts", "src/d.ts"), vp, "b-1")); // more
  await refused(ask(w, perms.map(p => ({...p, operation: "update_file"})), vp, "b-1"));  // other operation
  await refused(ask(w, perms, vp, "b-2"));                                                // other challenge
  await refused(w.verifier.verifyMultiple({presenter: "backend", audience: "other", challenge: "b-1", required_permissions: perms, signed_vp: vp}));
  await refused(w.verifier.verifyMultiple({presenter: "orchestrator", audience: "gateway", challenge: "b-1", required_permissions: perms, signed_vp: vp}));
  // None of the refusals consumed the presentation: admission, one revalidation, no replay.
  const req = {presenter: "backend" as const, audience: "gateway", challenge: "b-1", required_permissions: perms, signed_vp: vp};
  await w.verifier.verifyMultiple(req);
  await refused(w.verifier.verifyMultiple(req));
  await w.verifier.revalidateAdmittedMultiple(req);
  await refused(w.verifier.revalidateAdmittedMultiple(req));
});

test("the verifier computes the common directory itself: a presenter's narrower one is refused", {skip}, async () => {
  // The holder of a src/ capability asks for src/a.ts and docs/a.md and builds
  // the request with res = src/. The verifier's own value is the branch root.
  const w = world();
  const {child} = await delegate(w, [{resource: dir("src"), operation: "read_file"}], [{resource: dir("src"), operation: "read_file"}]);
  const perms = read("src/a.ts", "docs/a.md"), bound = requestBinding("gateway", "v-1");
  const cids = {rootId: "root-d", rootHolder: ids.orchestrator, childId: "root-d-c", childHolder: ids.backend};
  const honest = groupedRequestParams(perms, cids, bound) as string;
  assert.ok(honest.includes(";res=" + base + ";"));
  const cap = child.capagent.capabilities[0].cap;
  const wrap = (request: string) => JSON.stringify({mechanism: "capagent", version: 2, granularity: "grouped", credential_id: child.id,
    root_credential_id: "root-d", depth: 1, requests: [{covers: [0, 1], request}]});
  for (const params of [honest, honest.replace(";res=" + base + ";", ";res=" + base + "src/;"), honest.replace(";res=" + base + ";", ";"),
    honest.replace(";res=" + base + ";", ";res=;")])
    await refused(ask(w, perms, wrap(w.binding.request(null, cap, params)), "v-1"));
});

test("withdrawn Root: a grouped request under a directory is refused at admission and at revalidation", {skip}, async () => {
  const w = world(), d = {resource: dir("src"), operation: "read_file"}, perms = read("src/a.ts", "src/b.ts");
  const {child} = await delegate(w, [d], [d]);
  const vp = show(w, child, perms, "w-1");
  await ask(w, perms, vp, "w-1");
  w.provider.withdrawRoot("root-d");
  await refused(w.verifier.revalidateAdmittedMultiple({presenter: "backend", audience: "gateway", challenge: "w-1", required_permissions: perms, signed_vp: vp}));
  await refused(ask(w, perms, show(w, child, perms, "w-2"), "w-2"));
});

test("a binding answer without the root-node result is a rejection", {skip}, async () => {
  const w = world(), d = {resource: dir("src"), operation: "read_file"}, perms = read("src/a.ts", "src/b.ts");
  const {child} = await delegate(w, [d], [d]);
  for (const patch of [{root_mismatch: undefined}, {root_mismatch: true}]) {
    const v = new CapAgentVerifier({...w.binding, verify: (...a: unknown[]) => ({...w.binding.verify(...a), ...patch})} as never, w.provider, ids);
    await refused(v.verifyMultiple({presenter: "backend", audience: "gateway", challenge: "m-1", required_permissions: perms, signed_vp: show(w, child, perms, "m-1")}));
  }
});

test("maximum group: 128 files under one directory, one request", {skip}, async () => {
  const w = world(), d = {resource: dir("src"), operation: "read_file"};
  const long = "d".repeat(100) + "/" + "e".repeat(100);
  const perms = read(...Array.from({length: 128}, (_, i) => `src/${long}/file-${i}.ts`));
  const {child} = await delegate(w, [d], [d]);
  const vp = show(w, child, perms, "z-1");
  assert.equal(JSON.parse(vp).requests.length, 1);
  assert.equal((await ask(w, perms, vp, "z-1")).permissions.length, 128);
});
