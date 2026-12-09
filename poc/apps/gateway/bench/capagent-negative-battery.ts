// CapAgent negative battery, comparable in structure to the DeleMAS mechanism
// negative tests. Measurement tool; it changes nothing in the
// mechanism or the Gateway. Three layers are kept apart:
//   original    the authors' library through the binding (generate/derive/
//               request/verify), parameters built with the integration's encoding;
//   integration CapAgentVerifier inside the real Gateway Prepare/Execute;
//   common      shared infrastructure (one-shot requests, wallet checks,
//               refusal before any effect).
// Properties CapAgent does not offer natively (holder binding, per-Child
// revocation) are run as "documented differences": the expected outcome is
// that they are NOT enforced by the mechanism; they are not counted as
// failures and nothing is changed to make them pass.
//   node --experimental-strip-types bench/capagent-negative-battery.ts OUT.csv [TRIALS]
import {writeFileSync} from "node:fs";
import {
  CapAgentProvider, CapAgentWallet, createCapAgentEngineerPort, loadCapAgentBinding
} from "../../../packages/capagent-mechanism/src/mechanism.mjs";
import {requestParams} from "../../../packages/capagent-mechanism/src/encoding.mjs";
import {CapAgentVerifier} from "../src/capagent-verifier.ts";
import {executeAuthorization} from "../src/execute.ts";
import {InMemoryAuditSink, InMemoryRequestStore, prepareAuthorization} from "../src/prepare.ts";
import {MockExecutor} from "../test/fixtures/mock-executor.ts";

const [out, trialsArg] = process.argv.slice(2);
const TRIALS = Number(trialsArg ?? 20);
const binding = loadCapAgentBinding();
const config = {audience: "cloud-access-gateway", request_ttl_ms: 120_000,
  repository: {authority: "gitea.local", owner: "thesis", repository: "sample-app"}};
const ids = {engineer: "did:example:engineer", orchestrator: "did:example:orchestrator",
  backend: "did:example:backend", test: "did:example:test"};
const repo = "gitea://gitea.local/thesis/sample-app/branches/feature%2Fx";
const fileA = {resource: `${repo}/files/src/a.ts`, operation: "read_file"};
const fileB = {resource: `${repo}/files/src/b.ts`, operation: "read_file"};
const fileC = {resource: `${repo}/files/src/c.ts`, operation: "read_file"};
const updA = {resource: `${repo}/files/src/a.ts`, operation: "update_file"};
const iso = (offsetS = 0) => new Date(Date.now() + offsetS * 1000).toISOString();
const status = {type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "1", statusListCredential: "x"};
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms));
let seq = 0;

async function world({childValidity = 300} = {}) {
  const k = ++seq;
  const provider = new CapAgentProvider(binding);
  const engineer = createCapAgentEngineerPort({binding, provider, identities: ids});
  const orch = new CapAgentWallet({binding, role: "orchestrator", identities: ids});
  const backend = new CapAgentWallet({binding, role: "backend", identities: ids});
  const testW = new CapAgentWallet({binding, role: "test", identities: ids});
  const rootId = `root-${k}`;
  const root = await engineer.issueScopedOrchestratorRoot({credential_id: rootId, valid_from: iso(),
    validity_seconds: 600, credential_status: status, permissions: [fileA, fileB]});
  orch.storeCredential({credential: root});
  const child = (id: string, role: string, perms: object[], validity = childValidity) =>
    orch.issueChild({parent_credential_id: rootId, credential_id: id, delegatee: role, valid_from: iso(),
      validity_seconds: validity, credential_status: status, permissions: perms});
  const cBackend = child(`child-backend-${k}`, "backend", [fileA]);
  const cTest = child(`child-test-${k}`, "test", [fileA, fileB]);
  backend.storeCredential({credential: cBackend}); testW.storeCredential({credential: cTest});
  const store = new InMemoryRequestStore(), audit = new InMemoryAuditSink(), executor = new MockExecutor();
  const verifier = new CapAgentVerifier(binding, provider, ids);
  const deps = {store, audit, verifier, executor, repository: config.repository,
    policy: {evaluate: async () => ({allow: true, policy_version: "battery"})},
    nowMs: () => Date.now(), durationNowMs: () => performance.now()};
  let n = 0;
  const prepare = (role: string, path: string, tool = "read_file") => prepareAuthorization(
    {task_id: "t-" + role, agent_role: role, tool, arguments: tool === "read_file"
      ? {branch: "feature/x", path} : {branch: "feature/x", path, content: "x"}},
    config, {store, audit, nowMs: () => Date.now(), durationNowMs: () => 1,
      requestId: () => `req-${k}-${++n}`, challenge: () => `challenge-${k}-${n}`});
  const present = (w: CapAgentWallet, c: {id: string}, perm: object, p: {audience: string; challenge: string}) =>
    w.createPresentation({credential_id: c.id, credential: c, disclosed_permissions: [perm],
      audience: p.audience, challenge: p.challenge}).signed_vp;
  const execute = (request_id: string, signed_vp: string) => executeAuthorization({request_id, signed_vp}, deps as never);
  return {provider, engineer, orch, backend, testW, root, rootId, cBackend, cTest, child, executor, prepare, present, execute};
}

type Outcome = {rejected: boolean; detail: string};
const rejectedBy = async (f: () => unknown): Promise<Outcome> => {
  try { const r = await f() as {decision?: string} | undefined;
    return {rejected: r?.decision !== undefined && r.decision !== "allow", detail: r?.decision ?? "accepted"}; }
  catch (e) { return {rejected: true, detail: String((e as {code?: string})?.code ?? (e as Error)?.message ?? e).slice(0, 80)}; }
};
// Original library: status 0 and the expected depth mean "accepted".
const libVerify = (root: string, request: string, params: string, enforceLeafExpiry: boolean): Outcome => {
  try { const v = binding.verify(root, request, params, enforceLeafExpiry);
    return {rejected: v.status !== 0, detail: `status=${v.status} lib=${v.library_status} leaf_expired=${v.leaf_expired}`}; }
  catch (e) { return {rejected: true, detail: String((e as Error).message).slice(0, 80)}; }
};
const childIds = (w: Awaited<ReturnType<typeof world>>, c: {id: string}, holder: string) =>
  ({rootId: w.rootId, rootHolder: ids.orchestrator, childId: c.id, childHolder: holder});
const flip = (s: string) => s.replace(/"([0-9a-f]{16})/u, (_: string, h: string) => '"' + (h[0] === "a" ? "b" : "a") + h.slice(1));

interface Case {layer: string; name: string; property: string; expect: "reject" | "accept" | "not_offered";
  run(): Promise<Outcome>;}
const cases: Case[] = [];
const add = (layer: string, name: string, property: string, expect: Case["expect"], run: Case["run"]) =>
  cases.push({layer, name, property, expect, run});

/* ---------------------------------------------------------------- original */
// Requests are built with the backend wallet's own capability, parameters as the verifier builds them.
const origRequest = async (perm: object, opts: {params?: object; challenge?: string} = {}) => {
  const w = await world();
  const capA = w.cBackend.capagent.capabilities[0].cap;
  const key = binding.keyGenerate();
  const p = requestParams(perm, childIds(w, w.cBackend, ids.backend), "aud", opts.challenge ?? "chal");
  return {w, capA, key, request: binding.request(key, capA, p), root: w.provider.rootFor(w.rootId)!};
};
add("original", "control_valid_request", "controllo", "accept", async () => {
  const r = await origRequest(fileA);
  return libVerify(r.root, r.request, requestParams(fileA, childIds(r.w, r.w.cBackend, ids.backend), "aud", "chal"), true);
});
add("original", "permission_not_conferred", "permessi non conferiti", "reject", async () => {
  const w = await world(); const key = binding.keyGenerate();
  const params = requestParams(fileC, childIds(w, w.cBackend, ids.backend), "aud", "chal");
  let request: string;
  try { request = binding.request(key, w.cBackend.capagent.capabilities[0].cap, params); }
  catch (e) { return {rejected: true, detail: "request refused: " + String((e as Error).message).slice(0, 60)}; }
  return libVerify(w.provider.rootFor(w.rootId)!, request, params, true);
});
add("original", "operation_escalation", "amplificazione / operazione non consentita", "reject", async () => {
  const w = await world(); const key = binding.keyGenerate();
  const params = requestParams(updA, childIds(w, w.cBackend, ids.backend), "aud", "chal");
  let request: string;
  try { request = binding.request(key, w.cBackend.capagent.capabilities[0].cap, params); }
  catch (e) { return {rejected: true, detail: "request refused: " + String((e as Error).message).slice(0, 60)}; }
  return libVerify(w.provider.rootFor(w.rootId)!, request, params, true);
});
add("original", "request_parameters_modified", "modifica dei parametri della richiesta", "reject", async () => {
  const r = await origRequest(fileA);
  return libVerify(r.root, r.request, requestParams(fileA, childIds(r.w, r.w.cBackend, ids.backend), "aud", "other-challenge"), true);
});
add("original", "different_resource_in_verification", "richiesta per risorsa differente", "reject", async () => {
  const r = await origRequest(fileA);
  return libVerify(r.root, r.request, requestParams(fileB, childIds(r.w, r.w.cBackend, ids.backend), "aud", "chal"), true);
});
add("original", "tampered_request", "capability e richieste manomesse", "reject", async () => {
  const r = await origRequest(fileA);
  return libVerify(r.root, flip(r.request), requestParams(fileA, childIds(r.w, r.w.cBackend, ids.backend), "aud", "chal"), true);
});
add("original", "foreign_root", "derivazioni non valide (radice estranea)", "reject", async () => {
  const r = await origRequest(fileA);
  const other = new CapAgentProvider(binding).issueRoot("other-root-" + (++seq), Math.floor(Date.now() / 1000) + 600);
  return libVerify(other, r.request, requestParams(fileA, childIds(r.w, r.w.cBackend, ids.backend), "aud", "chal"), true);
});
add("original", "derivation_from_non_derivable_leaf", "derivazioni non valide (oltre la Child)", "reject", async () => {
  const w = await world(); const key = binding.keyGenerate();
  const leaf = w.cBackend.capagent.capabilities[0].cap;
  try {
    const g = binding.derive(key, leaf, JSON.stringify({restrictions: [], expires_at: Math.floor(Date.now() / 1000) + 60, flags: ["verifyable"]}));
    return {rejected: false, detail: "derive accepted: " + String(g).length};
  } catch (e) { return {rejected: true, detail: "derive refused: " + String((e as Error).message).slice(0, 60)}; }
});
add("original", "expired_child_request_at_creation", "scadenza (richiesta creata dopo la scadenza)", "reject", async () => {
  const w = await world({childValidity: 1}); await sleep(2100);
  const key = binding.keyGenerate();
  const params = requestParams(fileA, childIds(w, w.cBackend, ids.backend), "aud", "chal");
  let request: string;
  try { request = binding.request(key, w.cBackend.capagent.capabilities[0].cap, params); }
  catch (e) { return {rejected: true, detail: "request refused: " + String((e as Error).message).slice(0, 60)}; }
  return libVerify(w.provider.rootFor(w.rootId)!, request, params, false);
});
add("original", "expired_child_honest_request_library_only", "scadenza: richiesta onesta (scadenza della richiesta limitata a quella della Child)", "reject", async () => {
  // Request made with the library while the Child is valid, verified after
  // the Child expired, WITHOUT the integration's leaf check. The library
  // rejects it through the REQUEST expiry, which cap_request clamps to the
  // Child's expiry; cap_verify itself does not check the leaf.
  const w = await world({childValidity: 1}); const key = binding.keyGenerate();
  const params = requestParams(fileA, childIds(w, w.cBackend, ids.backend), "aud", "chal");
  const request = binding.request(key, w.cBackend.capagent.capabilities[0].cap, params);
  await sleep(2100);
  return libVerify(w.provider.rootFor(w.rootId)!, request, params, false);
});
add("original", "expired_child_verify_with_correction", "scadenza alla verifica (con correzione dichiarata)", "reject", async () => {
  const w = await world({childValidity: 1}); const key = binding.keyGenerate();
  const params = requestParams(fileA, childIds(w, w.cBackend, ids.backend), "aud", "chal");
  const request = binding.request(key, w.cBackend.capagent.capabilities[0].cap, params);
  await sleep(2100);
  return libVerify(w.provider.rootFor(w.rootId)!, request, params, true);
});
add("original", "bearer_request_by_another_key", "holder binding (non offerto)", "not_offered", async () => {
  // Any key holding the capability can make a valid request: bearer semantics.
  const r = await origRequest(fileA);
  return libVerify(r.root, r.request, requestParams(fileA, childIds(r.w, r.w.cBackend, ids.backend), "aud", "chal"), true);
});

/* ------------------------------------------------------------- integration */
const gw = (name: string, property: string, expect: Case["expect"], f: (w: Awaited<ReturnType<typeof world>>) => Promise<Outcome>) =>
  add("integration", name, property, expect, async () => { const w = await world(); const r = await f(w);
    return {...r, detail: r.detail + ` exec=${w.executor.callCount}`}; });
gw("control_valid_presentation", "controllo", "accept", async w => {
  const p = w.prepare("backend", "src/a.ts"); return rejectedBy(() => w.execute(p.request_id, w.present(w.backend, w.cBackend, p.required_permission, p)));
});
gw("permission_not_conferred", "permessi non conferiti", "reject", async w => {
  const p = w.prepare("backend", "src/c.ts");
  return rejectedBy(() => w.execute(p.request_id, w.present(w.backend, w.cBackend, fileA, p)));
});
gw("operation_escalation", "amplificazione / operazione non consentita", "reject", async w => {
  const p = w.prepare("backend", "src/a.ts", "update_file");
  return rejectedBy(() => w.execute(p.request_id, w.present(w.backend, w.cBackend, fileA, p)));
});
gw("other_resource_same_child", "richiesta per risorsa differente", "reject", async w => {
  const p = w.prepare("backend", "src/b.ts");
  return rejectedBy(() => w.execute(p.request_id, w.present(w.backend, w.cBackend, fileA, p)));
});
gw("presentation_for_another_request", "modifica dei parametri della richiesta (challenge)", "reject", async w => {
  const p1 = w.prepare("backend", "src/a.ts"), p2 = w.prepare("backend", "src/a.ts");
  return rejectedBy(() => w.execute(p2.request_id, w.present(w.backend, w.cBackend, p1.required_permission, p1)));
});
gw("tampered_request", "capability e richieste manomesse", "reject", async w => {
  const p = w.prepare("backend", "src/a.ts");
  const t = JSON.parse(w.present(w.backend, w.cBackend, p.required_permission, p)); t.requests[0] = flip(t.requests[0]);
  return rejectedBy(() => w.execute(p.request_id, JSON.stringify(t)));
});
gw("claimed_depth_changed", "derivazioni non valide (profondità dichiarata)", "reject", async w => {
  const p = w.prepare("backend", "src/a.ts");
  const t = JSON.parse(w.present(w.backend, w.cBackend, p.required_permission, p)); t.depth = 0; t.credential_id = t.root_credential_id;
  return rejectedBy(() => w.execute(p.request_id, JSON.stringify(t)));
});
gw("another_agents_child", "isolamento (Child di un altro agente)", "reject", async w => {
  const p = w.prepare("backend", "src/a.ts");
  return rejectedBy(() => w.execute(p.request_id, w.present(w.testW, w.cTest, p.required_permission, p)));
});
gw("replay_same_presentation", "replay", "reject", async w => {
  const p = w.prepare("backend", "src/a.ts"); const vp = w.present(w.backend, w.cBackend, p.required_permission, p);
  const first = await rejectedBy(() => w.execute(p.request_id, vp));
  if (first.rejected) return {rejected: false, detail: "control failed"};
  return rejectedBy(() => w.execute(p.request_id, vp));
});
gw("replay_on_new_request", "replay (stessa presentazione su nuova richiesta)", "reject", async w => {
  const p1 = w.prepare("backend", "src/a.ts"); const vp = w.present(w.backend, w.cBackend, p1.required_permission, p1);
  await w.execute(p1.request_id, vp); const p2 = w.prepare("backend", "src/a.ts");
  return rejectedBy(() => w.execute(p2.request_id, vp));
});
add("integration", "expired_child", "scadenza (con correzione dell'integrazione)", "reject", async () => {
  const w = await world({childValidity: 1}); const p = w.prepare("backend", "src/a.ts");
  const vp = w.present(w.backend, w.cBackend, p.required_permission, p); await sleep(2100);
  const r = await rejectedBy(() => w.execute(p.request_id, vp)); return {...r, detail: r.detail + ` exec=${w.executor.callCount}`};
});
gw("root_withdrawn_c0", "ritiro di C0", "reject", async w => {
  const p = w.prepare("backend", "src/a.ts"); const vp = w.present(w.backend, w.cBackend, p.required_permission, p);
  await w.engineer.revokeRoot(w.rootId); return rejectedBy(() => w.execute(p.request_id, vp));
});
gw("malformed_presentation", "capability e richieste manomesse (formato)", "reject", async w => {
  const p = w.prepare("backend", "src/a.ts"); return rejectedBy(() => w.execute(p.request_id, "not a presentation"));
});
gw("root_by_non_orchestrator", "isolamento (Root presentata da uno specialista)", "reject", async w => {
  const p = w.prepare("backend", "src/a.ts");
  const fake = JSON.parse(w.present(w.backend, w.cBackend, p.required_permission, p)); fake.depth = 0;
  return rejectedBy(() => w.execute(p.request_id, JSON.stringify(fake)));
});
gw("child_revocation_individual", "revoca individuale della Child (non offerta)", "not_offered", async w => {
  // CapAgent has no per-Child status: only the Root (C0) can be withdrawn.
  // The Child stays usable while its Root is valid; documented, not forced.
  const p = w.prepare("backend", "src/a.ts");
  return rejectedBy(() => w.execute(p.request_id, w.present(w.backend, w.cBackend, p.required_permission, p)));
});

/* ------------------------------------------------------------------ common */
add("common", "wallet_refuses_foreign_credential", "isolamento dei wallet", "reject", async () => {
  const w = await world(); return rejectedBy(() => w.backend.storeCredential({credential: w.cTest}));
});
add("common", "wallet_refuses_presentation_of_foreign_credential", "isolamento dei wallet", "reject", async () => {
  const w = await world(); const p = w.prepare("backend", "src/a.ts");
  return rejectedBy(() => w.backend.createPresentation({credential_id: w.cTest.id, credential: w.cTest,
    disclosed_permissions: [fileA], audience: p.audience, challenge: p.challenge}));
});
add("common", "specialist_cannot_issue_child", "derivazioni non valide (ruolo)", "reject", async () => {
  const w = await world(); return rejectedBy(() => w.backend.issueChild({parent_credential_id: w.cBackend.id,
    credential_id: "x-" + (++seq), delegatee: "test", valid_from: iso(), validity_seconds: 60, credential_status: status, permissions: [fileA]}));
});
add("common", "child_wider_than_root_refused_at_issuance", "amplificazione all'emissione", "reject", async () => {
  const w = await world(); return rejectedBy(() => w.child("wide-" + (++seq), "backend", [fileA, fileC]));
});
add("common", "no_effect_before_refusal", "rifiuto prima degli effetti applicativi", "reject", async () => {
  const w = await world(); const before = w.executor.callCount;
  for (const path of ["src/c.ts", "src/b.ts"]) { const p = w.prepare("backend", path);
    await rejectedBy(() => w.execute(p.request_id, w.present(w.backend, w.cBackend, fileA, p))); }
  return {rejected: w.executor.callCount === before, detail: `executor calls after two refusals: ${w.executor.callCount - before}`};
});

const rows: string[] = ["layer,case,property,expected,trials,rejected,accepted,as_expected,example_detail"];
let unexpected = 0;
for (const c of cases) {
  const trials = c.name.startsWith("expired") ? Math.min(TRIALS, 5) : TRIALS;
  let rej = 0, detail = "";
  for (let i = 0; i < trials; i++) { const o = await c.run(); if (o.rejected) rej++; if (i === 0) detail = o.detail; }
  const asExpected = c.expect === "reject" ? rej === trials : c.expect === "accept" ? rej === 0 : true;
  if (!asExpected) unexpected++;
  rows.push([c.layer, c.name, JSON.stringify(c.property), c.expect, trials, rej, trials - rej, asExpected, JSON.stringify(detail)].join(","));
  console.log(c.layer.padEnd(11), c.name.padEnd(48), c.expect.padEnd(11), `${rej}/${trials} rejected`, asExpected ? "" : "  <-- UNEXPECTED", detail);
}
writeFileSync(out, rows.join("\n") + "\n");
console.log(`cases=${cases.length} unexpected=${unexpected}`);
