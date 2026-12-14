// Tests of the CapAgent binding against the original library.
//   CAPAGENT_NODE=/path/capagent.node node --test services/capagent-node/test/
// They check that the binding preserves the library's semantics, including
// behaviours of the public artifact (leaf validity, absent parameters).
import {test} from "node:test";
import assert from "node:assert/strict";
import {createRequire} from "node:module";

const require = createRequire(import.meta.url);
const path = process.env.CAPAGENT_NODE;
const skip = path ? false : "CAPAGENT_NODE not set";
const cap = path ? require(path) : null;
const now = () => Math.floor(Date.now() / 1000);
const NAMES = "op=1;rid=2;res=3";
const spec = (restrictions, {exp = now() + 3600, flags = ["derivable", "verifyable"]} = {}) =>
  JSON.stringify({expires_at: exp, flags, restrictions});

function chain() {
  const provider = cap.keyGenerate(), engineer = cap.keyGenerate(), orchestrator = cap.keyGenerate();
  const c0 = cap.generate(provider, spec([{key: 255, mode: "lock", value: NAMES}]), "root");
  const c1 = cap.derive(engineer, c0, spec([
    {key: 1, mode: "lock", value: "read_file"},
    {key: 2, mode: "whitelist", value: "AAAA;BBBB;CCCC"}]));
  const c2 = cap.derive(orchestrator, c1, spec([{key: 2, mode: "whitelist", value: "BBBB"}],
    {flags: ["verifyable"]}));
  return {c0, c1, c2, orchestrator};
}

test("honest chain verifies; depth and commit are reported", {skip}, () => {
  const {c0, c2} = chain();
  assert.equal(cap.capagentCommit, "b335d83cfb7e5ad069062d13386f9fa710cd31d6");
  const p = "op=read_file;rid=BBBB;res=x;chal=c1";
  const r = cap.request(null, c2, p);
  const v = cap.verify(c0, r, p, true);
  assert.deepEqual([v.status, v.library_status, v.leaf_expired], [0, 0, false]);
  assert.equal(v.depth, 3);
  assert.equal(cap.inspect(r, true).uid.length, 32);
});

test("restrictions, parameter binding and foreign roots are enforced by the library", {skip}, () => {
  const {c0, c2} = chain();
  const ok = "op=read_file;rid=BBBB;res=x;chal=c1";
  const r = cap.request(null, c2, ok);
  assert.equal(cap.verify(c0, r, "op=read_file;rid=BBBB;res=x;chal=c2", true).status, 110);
  const wrongTok = "op=read_file;rid=AAAA;res=x;chal=c1";
  assert.equal(cap.verify(c0, cap.request(null, c2, wrongTok), wrongTok, true).status, 103);
  const wrongOp = "op=update_file;rid=BBBB;res=x;chal=c1";
  assert.equal(cap.verify(c0, cap.request(null, c2, wrongOp), wrongOp, true).status, 103);
  const other = chain();
  assert.equal(cap.verify(other.c0, r, ok, true).status, 101);
  assert.equal(cap.verify(c0, "{not json", ok, true).status, -1);
});

test("artifact behaviour preserved: absent parameters are not checked", {skip}, () => {
  const {c0, c2} = chain();
  const p = "op=update_file;chal=c1"; // rid absent: the whitelist is not evaluated
  assert.equal(cap.verify(c0, cap.request(null, c2, p), p, false).status, 103); // op is present
  const q = "chal=c1";
  assert.equal(cap.verify(c0, cap.request(null, c2, q), q, false).status, 0);
});

test("leaf expiry: honest client clamps; the correction is opt-in and reported", {skip}, async () => {
  const provider = cap.keyGenerate(), k = cap.keyGenerate();
  const c0 = cap.generate(provider, spec([{key: 255, mode: "lock", value: NAMES}]), "root");
  const leaf = cap.derive(k, c0, spec([], {exp: now() + 2, flags: ["verifyable"]}));
  const p = "op=read_file;chal=x";
  const r = cap.request(null, leaf, p);
  assert.equal(cap.verify(c0, r, p, true).status, 0);
  await new Promise(res => setTimeout(res, 3200));
  // The request window itself was clamped to the leaf expiry by the library.
  assert.equal(cap.verify(c0, r, p, false).status, 100);
});

// ---------------------------------------------------------------------------
// Parsed capability handles, verify() result fields and native timings
// (integration efficiency, 14/12/2026). The library receives the same cap_t.

test("capability handles: same results as JSON, reusable, never confused with keys", {skip}, () => {
  const {c0, c1, c2, orchestrator} = chain();
  const h0 = cap.loadCapability(c0), h2 = cap.loadCapability(c2);
  const p = "op=read_file;rid=BBBB;res=x;chal=h1";
  for (let i = 0; i < 3; i++) { // a handle is not consumed or modified by use
    const r = cap.request(null, h2, p);
    const viaHandle = cap.verify(h0, r, p, true), viaJson = cap.verify(c0, r, p, true);
    assert.deepEqual([viaHandle.status, viaHandle.depth, viaHandle.uid], [viaJson.status, viaJson.depth, viaJson.uid]);
    assert.equal(viaHandle.status, 0);
  }
  // derive from a handle: the child verifies like one derived from JSON
  const leaf = cap.derive(orchestrator, cap.loadCapability(c1), spec([{key: 2, mode: "whitelist", value: "CCCC"}],
    {flags: ["verifyable"]}));
  const q = "op=read_file;rid=CCCC;res=x;chal=h2";
  assert.equal(cap.verify(h0, cap.request(null, leaf, q), q, true).status, 0);
  // the foreign root handle still rejects
  assert.equal(cap.verify(cap.loadCapability(chain().c0), cap.request(null, h2, p), p, true).status, 101);
  // type tags: a key is not a capability and a capability handle is not a key
  assert.throws(() => cap.verify(orchestrator, cap.request(null, h2, p), p, true), /invalid root/);
  assert.throws(() => cap.derive(h0, c1, spec([])), /invalid derive/);
  assert.throws(() => cap.loadCapability("{not json"), /invalid capability/);
});

test("verify() reports uid and expiries of the request it parsed (no second parse needed)", {skip}, () => {
  const {c0, c2} = chain();
  const p = "op=read_file;rid=BBBB;res=x;chal=u1";
  const r = cap.request(null, c2, p);
  const v = cap.verify(c0, r, p, true), i = cap.inspect(r, true);
  assert.equal(v.uid, i.uid);
  assert.equal(v.request_expires_at, i.request_expires_at);
  assert.equal(v.leaf_expires_at, i.expires_at[0]);
  const bad = cap.verify(c0, "{not json", p, true);
  assert.equal(bad.uid, undefined); // nothing parsed, nothing reported
});

test("lastTimings(): parse/core/serialize split of the last native call", {skip}, () => {
  const {c0, c2} = chain();
  const p = "op=read_file;rid=BBBB;res=x;chal=t1";
  const r = cap.request(null, c2, p);
  const t = cap.lastTimings();
  assert.equal(t.operation, "request");
  assert.ok(t.core_ns > 0 && t.parse_ns >= 0 && t.serialize_ns > 0);
  cap.verify(c0, r, p, true);
  assert.equal(cap.lastTimings().operation, "verify");
});

test("artifact semantics used by the grouped-request variant", {skip}, () => {
  // Whitelist: a comma-separated parameter list is checked element by element.
  const {c0, c1, orchestrator} = chain();
  const list = "op=read_file;rid=AAAA,CCCC;res=-;chal=g1";
  assert.equal(cap.verify(c0, cap.request(null, c1, list), list, true).status, 0);
  const outside = "op=read_file;rid=AAAA,DDDD;res=-;chal=g1";
  assert.equal(cap.verify(c0, cap.request(null, c1, outside), outside, true).status, 103);
  // An empty parameter value is dropped by the parser: it would NOT be checked.
  const empty = "op=read_file;rid=;res=-;chal=g1";
  assert.equal(cap.verify(c0, cap.request(null, c1, empty), empty, true).status, 0);
  // Prefix: one memcmp on the whole value, no list splitting. A composite value
  // passes when only its first element is in scope; the sentinel "-" passes no prefix.
  const dir = cap.derive(orchestrator, c1, spec([{key: 3, mode: "prefix", value: "gitea://h/o/r/branches/b/~/src/"}],
    {flags: ["verifyable"]}));
  const composite = "op=read_file;rid=AAAA;res=gitea://h/o/r/branches/b/~/src/a.ts,gitea://h/o/r/branches/b/~/etc/x;chal=g2";
  assert.equal(cap.verify(c0, cap.request(null, dir, composite), composite, true).status, 0);
  const sentinel = "op=read_file;rid=AAAA;res=-;chal=g3";
  assert.equal(cap.verify(c0, cap.request(null, dir, sentinel), sentinel, true).status, 103);
});

test("capability handles: explicit release frees them and a released handle fails closed (defect D-1)", {skip}, () => {
  const {c0, c2, orchestrator} = chain();
  const p = "op=read_file;rid=BBBB;res=x;chal=r1";
  const h0 = cap.loadCapability(c0), h2 = cap.loadCapability(c2);
  const r = cap.request(null, h2, p);
  assert.equal(cap.verify(h0, r, p, true).status, 0);
  cap.releaseCapability(h0);
  cap.releaseCapability(h0); // idempotent
  assert.throws(() => cap.verify(h0, r, p, true), /invalid root capability/u);
  cap.releaseCapability(h2);
  assert.throws(() => cap.request(null, h2, p), /invalid/u);
  assert.throws(() => cap.derive(orchestrator, h2, spec([])), /invalid parent capability/u);
  assert.throws(() => cap.releaseCapability(c0), /releaseCapability/u); // JSON is not a handle
  assert.throws(() => cap.releaseCapability(orchestrator), /releaseCapability/u); // keys carry another tag
  // The JSON form is unaffected and still verifies.
  assert.equal(cap.verify(c0, cap.request(null, c2, p), p, true).status, 0);
});
