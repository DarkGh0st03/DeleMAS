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
