// Equivalence and freshness of the persistent resolver service against the
// original one-shot script, on a real chain (Anvil) and DID registry.
//   RPC_URL=... REGISTRY_ADDRESS=... CHAIN_ID=... FUNDER_PRIVATE_KEY=... \
//     node --test blockchain/did-client/test/
// A fresh identity is created and funded for every run; the service process
// stays up while keys are published, rotated, removed and expire.
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createConnection, createServer } from "node:net";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { randomBytes } from "node:crypto";
import { Contract, JsonRpcProvider, Wallet, encodeBytes32String, parseEther } from "ethers";

const HERE = dirname(fileURLToPath(import.meta.url));
const SERVICE = join(HERE, "../resolver-service.mjs"), ORIGINAL = join(HERE, "../resolve-did-json.mjs");
const { RPC_URL, REGISTRY_ADDRESS, FUNDER_PRIVATE_KEY } = process.env;
const CHAIN_ID = Number(process.env.CHAIN_ID ?? "31337");
const skip = RPC_URL && REGISTRY_ADDRESS && FUNDER_PRIVATE_KEY ? false : "needs RPC_URL, REGISTRY_ADDRESS, FUNDER_PRIVATE_KEY";
const NAME = encodeBytes32String("did/pub/Ed25519/veriKey");
const ABI = ["function setAttribute(address identity, bytes32 name, bytes value, uint256 validity)",
  "function revokeAttribute(address identity, bytes32 name, bytes value)"];

const dir = mkdtempSync(join(tmpdir(), "didsvc-"));
const token = randomBytes(24).toString("hex");
const services = [];
function startService({ rpcUrl = RPC_URL, chainId = CHAIN_ID, socket = join(dir, `s${services.length}.sock`), timeoutMs = 8000 } = {}) {
  return new Promise((ok, ko) => {
    const child = spawn(process.execPath, [SERVICE], { env: { PATH: process.env.PATH, RPC_URL: rpcUrl,
      REGISTRY_ADDRESS, CHAIN_ID: String(chainId), DID_RESOLVER_SOCKET: socket, DID_RESOLVER_TOKEN: token,
      DID_RESOLVER_TIMEOUT_MS: String(timeoutMs) }, stdio: ["ignore", "pipe", "pipe"] });
    services.push(child);
    let out = "";
    child.stdout.on("data", d => { out += d; if (out.includes("DID_RESOLVER_READY")) ok({ child, socket }); });
    child.stderr.on("data", d => { out += d; });
    child.on("exit", c => ko(Error("service exited " + c + " " + out)));
  });
}
function viaService(socket, did, tok = token) {
  return new Promise((ok, ko) => {
    const s = createConnection({ path: socket, allowHalfOpen: true }); const chunks = [];
    s.on("connect", () => s.end(JSON.stringify({ token: tok, did })));
    s.on("data", d => chunks.push(d));
    s.on("end", () => { try { ok(JSON.parse(Buffer.concat(chunks).toString())); } catch (e) { ko(e); } });
    s.on("error", ko);
  });
}
function viaOriginal(did) {
  return new Promise(ok => {
    const c = spawn(process.execPath, [ORIGINAL], { env: { PATH: process.env.PATH, RPC_URL, REGISTRY_ADDRESS, CHAIN_ID: String(CHAIN_ID), DID: did } });
    let out = ""; c.stdout.on("data", d => { out += d; });
    c.on("exit", code => ok(code === 0 ? { ok: true, document: JSON.parse(out) } : { ok: false }));
  });
}
const ed25519Keys = doc => (doc?.verificationMethod ?? []).filter(m => m.type === "Ed25519VerificationKey2020" &&
  (doc.assertionMethod ?? []).includes(m.id)).map(m => m.publicKeyMultibase ?? m.publicKeyBase58 ?? JSON.stringify(m.publicKeyJwk));

let provider, svc, identity, registry, did;
before(async () => {
  if (skip) return;
  provider = new JsonRpcProvider(RPC_URL, CHAIN_ID, { cacheTimeout: -1 }); // back-to-back txs need fresh nonces
  const funder = new Wallet(FUNDER_PRIVATE_KEY, provider);
  identity = Wallet.createRandom().connect(provider);
  await (await funder.sendTransaction({ to: identity.address, value: parseEther("1") })).wait();
  registry = new Contract(REGISTRY_ADDRESS, ABI, identity);
  did = `did:ethr:0x${CHAIN_ID.toString(16)}:${identity.address}`;
  svc = await startService();
});
after(() => { for (const c of services) c.kill("SIGKILL"); provider?.destroy(); });

async function assertEquivalent(label) {
  if (process.env.TRACE) process.stderr.write(`[trace] ${label}\n`);
  const [a, b] = [await viaService(svc.socket, did), await viaOriginal(did)];
  assert.equal(a.ok, b.ok, label + ": ok");
  if (a.ok) assert.equal(JSON.stringify(a.document), JSON.stringify(b.document), label + ": identical DID Document");
  return a.document;
}
const key = () => randomBytes(32);
// ethr-did-resolver (both paths) ignores events whose block timestamp is
// later than the WALL clock and expires keys against the wall clock, so wait
// until the wall clock has passed the given chain time before resolving.
async function settle(chainTime) {
  if (process.env.TRACE) process.stderr.write(`[trace] settle ${chainTime ?? "latest"}\n`);
  const target = chainTime ?? (await provider.getBlock("latest")).timestamp;
  while (Math.floor(Date.now() / 1000) <= target) await new Promise(r => setTimeout(r, 250));
}
const setKey = async (k, validity = 3600n) => { await (await registry.setAttribute(identity.address, NAME, k, validity)).wait(); await settle(); };
const revokeKey = async k => { await (await registry.revokeAttribute(identity.address, NAME, k)).wait(); await settle(); };

test("publication, rotation, removal and expiry are seen at once by the running service, identically to the script", { skip, timeout: 180000 }, async () => {
  assert.deepEqual(ed25519Keys(await assertEquivalent("no key")), []);
  const k1 = key(); await setKey(k1);
  const d1 = await assertEquivalent("K1 published");
  assert.equal(ed25519Keys(d1).length, 1);
  const k2 = key(); await revokeKey(k1); await setKey(k2);
  const d2 = await assertEquivalent("rotated to K2");
  assert.equal(ed25519Keys(d2).length, 1);
  assert.notDeepEqual(ed25519Keys(d2), ed25519Keys(d1));
  await revokeKey(k2);
  assert.deepEqual(ed25519Keys(await assertEquivalent("K2 removed")), []);
  // Expiry: a key valid for 4 s disappears once its validTo has passed.
  const k3 = key(); await setKey(k3, 4n);
  const published = (await provider.getBlock("latest")).timestamp;
  assert.equal(ed25519Keys(await assertEquivalent("K3 valid")).length, 1);
  await settle(published + 4);
  assert.deepEqual(ed25519Keys(await assertEquivalent("K3 expired")), []);
});

test("invalid DIDs and bad requests are errors in both paths", { skip, timeout: 180000 }, async () => {
  for (const bad of ["did:ethr:0x7a69:not-an-address", "did:web:example.org", "did:ethr:0x1:0x0000000000000000000000000000000000000001"]) {
    const [a, b] = [await viaService(svc.socket, bad), await viaOriginal(bad)];
    assert.equal(a.ok, false, bad); assert.equal(b.ok, false, bad);
  }
  assert.equal((await viaService(svc.socket, did, "wrong-token-xxxxxxxxxxxxxxxx")).ok, false);
  assert.equal((await viaService(svc.socket, "did:ethr:" + "a".repeat(600))).ok, false);
});

test("concurrent requests are isolated", { skip, timeout: 180000 }, async () => {
  const other = `did:ethr:0x${CHAIN_ID.toString(16)}:${Wallet.createRandom().address}`;
  const asks = Array.from({ length: 40 }, (_, i) => i % 2 ? did : other);
  const answers = await Promise.all(asks.map(d => viaService(svc.socket, d)));
  answers.forEach((r, i) => { assert.equal(r.ok, true); assert.equal(r.document.id.toLowerCase(), asks[i].toLowerCase()); });
});

test("crash and restart: no answer while down (fail closed), fresh answers after restart", { skip, timeout: 180000 }, async () => {
  svc.child.kill("SIGKILL");
  await new Promise(r => setTimeout(r, 200));
  await assert.rejects(viaService(svc.socket, did)); // no process, no answer: the Rust client fails closed
  svc = await startService({ socket: svc.socket });
  const k = key(); await setKey(k);
  assert.equal(ed25519Keys(await assertEquivalent("after restart")).length, 1);
  await revokeKey(k);
});

test("chain unavailable, silent RPC, wrong chain id: error answers within the time limit", { skip, timeout: 180000 }, async () => {
  const closed = await startService({ rpcUrl: "http://127.0.0.1:1", timeoutMs: 1500 });
  const t0 = Date.now(); const r1 = await viaService(closed.socket, did);
  assert.equal(r1.ok, false); assert.ok(Date.now() - t0 < 5000);
  const silent = createServer(() => { /* accept and never answer */ }).listen(0, "127.0.0.1");
  await new Promise(r => silent.once("listening", r));
  const hang = await startService({ rpcUrl: `http://127.0.0.1:${silent.address().port}`, timeoutMs: 1500 });
  const t1 = Date.now(); const r2 = await viaService(hang.socket, did);
  assert.equal(r2.ok, false); assert.match(r2.error, /timeout/u); assert.ok(Date.now() - t1 < 5000);
  silent.close();
  const wrong = await startService({ chainId: 1 });
  const r3 = await viaService(wrong.socket, did);
  assert.equal(r3.ok, false);
});
