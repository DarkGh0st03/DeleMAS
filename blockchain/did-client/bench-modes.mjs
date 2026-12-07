// Resolver-level comparison (measurement tool, not used at runtime):
//   original   resolve-did-json.mjs, one Node process per resolution (what
//              Rust's Command::output() waits for: until process exit);
//   service    one request to resolver-service.mjs over its Unix socket;
//   inproc     the same resolution inside an already warm process, with the
//              service's configuration (no socket): service - inproc = IPC.
// Also: service cold start (spawn -> READY) and its first request.
//   RPC_URL=... REGISTRY_ADDRESS=... CHAIN_ID=... DIDS=did1,did2 REPS=20 node bench-modes.mjs
// Prints one JSON object with every sample (ms) and medians.
import { spawn } from "node:child_process";
import { createConnection } from "node:net";
import { randomBytes } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { Resolver } from "did-resolver";
import { getResolver } from "ethr-did-resolver";
import { JsonRpcProvider, Network } from "ethers";

const HERE = dirname(fileURLToPath(import.meta.url));
const { RPC_URL, REGISTRY_ADDRESS } = process.env;
const CHAIN_ID = Number(process.env.CHAIN_ID ?? "31337");
const DIDS = (process.env.DIDS ?? "").split(",").filter(Boolean);
const REPS = Number(process.env.REPS ?? "20");
if (!RPC_URL || !REGISTRY_ADDRESS || DIDS.length === 0) throw new Error("RPC_URL, REGISTRY_ADDRESS, DIDS required");
const now = () => performance.now();
const median = xs => { const s = [...xs].sort((a, b) => a - b); const m = s.length >> 1; return +(s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2).toFixed(2); };

function original(did) {
  return new Promise((ok, ko) => {
    const t = now();
    const c = spawn(process.execPath, [join(HERE, "resolve-did-json.mjs")], { env: { PATH: process.env.PATH, RPC_URL, REGISTRY_ADDRESS, CHAIN_ID: String(CHAIN_ID), DID: did } });
    let out = ""; c.stdout.on("data", d => { out += d; });
    c.on("exit", code => code === 0 ? ok({ ms: now() - t, doc: out.trim() }) : ko(Error("original failed")));
  });
}
const token = randomBytes(24).toString("hex");
const socket = join(mkdtempSync(join(tmpdir(), "didbench-")), "s.sock");
function service(did) {
  return new Promise((ok, ko) => {
    const t = now(); const s = createConnection({ path: socket, allowHalfOpen: true }); const chunks = [];
    s.on("connect", () => s.end(JSON.stringify({ token, did })));
    s.on("data", d => chunks.push(d)); s.on("error", ko);
    s.on("end", () => { const r = JSON.parse(Buffer.concat(chunks).toString()); r.ok ? ok({ ms: now() - t, doc: JSON.stringify(r.document) }) : ko(Error(r.error)); });
  });
}
const provider = new JsonRpcProvider(RPC_URL, CHAIN_ID, { staticNetwork: Network.from(CHAIN_ID), cacheTimeout: -1, batchMaxCount: 1 });
const resolver = new Resolver(getResolver({ networks: [{ name: "local", chainId: CHAIN_ID, provider, registry: REGISTRY_ADDRESS }], cache: null }), { cache: false });
async function inproc(did) {
  const t = now();
  if (Number(await provider.send("eth_chainId", [])) !== CHAIN_ID) throw Error("chain");
  const r = await resolver.resolve(did);
  return { ms: now() - t, doc: JSON.stringify(r.didDocument) };
}

const t0 = now();
const child = spawn(process.execPath, [join(HERE, "resolver-service.mjs")], { env: { PATH: process.env.PATH, RPC_URL, REGISTRY_ADDRESS, CHAIN_ID: String(CHAIN_ID), DID_RESOLVER_SOCKET: socket, DID_RESOLVER_TOKEN: token }, stdio: ["ignore", "pipe", "inherit"] });
await new Promise(ok => { let o = ""; child.stdout.on("data", d => { o += d; if (o.includes("DID_RESOLVER_READY")) ok(); }); });
const ready = now() - t0;
const first = await service(DIDS[0]);
await inproc(DIDS[0]); // warm the in-process resolver once (JIT, connection)

const samples = { original: [], service: [], inproc: [] }; let mismatches = 0;
for (let i = 0; i < REPS; i++) for (const did of DIDS) {
  const a = await original(did), b = await service(did), c = await inproc(did);
  if (a.doc !== b.doc || b.doc !== c.doc) mismatches++;
  samples.original.push(+a.ms.toFixed(2)); samples.service.push(+b.ms.toFixed(2)); samples.inproc.push(+c.ms.toFixed(2));
}
const ipc = samples.service.map((s, i) => s - samples.inproc[i]);
process.stdout.write(JSON.stringify({
  reps: REPS, dids: DIDS.length, mismatches,
  service_cold_ready_ms: +ready.toFixed(2), service_first_request_ms: +first.ms.toFixed(2),
  median_ms: { original: median(samples.original), service: median(samples.service), inproc: median(samples.inproc), ipc_overhead: median(ipc) },
  samples
}) + "\n");
child.kill("SIGTERM"); provider.destroy();
