// Cost breakdown of ONE did:ethr resolution as done by resolve-did-json.mjs,
// measured inside the resolving process (measurement tool, not used at runtime).
//   RPC_URL=... REGISTRY_ADDRESS=... CHAIN_ID=... DID=... node bench-resolution.mjs
// Prints one JSON line: import_ms, init_ms, resolve_ms, rpc_calls, rpc_ms,
// stringify_ms, bytes, process_uptime_at_start_ms.
const t0 = performance.now();
const startUptime = process.uptime() * 1000;
const { Resolver } = await import("did-resolver");
const { getResolver } = await import("ethr-did-resolver");
const { JsonRpcProvider } = await import("ethers");
const t1 = performance.now();
const rpcUrl = process.env.RPC_URL, registry = process.env.REGISTRY_ADDRESS;
const chainId = Number(process.env.CHAIN_ID ?? "31337"), did = process.env.DID;
// Same provider the original script gets from getResolver({rpcUrl}), plus a
// debug listener that only counts and times RPC round trips.
const provider = new JsonRpcProvider(rpcUrl, chainId);
let calls = 0, rpcMs = 0;
const pending = new Map();
provider.on("debug", e => {
  if (e.action === "sendRpcPayload") { calls += Array.isArray(e.payload) ? e.payload.length : 1; pending.set(e.payload, performance.now()); }
  if (e.action === "receiveRpcResult") { const s = pending.get(e.payload); if (s !== undefined) { rpcMs += performance.now() - s; pending.delete(e.payload); } }
});
const resolver = new Resolver(getResolver({ networks: [{ name: "local", chainId, provider, registry }] }));
const t2 = performance.now();
const result = await resolver.resolve(did);
const t3 = performance.now();
if (result.didResolutionMetadata?.error || !result.didDocument) throw new Error("resolution failed");
const out = JSON.stringify(result.didDocument);
const t4 = performance.now();
// Steady state: the SAME resolver resolves again (warm JIT, initialized provider).
const warm = [];
for (let i = 0; i < 5; i++) { const a = performance.now(); await resolver.resolve(did); warm.push(+(performance.now() - a).toFixed(2)); }
process.stdout.write(JSON.stringify({ warm_resolve_ms: warm,
  process_uptime_at_start_ms: +startUptime.toFixed(2), import_ms: +(t1 - t0).toFixed(2), init_ms: +(t2 - t1).toFixed(2),
  resolve_ms: +(t3 - t2).toFixed(2), rpc_calls: calls, rpc_ms: +rpcMs.toFixed(2), stringify_ms: +(t4 - t3).toFixed(3), bytes: out.length
}) + "\n");
provider.destroy();
