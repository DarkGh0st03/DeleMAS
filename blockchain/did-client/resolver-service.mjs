/**
 * Persistent did:ethr resolver service (DeleMAS, DID-resolver optimization).
 *
 * Same resolution as resolve-did-json.mjs (did-resolver + ethr-did-resolver on
 * the same chain and registry), but loaded ONCE and serving many resolutions
 * over an owner-private Unix socket, instead of one Node process per
 * resolution. It removes process start, library loading and the ~230 ms the
 * one-shot script keeps the process alive after writing its result.
 *
 * Freshness is unchanged: every request resolves against the chain's LATEST
 * state. Nothing is cached between requests:
 *   - did-resolver: no result cache (default; checked at start);
 *   - ethr-did-resolver: its default block/log store is disabled (cache: null);
 *   - ethers: request de-duplication cache off (cacheTimeout -1), no batching;
 *   - the chain id is checked on EVERY request (eth_chainId), as the one-shot
 *     script does once per run.
 * Any error, timeout or malformed input yields an error response; the caller
 * (Rust) then fails closed. No stale value is ever returned.
 *
 * Environment (set by the trusted owner only):
 *   RPC_URL, REGISTRY_ADDRESS, CHAIN_ID     same as resolve-did-json.mjs
 *   DID_RESOLVER_SOCKET                     absolute socket path (created 0600)
 *   DID_RESOLVER_TOKEN                      bearer required on every request
 *   DID_RESOLVER_TIMEOUT_MS                 per-resolution limit (default 8000)
 * Wire: one request per connection, {"token","did"} -> {"ok":true,"document"}
 * or {"ok":false,"error"}; the client half-closes after writing.
 */
import { createServer } from "node:net";
import { chmodSync, existsSync, lstatSync, rmSync } from "node:fs";
import { timingSafeEqual } from "node:crypto";
import { Resolver } from "did-resolver";
import { getResolver } from "ethr-did-resolver";
import { JsonRpcProvider, Network } from "ethers";

const rpcUrl = process.env.RPC_URL;
const registry = process.env.REGISTRY_ADDRESS;
const chainId = Number(process.env.CHAIN_ID ?? "31337");
const socketPath = process.env.DID_RESOLVER_SOCKET;
const token = process.env.DID_RESOLVER_TOKEN ?? "";
const timeoutMs = Number(process.env.DID_RESOLVER_TIMEOUT_MS ?? "8000");
const MAX_REQUEST = 4096, MAX_DID = 512;

function die(message) { process.stderr.write(`DID_RESOLVER_FAILED: ${message}\n`); process.exit(1); }
if (!rpcUrl || !registry || !Number.isSafeInteger(chainId) || chainId <= 0) die("RPC_URL, REGISTRY_ADDRESS and CHAIN_ID are required");
if (!socketPath?.startsWith("/") || socketPath.length > 100) die("DID_RESOLVER_SOCKET must be an absolute short path");
if (token.length < 16) die("DID_RESOLVER_TOKEN is required");
if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 60000) die("invalid DID_RESOLVER_TIMEOUT_MS");

const provider = new JsonRpcProvider(rpcUrl, chainId, {
  staticNetwork: Network.from(chainId), // chain id checked explicitly per request below
  cacheTimeout: -1,                     // no request de-duplication cache
  batchMaxCount: 1                      // no batching stall
});
const resolver = new Resolver(getResolver({
  networks: [{ name: "local", chainId, provider, registry }],
  cache: null                           // no block/log store across requests
}), { cache: false });                  // no DID result cache

async function resolveFresh(did) {
  const remote = Number(await provider.send("eth_chainId", []));
  if (remote !== chainId) throw new Error(`chain id mismatch: expected ${chainId}, got ${remote}`);
  const result = await resolver.resolve(did);
  if (result.didResolutionMetadata?.error || !result.didDocument) {
    throw new Error(`DID resolution failed for ${did}: ${result.didResolutionMetadata?.error ?? "missing didDocument"}`);
  }
  return result.didDocument;
}

function withTimeout(promise) {
  let timer;
  return Promise.race([promise, new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error("resolution timeout")), timeoutMs);
  })]).finally(() => clearTimeout(timer));
}

function sameToken(candidate) {
  const a = Buffer.from(String(candidate ?? "")), b = Buffer.from(token);
  return a.length === b.length && timingSafeEqual(a, b);
}

// Never unlink something that is not a socket left by a previous run.
if (existsSync(socketPath)) {
  if (!lstatSync(socketPath).isSocket()) die("socket path exists and is not a socket");
  rmSync(socketPath);
}
const server = createServer({ allowHalfOpen: true }, socket => {
  const chunks = []; let size = 0;
  socket.setTimeout(timeoutMs + 2000, () => socket.destroy());
  socket.on("data", b => { size += b.length; if (size > MAX_REQUEST) socket.destroy(); else chunks.push(b); });
  socket.on("error", () => socket.destroy());
  socket.on("end", async () => {
    let answer;
    try {
      const req = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      if (!req || typeof req !== "object" || Object.keys(req).sort().join(",") !== "did,token" || !sameToken(req.token))
        throw new Error("denied");
      if (typeof req.did !== "string" || !req.did || req.did.length > MAX_DID) throw new Error("invalid DID");
      answer = { ok: true, document: await withTimeout(resolveFresh(req.did)) };
    } catch (error) {
      answer = { ok: false, error: String(error?.message ?? error).slice(0, 300) };
    }
    socket.end(JSON.stringify(answer));
  });
});
server.listen(socketPath, () => {
  chmodSync(socketPath, 0o600);
  process.stdout.write(`DID_RESOLVER_READY pid=${process.pid}\n`);
});
server.on("error", error => die(error.message));
for (const signal of ["SIGTERM", "SIGINT"]) process.on(signal, () => { server.close(); provider.destroy(); process.exit(0); });
