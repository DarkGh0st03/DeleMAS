/**
 * Wallet process of ONE role for CapAgent sessions (comparison platform).
 *
 * Same owner-private wire as the DeleMAS Rust wallets (Unix socket, mode 0600,
 * one bounded request per connection, {token, operation, body} -> {ok, result}),
 * so the Orchestrator, the agents and the Child issuer reach it unchanged
 * (COMMON INFRASTRUCTURE). The cryptographic operations are CapAgent's
 * (packages/capagent-mechanism). No EVM key, no DID publication and no DID
 * resolution: CapAgent does not need them.
 */
import {createServer} from "node:net";
import {chmodSync, existsSync, rmSync} from "node:fs";
import {CapAgentWallet, loadCapAgentBinding} from "../../packages/capagent-mechanism/src/mechanism.mjs";

const role = process.env.ADAPTER_SIGNING_ROLE;
const socketPath = process.env.DELEMAS_WALLET_SOCKET;
const token = process.env[`ADAPTER_CALLER_${(role ?? "").toUpperCase().replace(/-/gu, "_")}`];
const MAX_REQUEST = 128 * 1024, MAX_RESPONSE = 1024 * 1024;

function identities() {
  const out = {};
  for (const [k, v] of Object.entries(process.env))
    if (k.startsWith("ADAPTER_ID_") && k !== "ADAPTER_ID_GATEWAY") out[k.slice(11).toLowerCase().replace(/_/gu, "-")] = v;
  return out;
}

try {
  if (!role || !socketPath?.startsWith("/") || !token) throw Error("incomplete wallet configuration");
  const wallet = new CapAgentWallet({binding: loadCapAgentBinding(), role, identities: identities(),
    requestGranularity: process.env.CAPAGENT_REQUEST_GRANULARITY});
  if (existsSync(socketPath)) rmSync(socketPath);
  const server = createServer({allowHalfOpen: true}, socket => {
    const chunks = []; let size = 0;
    socket.setTimeout(10000, () => socket.destroy());
    socket.on("data", b => { size += b.length; if (size > MAX_REQUEST) socket.destroy(); else chunks.push(b); });
    socket.on("end", () => {
      let answer;
      try {
        const req = JSON.parse(Buffer.concat(chunks).toString("utf8"));
        if (!req || typeof req !== "object" || Object.keys(req).sort().join(",") !== "body,operation,token" ||
            req.token !== token) throw Error("denied");
        answer = {ok: true, result: wallet.dispatch(req.operation, req.body)};
      } catch {
        answer = {ok: false, error: "engineer_native_denied"}; // same opaque error as the Rust wallets
      }
      const data = JSON.stringify(answer);
      socket.end(Buffer.byteLength(data) <= MAX_RESPONSE ? data : JSON.stringify({ok: false, error: "engineer_native_denied"}));
    });
    socket.on("error", () => socket.destroy());
  });
  server.listen(socketPath, () => {
    chmodSync(socketPath, 0o600);
    process.stdout.write(`WALLET_READY ${role}\n`);
  });
} catch (error) {
  process.stderr.write(`WALLET_FAILED ${role}: ${error?.message ?? error}\n`);
  process.exit(1);
}
process.on("SIGTERM", () => process.exit(0));
