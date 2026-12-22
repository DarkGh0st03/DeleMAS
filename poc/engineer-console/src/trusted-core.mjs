/**
 * Trusted native Rust components hosted by the console process (stage 1):
 *  - the Engineer CryptoRuntime (issues/revokes Roots, Child/VP socket),
 *    which on start enrols every role identity on the local chain;
 *  - the independent public-only Gateway verifier.
 *
 * Configuration comes only from the private /config volume. It is copied
 * into this process' environment because the native addons read their
 * configuration from the environment; nothing is passed to any agent.
 */
import {mkdirSync, rmSync, existsSync, chmodSync} from "node:fs";
import {spawn} from "node:child_process";
import {dirname, join, resolve} from "node:path";
import {fileURLToPath} from "node:url";
import {readEnvFile} from "./env.mjs";
import {emitTiming, monotonicMs, elapsedMs, jsonBytes} from "../../mcp-shared/src/experiment-timing.mjs";
import {randomBytes} from "node:crypto";
import {SPECIALIST_ROLES, roleEnvKey} from "../../packages/plan-contracts/src/agent-roles.mjs";
import {walletSocketEnvKey} from "../../packages/plan-contracts/src/delegation-mechanisms.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const ROLES = ["ENGINEER", "ORCHESTRATOR", ...SPECIALIST_ROLES.map(roleEnvKey)];
export const OWNER_DIR = "/tmp/delemas-owner";
export const PUBLIC_ARTIFACT_DIR = "/tmp/delemas-public";

const need = (source, key) => {
  const value = source[key];
  if (typeof value !== "string" || !value) throw Error("Configuration missing: " + key);
  return value;
};

/**
 * DID resolution mode, chosen once at boot by the owner:
 *   "persistent" (default since 14/12/2026) one resolver service process,
 *                reached over an owner-private, token-authenticated socket by
 *                the Gateway verifier, the Engineer core and every wallet.
 *                Same libraries and chain; no caching of any resolution;
 *   "process"    one Node process per resolution (original; kept for
 *                reproducibility and sensitivity analysis).
 */
export const DID_RESOLVER_SOCKET = join(OWNER_DIR, "did-resolver.sock");
export function didResolverMode(env = process.env) {
  const mode = env.DELEMAS_DID_RESOLVER ?? "persistent";
  if (mode !== "process" && mode !== "persistent") throw Error("Unknown DELEMAS_DID_RESOLVER: " + mode);
  return mode;
}
/** Resolver-service variables for the native runtimes (empty in process mode). */
export function didResolverEnvironment(token) {
  if (!token) return {};
  return {
    CORE_RUST_DID_RESOLVER_SOCKET: DID_RESOLVER_SOCKET, CORE_RUST_DID_RESOLVER_TOKEN: token,
    ADAPTER_DID_RESOLVER_SOCKET: DID_RESOLVER_SOCKET, ADAPTER_DID_RESOLVER_TOKEN: token
  };
}

/** Roles that have their own MCP-wallet process (one signing key each). */
export const WALLET_ROLES = ["ORCHESTRATOR", ...SPECIALIST_ROLES.map(roleEnvKey)];
export const walletSocketPath = role => join(OWNER_DIR, `wallet-${role.toLowerCase()}.sock`);
/** CapAgent wallets: separate owner-private sockets, never shared with DeleMAS. */
export const capagentWalletSocketPath = role => join(OWNER_DIR, `capagent-wallet-${role.toLowerCase()}.sock`);

/** Public, non-secret configuration shared by the Engineer core and wallets. */
function publicEnvironment({local, trust, anvilUrl, chainId}) {
  const env = {
    DELEMAS_GATEWAY_ARCHITECTURE: "authority-only",
    APPROVED_RUNNER_NATIVE_MCP: "1",
    ADAPTER_TRUST_PROFILE: "evm",
    RPC_URL: anvilUrl,
    CHAIN_ID: String(chainId),
    DID_REGISTRY_ADDRESS: need(trust, "DID_REGISTRY_ADDRESS"),
    ENTERPRISE_TRUST_REGISTRY_ADDRESS: need(trust, "ENTERPRISE_TRUST_REGISTRY_ADDRESS"),
    ISSUER_REGISTRY_ADDRESS: need(trust, "ISSUER_REGISTRY_ADDRESS"),
    ADAPTER_ID_GATEWAY: "urn:thesis:service:gateway",
    ADAPTER_DID_RESOLVER_SCRIPT: join(ROOT, "blockchain/did-client/resolve-did-json.mjs"),
    ADAPTER_DID_PUBLISHER_SCRIPT: join(ROOT, "blockchain/did-client/publish-ed25519.mjs"),
    ADAPTER_PUBLIC_ARTIFACT_DIR: PUBLIC_ARTIFACT_DIR
  };
  // Every role's DID is public: each runtime knows the others by DID only.
  for (const role of ROLES) env[`ADAPTER_ID_${role}`] = need(local, `ROLE_DID_${role}`);
  // Optional EVM receipt polling interval (ms), validated fail-closed by the
  // Rust adapter. Unset: the client library default. Opt-in diagnostic timing.
  if (process.env.DELEMAS_EVM_RECEIPT_POLL_MS)
    env.ADAPTER_EVM_RECEIPT_POLL_MS = process.env.DELEMAS_EVM_RECEIPT_POLL_MS;
  if (process.env.DELEMAS_AUTH_TIMING === "1") env.DELEMAS_AUTH_TIMING = "1";
  return env;
}

/**
 * Registry connection of the Gateway's native verifier, chosen once at boot:
 *   "reuse" (default) one Tokio runtime and RPC connection per verifier
 *           thread, reused across verifications with the chain id checked
 *           again every time; no chain data, key, document or Status List
 *           is kept (services/delemas-core-node);
 *   "per-verification" a new runtime and connection for every verification
 *           (original).
 */
/**
 * Membership verification of the Gateway's native verifier:
 * "randomized-batch" (default; see docs/RANDOMIZED_BATCH_VERIFICATION.md) or
 * "individual" (one pairing check per witness). Unknown values fail closed.
 */
export function membershipVerification(env = process.env) {
  const mode = env.DELEMAS_MEMBERSHIP_VERIFICATION ?? "randomized-batch";
  if (mode !== "individual" && mode !== "randomized-batch") throw Error("Unknown DELEMAS_MEMBERSHIP_VERIFICATION: " + mode);
  return mode;
}

export function verifierConnections(env = process.env) {
  const mode = env.DELEMAS_VERIFIER_CONNECTIONS ?? "reuse";
  if (mode !== "reuse" && mode !== "per-verification") throw Error("Unknown DELEMAS_VERIFIER_CONNECTIONS: " + mode);
  return mode;
}

/**
 * Environment of the Engineer core (pure function, testable). It signs ONLY
 * as the Engineer (Roots, revocation) and serves the Gateway's inspection;
 * it holds the platform governance key to admit every identity on-chain. It
 * never receives the Orchestrator's or the agents' keys or tokens.
 */
export function nativeEnvironment({local, trust, anvilUrl, chainId = 31337}) {
  const env = {
    ...publicEnvironment({local, trust, anvilUrl, chainId}),
    ADAPTER_SIGNING_ROLE: "engineer",
    ENGINEER_CORE_NATIVE_MODE: "1",
    ADAPTER_ENGINEER_NATIVE_SOCKET: join(OWNER_DIR, "engineer.sock"),
    GOVERNANCE_PRIVATE_KEY: need(local, "ANVIL_DEPLOYER_PRIVATE_KEY"),
    ADAPTER_EVM_PRIVATE_KEY_ENGINEER: need(local, "ROLE_EVM_PRIVATE_KEY_ENGINEER"),
    ADAPTER_CALLER_ENGINEER: need(local, "ADAPTER_CALLER_ENGINEER"),
    ADAPTER_CALLER_GATEWAY: need(local, "ADAPTER_CALLER_GATEWAY"),
    CORE_RUST_RPC_URL: anvilUrl,
    CORE_RUST_CHAIN_ID: String(chainId),
    CORE_RUST_DID_REGISTRY_ADDRESS: need(trust, "DID_REGISTRY_ADDRESS"),
    CORE_RUST_ENTERPRISE_REGISTRY_ADDRESS: need(trust, "ENTERPRISE_TRUST_REGISTRY_ADDRESS"),
    CORE_RUST_ISSUER_REGISTRY_ADDRESS: need(trust, "ISSUER_REGISTRY_ADDRESS"),
    CORE_RUST_DID_RESOLVER_SCRIPT: join(ROOT, "blockchain/did-client/resolve-did-json.mjs"),
    CORE_RUST_PUBLIC_ARTIFACT_DIR: PUBLIC_ARTIFACT_DIR,
    CORE_RUST_REGISTRY_READER: verifierConnections(),
    CORE_RUST_MEMBERSHIP_VERIFICATION: membershipVerification()
  };
  // Where the Orchestrator and each agent find THEIR wallet, per mechanism.
  for (const role of WALLET_ROLES) {
    env[walletSocketEnvKey(role.toLowerCase(), "delemas")] = walletSocketPath(role);
    env[walletSocketEnvKey(role.toLowerCase(), "capagent")] = capagentWalletSocketPath(role);
  }
  return env;
}

/**
 * Environment of ONE role's wallet process (pure function, testable): its
 * own EVM account key and caller token, public data, nothing else. No
 * governance key, no Engineer key, no other role's key or token.
 */
export function walletEnvironment({local, trust, anvilUrl, chainId = 31337, role, didResolverToken}) {
  if (!WALLET_ROLES.includes(role)) throw Error("Invalid wallet role: " + role);
  return {
    ...publicEnvironment({local, trust, anvilUrl, chainId}),
    ...didResolverEnvironment(didResolverToken),
    ADAPTER_SIGNING_ROLE: role.toLowerCase(),
    DELEMAS_WALLET_SOCKET: walletSocketPath(role),
    [`ADAPTER_EVM_PRIVATE_KEY_${role}`]: need(local, `ROLE_EVM_PRIVATE_KEY_${role}`),
    [`ADAPTER_CALLER_${role}`]: need(local, `ADAPTER_CALLER_${role}`),
    PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin"
  };
}

/**
 * Environment of ONE role's CapAgent wallet process (pure function, testable):
 * its caller token, the public role identifiers (used by CapAgent as opaque
 * names) and its socket. No EVM key, no DID material, no governance key, no
 * other role's token: CapAgent does not need them.
 */
export function capagentWalletEnvironment({local, role, requestGranularity = "grouped"}) {
  if (!WALLET_ROLES.includes(role)) throw Error("Invalid wallet role: " + role);
  const env = {
    ADAPTER_SIGNING_ROLE: role.toLowerCase(),
    CAPAGENT_REQUEST_GRANULARITY: requestGranularity,
    DELEMAS_WALLET_SOCKET: capagentWalletSocketPath(role),
    [`ADAPTER_CALLER_${role}`]: need(local, `ADAPTER_CALLER_${role}`),
    PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin"
  };
  for (const r of ROLES) env[`ADAPTER_ID_${r}`] = need(local, `ROLE_DID_${r}`);
  return env;
}

/**
 * Start both native components once. Never throws: returns a status per
 * component so the console can show what failed and why.
 */
export async function startTrustedCore(config) {
  const status = {
    engineer: {ok: false, detail: "not started"},
    verifier: {ok: false, detail: "not started"},
    credentials: undefined, verifierInstance: undefined
  };
  let env, local, trust;
  try {
    local = readEnvFile(join(config.configDir, "local.env"));
    trust = readEnvFile(join(config.configDir, "trust.env"));
    env = nativeEnvironment({local, trust, anvilUrl: config.anvilUrl, chainId: config.chainId});
  } catch (error) {
    status.engineer.detail = status.verifier.detail = error.message;
    return status;
  }
  Object.assign(process.env, env);
  // Owner-private socket directory; a stale socket from a previous run of
  // this container would make the native core refuse to start.
  mkdirSync(OWNER_DIR, {recursive: true, mode: 0o700});
  chmodSync(OWNER_DIR, 0o700);
  if (existsSync(env.ADAPTER_ENGINEER_NATIVE_SOCKET)) rmSync(env.ADAPTER_ENGINEER_NATIVE_SOCKET);
  mkdirSync(PUBLIC_ARTIFACT_DIR, {recursive: true, mode: 0o755});

  // DID resolution mode, chosen once at boot by the owner.
  let didResolverToken;
  try {
    if (didResolverMode() === "persistent") {
      didResolverToken = randomBytes(32).toString("hex");
      await startDidResolverService({trust, config, token: didResolverToken});
      Object.assign(process.env, didResolverEnvironment(didResolverToken));
      status.didResolver = "persistent";
    } else status.didResolver = "process";
  } catch (error) {
    status.engineer = {ok: false, detail: "DID resolver service failed: " + (error?.message ?? error)};
    return status;
  }
  try {
    const {createTrustedEngineerCredentialPort} = await import(
      "../../packages/orchestrator-runtime/src/trusted-engineer-crypto-port.ts");
    const engineerPort = createTrustedEngineerCredentialPort({
      bearerToken: env.ADAPTER_CALLER_ENGINEER, timeoutMs: 60000});
    // One MCP-wallet process per role, each with ONLY its own key. Started
    // after the Engineer core, which admitted every identity on-chain.
    await startRoleWallets({local, trust, config, didResolverToken});
    status.credentials = deliverRootsToOrchestratorWallet(engineerPort,
      {socketPath: env.DELEMAS_WALLET_SOCKET_ORCHESTRATOR,
       token: need(local, "ADAPTER_CALLER_ORCHESTRATOR")}, "delemas");
    status.engineer = {ok: true,
      detail: `running; the Engineer and one wallet for each of the ${WALLET_ROLES.length} roles are registered on the blockchain`};
  } catch (error) {
    status.engineer = {ok: false, detail: "start failed: " + (error?.message ?? error) +
      ". If Anvil was not restarted together with the app, use: docker compose down && docker compose up -d"};
    return status;
  }
  try {
    const {loadDirectCoreRustVerifier} = await import("../../apps/gateway/src/direct-core-loader.ts");
    status.verifierInstance = loadDirectCoreRustVerifier({allowGiteaScopeCoverage: true});
    status.verifier = {ok: true, detail: "ready (chain, registries and public artifacts verified)"};
  } catch (error) {
    status.verifier = {ok: false, detail: "not ready: " + (error?.message ?? error)};
  }
  // CapAgent, the second selectable mechanism: started next to DeleMAS, with
  // its own provider, Engineer port, wallets and verifier factory. Its
  // failure never affects DeleMAS sessions.
  status.capagent = await startCapAgentMechanism({local, config});
  return status;
}

/**
 * CapAgent mechanism (comparison baseline): the provider that holds the
 * reference roots C0 lives in this trusted process next to the Gateway; the
 * Engineer derives Roots from them here; one CapAgent wallet per role serves
 * the same owner-private wire as the DeleMAS wallets on its OWN socket. No
 * Rust core, chain enrolment or DID resolution is used on this path. Never
 * throws: an unavailable binding only disables the CapAgent option.
 */
async function startCapAgentMechanism({local, config}) {
  const out = {ok: false, detail: "not started", credentials: undefined, revision: undefined, adaptation: undefined};
  try {
    const {CapAgentProvider, createCapAgentEngineerPort, loadCapAgentBinding, NATIVE_ADDON} =
      await import("../../packages/capagent-mechanism/src/mechanism.mjs");
    const {parseRequestGranularity} = await import("../../packages/capagent-mechanism/src/encoding.mjs");
    // Trusted owner configuration (adapter request granularity); an unknown value
    // disables the CapAgent option instead of falling back to another variant.
    const requestGranularity = parseRequestGranularity(process.env.DELEMAS_CAPAGENT_REQUESTS);
    if (!existsSync(NATIVE_ADDON)) {
      out.detail = "unavailable: the CapAgent binding is not built in this installation";
      return out;
    }
    const binding = loadCapAgentBinding();
    const {CapAgentVerifier} = await import("../../apps/gateway/src/capagent-verifier.ts");
    const {registerCapAgentVerifierFactory} = await import("../../apps/gateway/src/trusted-verifier-registry.ts");
    const identities = Object.fromEntries(ROLES.map(r => [r.toLowerCase(), need(local, `ROLE_DID_${r}`)]));
    const provider = new CapAgentProvider(binding);
    const engineerPort = createCapAgentEngineerPort({binding, provider, identities});
    await startRoleWallets({config, script: "capagent-role-wallet.mjs",
      socketOf: capagentWalletSocketPath, environmentOf: role => capagentWalletEnvironment({local, role, requestGranularity})});
    out.credentials = deliverRootsToOrchestratorWallet(engineerPort,
      {socketPath: capagentWalletSocketPath("ORCHESTRATOR"), token: need(local, "ADAPTER_CALLER_ORCHESTRATOR")},
      "capagent");
    // Opt-in measurement (DELEMAS_AUTH_TIMING=1): one JSON line per verification.
    const timing = process.env.DELEMAS_AUTH_TIMING === "1"
      ? {record: sample => process.stderr.write(JSON.stringify({event: "capagent_verification_timing", ...sample}) + "\n")}
      : undefined;
    registerCapAgentVerifierFactory(() => new CapAgentVerifier(binding, provider, identities,
      {requestGranularity, ...(timing ? {timing} : {})}));
    out.revision = binding.capagentCommit;
    // Declared local adaptation of the library (dimensional limits only).
    out.adaptation = binding.capagentPatch;
    out.requestGranularity = requestGranularity;
    out.ok = true;
    out.detail = `ready (CapAgent ${binding.capagentCommit.slice(0, 7)}, original library with the ` +
      `patches ${binding.capagentPatch.replace(/ sha256:[0-9a-f]+/gu, "")}; ` +
      `one wallet for each of the ${WALLET_ROLES.length} roles; ${requestGranularity} requests)`;
  } catch (error) {
    out.ok = false; out.credentials = undefined;
    out.detail = "not ready: " + (error?.message ?? error);
  }
  return out;
}

/**
 * Persistent DID resolver service, supervised: if it exits, resolutions fail
 * closed (connection refused) until the respawned service is ready again.
 */
let didResolverChild;
async function startDidResolverService({trust, config, token}) {
  const script = join(ROOT, "blockchain/did-client/resolver-service.mjs");
  const env = {
    PATH: process.env.PATH ?? "/usr/local/bin:/usr/bin:/bin",
    RPC_URL: config.anvilUrl, CHAIN_ID: String(config.chainId ?? 31337),
    REGISTRY_ADDRESS: need(trust, "DID_REGISTRY_ADDRESS"),
    DID_RESOLVER_SOCKET: DID_RESOLVER_SOCKET, DID_RESOLVER_TOKEN: token
  };
  const spawnOnce = () => new Promise((resolveStart, rejectStart) => {
    const child = spawn(process.execPath, [script], {env, stdio: ["ignore", "pipe", "pipe"]});
    didResolverChild = child;
    let output = "", ready = false;
    const timer = setTimeout(() => rejectStart(Error("DID resolver service: start exceeded the time limit")), 60000);
    child.stdout.on("data", chunk => {
      output += chunk;
      if (!ready && output.includes("DID_RESOLVER_READY")) { ready = true; clearTimeout(timer); resolveStart(); }
    });
    child.stderr.on("data", chunk => { output += chunk; });
    child.on("exit", code => {
      clearTimeout(timer);
      if (!ready) return rejectStart(Error(`DID resolver service exited (code ${code}): ${output.trim().slice(-300)}`));
      if (shuttingDown) return;
      process.stderr.write(JSON.stringify({event: "did_resolver_exit", code}) + "\n");
      setTimeout(() => spawnOnce().then(
        () => process.stderr.write(JSON.stringify({event: "did_resolver_restarted"}) + "\n"),
        error => process.stderr.write(JSON.stringify({event: "did_resolver_restart_failed", error: String(error?.message ?? error)}) + "\n")), 500);
    });
  });
  await spawnOnce();
}
let shuttingDown = false;
process.on("exit", () => { shuttingDown = true; didResolverChild?.kill("SIGTERM"); });

const wallets = new Set();
process.on("exit", () => { for (const child of wallets) child.kill("SIGTERM"); });

/** Start the wallet process of every role (DeleMAS by default; CapAgent with
 * its own script, sockets and environment) and wait until each is serving. */
async function startRoleWallets({local, trust, config, didResolverToken,
  script: scriptName = "role-wallet.mjs", socketOf = walletSocketPath,
  environmentOf = role => walletEnvironment({local, trust, anvilUrl: config.anvilUrl,
    chainId: config.chainId, role, didResolverToken})}) {
  const script = join(dirname(fileURLToPath(import.meta.url)), scriptName);
  await Promise.all(WALLET_ROLES.map(role => new Promise((resolveStart, rejectStart) => {
    const socket = socketOf(role);
    if (existsSync(socket)) rmSync(socket);
    const child = spawn(process.execPath, [script], {
      env: environmentOf(role),
      stdio: ["ignore", "pipe", "pipe"]
    });
    wallets.add(child);
    let output = "";
    const timer = setTimeout(() => rejectStart(Error(`wallet ${role}: start exceeded the time limit`)), 150000);
    const done = (fn, value) => { clearTimeout(timer); fn(value); };
    child.stdout.on("data", chunk => {
      output += chunk;
      if (output.includes("WALLET_READY")) done(resolveStart);
    });
    child.stderr.on("data", chunk => {
      output += chunk;
      // Opt-in measurement only: forward the wallet's timing lines.
      if (process.env.DELEMAS_AUTH_TIMING === "1")
        for (const line of String(chunk).split("\n"))
          if (line.startsWith('{"event":"evm_tx_timing"') || line.startsWith('{"event":"credential_op_timing"'))
            process.stderr.write(line + "\n");
    });
    child.on("exit", code => done(rejectStart,
      Error(`wallet ${role} exited (code ${code}): ${output.trim().slice(-300)}`)));
  })));
}

/**
 * The Engineer hands every Root it issues to the Orchestrator, which keeps it
 * in ITS wallet: the Orchestrator then issues Child DCs and its VPs there,
 * with its own key. The wallet refuses a credential not delegated to it.
 */
function deliverRootsToOrchestratorWallet(engineerPort, wallet, mechanism) {
  // Measurement only (DELEMAS_EXPERIMENT_TIMING=1): Engineer Root issuance,
  // delivery to the Orchestrator wallet and revocation (same boundary for
  // both mechanisms; the record names the mechanism).
  const timed = (op, started, fields) => emitTiming("credential_lifecycle_timing",
    {mechanism, op, ms: elapsedMs(started), ...fields});
  return Object.freeze({
    async issueScopedOrchestratorRoot(request) {
      let started = monotonicMs(), issued, ok = false;
      const permissions = Array.isArray(request?.permissions) ? request.permissions.length : null;
      try { issued = await engineerPort.issueScopedOrchestratorRoot(request); ok = true; }
      finally { timed("issue_root", started, {ok, permissions, credential_bytes: ok ? jsonBytes(issued) : null}); }
      const {invokeNativeCrypto} = await import("../../packages/agent-runtime/src/native-crypto-ipc.ts");
      started = monotonicMs(); ok = false;
      let stored;
      try {
        stored = await invokeNativeCrypto({...wallet, timeoutMs: 60000},
          "store_credential", {credential: issued});
        ok = stored?.credential_id === issued?.id;
      } finally { timed("deliver_root", started, {ok}); }
      if (stored?.credential_id !== issued?.id)
        throw Error("The Root was not delivered to the Orchestrator wallet");
      return issued;
    },
    async revokeRoot(credentialId) {
      const started = monotonicMs();
      let ok = false;
      try { const out = await engineerPort.revokeRoot(credentialId); ok = true; return out; }
      finally { timed("revoke_root", started, {ok}); }
    }
  });
}
