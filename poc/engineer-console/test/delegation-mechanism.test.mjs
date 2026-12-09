/**
 * Comparison platform: the delegation framework is chosen per session before
 * Planning, validated by the server, persisted with the session and never
 * changed; each mechanism has its own wallets, sockets and secrets.
 */
import test from "node:test";
import assert from "node:assert/strict";
import {mkdtempSync, readFileSync, rmSync} from "node:fs";
import {join} from "node:path";
import {tmpdir} from "node:os";
import {
  DELEGATION_MECHANISMS, DEFAULT_DELEGATION_MECHANISM, assertDelegationMechanism, walletSocketEnvKey
} from "../../packages/plan-contracts/src/delegation-mechanisms.mjs";

const ROLES = ["ENGINEER", "ORCHESTRATOR", "BACKEND", "FRONTEND", "DOCS", "DATA", "DEVOPS", "TEST"];
function fixture() {
  const local = {ANVIL_DEPLOYER_PRIVATE_KEY: "0x" + "a".repeat(64), ADAPTER_CALLER_GATEWAY: "g"};
  for (const role of ROLES) {
    local[`ROLE_EVM_PRIVATE_KEY_${role}`] = "0x" + role.length.toString(16).padStart(64, "0") + role;
    local[`ROLE_DID_${role}`] = "did:ethr:0x7a69:0x" + role.length.toString(16).padStart(40, "0");
    local[`ADAPTER_CALLER_${role}`] = "token-" + role;
  }
  const trust = {DID_REGISTRY_ADDRESS: "0x1", ENTERPRISE_TRUST_REGISTRY_ADDRESS: "0x2", ISSUER_REGISTRY_ADDRESS: "0x3"};
  return {local, trust};
}

test("two mechanisms, DeleMAS by default, exact validation", () => {
  assert.deepEqual([...DELEGATION_MECHANISMS], ["delemas", "capagent"]);
  assert.equal(DEFAULT_DELEGATION_MECHANISM, "delemas");
  for (const bad of ["vc", "CapAgent", "", undefined, null, 1, {}])
    assert.throws(() => assertDelegationMechanism(bad), /Unknown delegation mechanism/u);
  assert.equal(walletSocketEnvKey("backend", "delemas"), "DELEMAS_WALLET_SOCKET_BACKEND");
  assert.equal(walletSocketEnvKey("backend", "capagent"), "DELEMAS_CAPAGENT_WALLET_SOCKET_BACKEND");
  assert.throws(() => walletSocketEnvKey("backend", "both"), /Unknown delegation mechanism/u);
});

test("CapAgent wallets: own sockets and only the role's caller token (no EVM, DID or governance secrets)", async () => {
  const {nativeEnvironment, walletEnvironment, capagentWalletEnvironment, WALLET_ROLES} =
    await import("../src/trusted-core.mjs");
  const {local, trust} = fixture();
  const core = nativeEnvironment({local, trust, anvilUrl: "http://anvil:8545"});
  const secrets = Object.entries(local).filter(([key]) => key.startsWith("ROLE_EVM_PRIVATE_KEY_") ||
    key.startsWith("ADAPTER_CALLER_") || key === "ANVIL_DEPLOYER_PRIVATE_KEY");
  for (const role of WALLET_ROLES) {
    const env = capagentWalletEnvironment({local, role});
    const held = secrets.filter(([, value]) => Object.values(env).includes(value)).map(([key]) => key);
    assert.deepEqual(held, [`ADAPTER_CALLER_${role}`]);
    assert.equal(env.ADAPTER_SIGNING_ROLE, role.toLowerCase());
    // Published to the in-process agents per mechanism; never the same socket.
    assert.equal(env.DELEMAS_WALLET_SOCKET, core[walletSocketEnvKey(role.toLowerCase(), "capagent")]);
    const delemas = walletEnvironment({local, trust, anvilUrl: "http://anvil:8545", role});
    assert.equal(delemas.DELEMAS_WALLET_SOCKET, core[walletSocketEnvKey(role.toLowerCase(), "delemas")]);
    assert.notEqual(env.DELEMAS_WALLET_SOCKET, delemas.DELEMAS_WALLET_SOCKET);
    assert.ok(env.DELEMAS_WALLET_SOCKET.length <= 100);
  }
  assert.throws(() => capagentWalletEnvironment({local, role: "ENGINEER"}), /Invalid wallet role/u);
});

/** EngineerSessions with a fake trusted core; Planning then fails at the
 * fake Gitea, after the session (and its mechanism) has been persisted. */
async function sessions(core) {
  const {EngineerSessions} = await import("../src/sessions.mjs");
  const stateDir = mkdtempSync(join(tmpdir(), "mech-"));
  const gitea = {repositoryDetail: async () => { throw Error("offline test"); }};
  const s = new EngineerSessions({config: {stateDir, configDir: stateDir}, core, gitea, store: {}, opa: {}});
  return {s, stateDir};
}
const request = {id: "00000000-0000-4000-8000-000000000001", requirement: "Add a filter to the list view.",
  repository: {owner: "acme", name: "app"}, base_sha: "a".repeat(40)};
const ready = {engineer: {ok: true}, verifierInstance: {}, credentials: {}};

test("the server validates the framework and refuses CapAgent when it is not available", async () => {
  const {s, stateDir} = await sessions({...ready, capagent: {ok: false, detail: "binding not built"}});
  try {
    assert.throws(() => s.start({request, mode: "scripted", username: "u", userRecord: {},
      delegationMechanism: "vc"}), /Unknown delegation framework/u);
    assert.throws(() => s.start({request, mode: "scripted", username: "u", userRecord: {},
      delegationMechanism: "capagent"}), /CapAgent is not available.*binding not built/u);
  } finally { rmSync(stateDir, {recursive: true, force: true}); }
});

test("the framework is persisted as session metadata at creation: DeleMAS by default, CapAgent when chosen", async () => {
  const {s, stateDir} = await sessions({...ready, capagent: {ok: true, revision: "b335d83cfb7e5ad069062d13386f9fa710cd31d6",
    credentials: {}}});
  try {
    const plain = s.start({request, mode: "scripted", username: "u", userRecord: {}});
    assert.equal(plain.delegation_mechanism, "delemas");
    assert.equal(plain.delegation_mechanism_revision, undefined);
    const chosen = s.start({request, mode: "scripted", username: "u", userRecord: {}, delegationMechanism: "capagent"});
    assert.equal(chosen.delegation_mechanism, "capagent");
    assert.equal(chosen.delegation_mechanism_revision, "b335d83cfb7e5ad069062d13386f9fa710cd31d6");
    const stored = JSON.parse(readFileSync(join(stateDir, "sessions", chosen.id, "session.json"), "utf8"));
    assert.equal(stored.delegation_mechanism, "capagent");
    // Later reads keep it (no API changes it; Planning failed at the fake Gitea).
    await new Promise(resolve => setTimeout(resolve, 50));
    assert.equal(s.get(chosen.id).delegation_mechanism, "capagent");
    assert.equal(s.get(plain.id).delegation_mechanism, "delemas");
  } finally { rmSync(stateDir, {recursive: true, force: true}); }
});

test("sessions created before the selector existed read as DeleMAS sessions", async () => {
  const {mechanismOf} = await import("../src/sessions.mjs");
  assert.equal(mechanismOf({id: "s-000000000000"}), "delemas");
  assert.equal(mechanismOf({delegation_mechanism: "capagent"}), "capagent");
});
