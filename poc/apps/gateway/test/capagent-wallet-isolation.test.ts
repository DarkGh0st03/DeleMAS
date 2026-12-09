// Wallet isolation for the CapAgent backend: real wallet processes, the same
// owner-private wire as the Rust wallets (token per role, 0600 socket).
import {test} from "node:test";
import assert from "node:assert/strict";
import {existsSync, mkdtempSync, statSync} from "node:fs";
import {join, resolve} from "node:path";
import {tmpdir} from "node:os";
import {spawn, type ChildProcess} from "node:child_process";
import {
  CapAgentProvider, createCapAgentEngineerPort, loadCapAgentBinding, NATIVE_ADDON
} from "../../../packages/capagent-mechanism/src/mechanism.mjs";
import {invokeNativeCryptoWire} from "../../../mcp-shared/src/native-rust-transport.mjs";

const skip = existsSync(NATIVE_ADDON) ? false : "CapAgent binding not built";
const WALLET = resolve(import.meta.dirname, "../../../engineer-console/src/capagent-role-wallet.mjs");
const ids = {engineer: "did:example:engineer", orchestrator: "did:example:orchestrator",
  backend: "did:example:backend", test: "did:example:test"};
const status = {type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "1", statusListCredential: "x"};
const perm = {resource: "gitea://gitea.local/o/r/branches/main/files/a.ts", operation: "read_file"};

function startWallet(dir: string, role: string, token: string): Promise<{socket: string; child: ChildProcess}> {
  const socket = join(dir, `w-${role}.sock`);
  const env: Record<string, string> = {PATH: process.env.PATH ?? "", ADAPTER_SIGNING_ROLE: role,
    DELEMAS_WALLET_SOCKET: socket, [`ADAPTER_CALLER_${role.toUpperCase()}`]: token};
  for (const [r, did] of Object.entries(ids)) env[`ADAPTER_ID_${r.toUpperCase()}`] = did;
  const child = spawn(process.execPath, [WALLET], {env, stdio: ["ignore", "pipe", "pipe"]});
  return new Promise((ok, ko) => {
    let out = "";
    child.stdout!.on("data", d => { out += d; if (out.includes("WALLET_READY")) ok({socket, child}); });
    child.stderr!.on("data", d => { out += d; });
    child.on("exit", c => ko(Error("wallet exited " + c + ": " + out)));
  });
}
const call = (socketPath: string, token: string, op: string, body: unknown) =>
  invokeNativeCryptoWire({socketPath, token, timeoutMs: 5000}, op, body);

test("wallet processes are isolated by role token and holder", {skip}, async () => {
  const dir = mkdtempSync(join(tmpdir(), "cw-"));
  const o = await startWallet(dir, "orchestrator", "tok-orch-0123456789");
  const b = await startWallet(dir, "backend", "tok-back-0123456789");
  try {
    assert.equal(statSync(o.socket).mode & 0o777, 0o600);
    const binding = loadCapAgentBinding();
    const engineer = createCapAgentEngineerPort({binding, provider: new CapAgentProvider(binding), identities: ids});
    const root = await engineer.issueScopedOrchestratorRoot({credential_id: "root-w", valid_from: new Date().toISOString(),
      validity_seconds: 600, credential_status: status, permissions: [perm]});
    // Wrong token, and another role's token, are denied.
    await assert.rejects(call(o.socket, "wrong-token", "store_credential", {credential: root}));
    await assert.rejects(call(o.socket, "tok-back-0123456789", "store_credential", {credential: root}));
    // A Root delegated to the Orchestrator cannot be stored in the backend wallet.
    await assert.rejects(call(b.socket, "tok-back-0123456789", "store_credential", {credential: root}));
    assert.deepEqual(await call(o.socket, "tok-orch-0123456789", "store_credential", {credential: root}), {credential_id: "root-w"});
    const childReq = {parent_credential_id: "root-w", credential_id: "child-w", delegatee: "backend",
      valid_from: new Date().toISOString(), validity_seconds: 300, credential_status: status, permissions: [perm]};
    // Only the Orchestrator issues Children; the backend wallet has no Root anyway.
    await assert.rejects(call(b.socket, "tok-back-0123456789", "issue_child", childReq));
    const child = await call(o.socket, "tok-orch-0123456789", "issue_child", childReq) as {id: string; credentialSubject: {sub: string}};
    assert.equal(child.credentialSubject.sub, ids.backend);
    const pres = {credential_id: "child-w", disclosed_permissions: [perm], audience: "gw", challenge: "c"};
    // The Orchestrator wallet cannot present the backend's Child, the backend can.
    await assert.rejects(call(o.socket, "tok-orch-0123456789", "create_presentation", {...pres, credential: child}));
    const ok = await call(b.socket, "tok-back-0123456789", "create_presentation", {...pres, credential: child}) as {signed_vp: string};
    assert.match(ok.signed_vp, /"mechanism":"capagent"/u);
    // The backend wallet never stores the Child: without the data it has nothing to present.
    await assert.rejects(call(b.socket, "tok-back-0123456789", "create_presentation", pres));
    // Unknown operations are denied by the transport and by the wallet.
    await assert.rejects(call(o.socket, "tok-orch-0123456789", "issue_root", {}));
  } finally {
    o.child.kill("SIGTERM"); b.child.kill("SIGTERM");
  }
});
