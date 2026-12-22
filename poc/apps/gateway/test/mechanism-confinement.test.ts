// Comparison platform: evidence of one delegation mechanism is never
// interpreted by the other mechanism's verifier, and the wallets of the two
// mechanisms are separate, with no fallback from one to the other.
import {test} from "node:test";
import assert from "node:assert/strict";
import {CapAgentVerifier} from "../src/capagent-verifier.ts";
import {VerificationRejectedError} from "../src/errors.ts";
import {roleWalletSocket} from "../../../packages/agent-runtime/src/native-crypto-ipc.ts";

const ids = {engineer: "did:example:e", orchestrator: "did:example:o", backend: "did:example:b"};
let bindingCalls = 0;
const binding = {
  verify: () => { bindingCalls++; return {status: 0, library_status: 0, leaf_expired: false, root_mismatch: false, depth: 3}; },
  inspect: () => ({uid: "u", request_expires_at: Math.floor(Date.now() / 1000) + 8, expires_at: [0], depth: 3})
};
const roots = {rootFor: () => "root"};
const required = {resource: "gitea://gitea.local/acme/app/branches/main/files/a.txt", operation: "read_file"};

test("a DeleMAS presentation (compact JWT VP) is rejected by the CapAgent verifier before the library", async () => {
  const verifier = new CapAgentVerifier(binding, roots, ids);
  const jwtVp = ["eyJhbGciOiJFZERTQSIsInR5cCI6InZwK2p3dCJ9", "eyJ2cCI6e319", "c2ln"].join(".");
  for (const signed_vp of [jwtVp, JSON.stringify({mechanism: "delemas", version: 1}),
    JSON.stringify({vp: {}}), JSON.stringify({mechanism: "capagent", version: 2,
      credential_id: "c", root_credential_id: "r", depth: 1, requests: ["x"]})]) {
    await assert.rejects(verifier.verify({presenter: "backend", audience: "a", challenge: "c",
      required_permission: required, signed_vp}), (error: unknown) =>
      error instanceof VerificationRejectedError && /Malformed CapAgent presentation/u.test(String(error)));
  }
  assert.equal(bindingCalls, 0, "nothing reached the CapAgent library");
});

test("wallet sockets are per mechanism; CapAgent has no fallback socket", () => {
  const saved = {...process.env};
  try {
    process.env.DELEMAS_WALLET_SOCKET_BACKEND = "/owner/wallet-backend.sock";
    process.env.DELEMAS_CAPAGENT_WALLET_SOCKET_BACKEND = "/owner/capagent-wallet-backend.sock";
    process.env.ADAPTER_ENGINEER_NATIVE_SOCKET = "/owner/engineer.sock";
    assert.equal(roleWalletSocket("backend"), "/owner/wallet-backend.sock");
    assert.equal(roleWalletSocket("backend", "delemas"), "/owner/wallet-backend.sock");
    assert.equal(roleWalletSocket("backend", "capagent"), "/owner/capagent-wallet-backend.sock");
    delete process.env.DELEMAS_CAPAGENT_WALLET_SOCKET_BACKEND;
    assert.equal(roleWalletSocket("backend", "capagent"), undefined, "never the DeleMAS wallet or Engineer socket");
    delete process.env.DELEMAS_WALLET_SOCKET_BACKEND;
    assert.equal(roleWalletSocket("backend", "delemas"), "/owner/engineer.sock", "historical DeleMAS fallback only");
    assert.equal(roleWalletSocket("backend", "other"), undefined);
    assert.equal(roleWalletSocket("Backend!", "delemas"), undefined);
  } finally {
    for (const key of Object.keys(process.env)) if (!(key in saved)) delete process.env[key];
    Object.assign(process.env, saved);
  }
});
