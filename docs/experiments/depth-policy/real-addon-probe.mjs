// Real-addon depth probe, run inside the dpdepth app container while a session
// waits for review (its preliminary Root is active in the Orchestrator wallet).
// One real depth-0 VP; only the trusted depth policy varies between checks.
import {createRequire} from "node:module";
import {readEnvFile} from "/app/poc/engineer-console/src/env.mjs";
import {nativeEnvironment, walletSocketPath} from "/app/poc/engineer-console/src/trusted-core.mjs";

const [credentialId, permissionJson] = process.argv.slice(2);
const permission = JSON.parse(permissionJson);
const local = readEnvFile("/config/local.env"), trust = readEnvFile("/config/trust.env");
Object.assign(process.env, nativeEnvironment({local, trust, anvilUrl: "http://anvil:8545", chainId: 31337}));

const {invokeNativeCrypto} = await import("/app/poc/packages/agent-runtime/src/native-crypto-ipc.ts");
const {DirectCoreRustVerifier} = await import("/app/poc/apps/gateway/src/direct-core-verifier.ts");
const {trustedCoreRustIdentitiesFromEnvironment} = await import("/app/poc/apps/gateway/src/direct-core-loader.ts");
const native = createRequire(import.meta.url)("/app/poc/apps/gateway/src/native/delemas-core.node");
native.assert_verification_ready();

const audience = "urn:thesis:depth-policy-probe", challenge = "depth-probe-" + Date.now();
const vp = await invokeNativeCrypto({socketPath: walletSocketPath("ORCHESTRATOR"),
  token: local.ADAPTER_CALLER_ORCHESTRATOR, timeoutMs: 60000}, "create_presentation",
  {credential_id: credentialId, disclosed_permissions: [permission], audience, challenge});
const signedVp = vp.signed_vp;

const ids = trustedCoreRustIdentitiesFromEnvironment();
const orch = ids.orchestrator;
const specialists = Object.entries(ids).filter(([r]) => r !== "orchestrator").map(([, d]) => d);
const ctx = JSON.stringify({presenter_id: orch, audience, challenge, required_permission: permission});
const poc = new DirectCoreRustVerifier(native, ids).depthPolicy;
const exact = (o, s) => Object.fromEntries([[orch, o], ...specialists.map(d => [d, s])]);
const raw = async policy => {
  try { const r = JSON.parse(await native.verify_verifiable_presentation_with_depth_policy(ctx, signedVp, policy));
        return `ACCEPT depth=${r.hierarchy_depth}`; }
  catch (e) { return `REJECT (${e.message})`; }
};
const results = [];
const record = async (label, expected, fn) => {
  const outcome = await fn();
  results.push({label, expected, outcome, ok: outcome.startsWith(expected)});
};
await record("PoC policy derived from the roster (Gateway JSON)", "ACCEPT", () => raw(JSON.stringify(poc)));
await record("max_depth 0, no role entries", "ACCEPT", () => raw(JSON.stringify({max_depth: 0})));
await record("Orchestrator configured at exact depth 1 (role mismatch, within max 1)", "REJECT",
  () => raw(JSON.stringify({max_depth: 1, exact_depth_by_presenter: exact(1, 1), deny_unlisted_presenters: true})));
await record("Orchestrator not listed, unlisted presenters denied", "REJECT",
  () => raw(JSON.stringify({max_depth: 1, exact_depth_by_presenter: Object.fromEntries(specialists.map(d => [d, 1])), deny_unlisted_presenters: true})));
await record("Empty policy {} (unbounded)", "REJECT", () => raw("{}"));
await record("Malformed policy", "REJECT", () => raw("{\"max_depth\":1,\"disabled\":true}"));
await record("Missing policy (empty string)", "REJECT", () => raw(""));
// Gateway class: a roster mapping the Orchestrator's DID to the backend role.
const swapped = {...ids, orchestrator: ids.backend, backend: orch};
await record("DirectCoreRustVerifier, roster maps this DID to a depth-1 role", "REJECT", async () => {
  try { const r = await new DirectCoreRustVerifier(native, swapped).verify({presenter: "backend", audience, challenge,
          required_permission: permission, signed_vp: signedVp}); return `ACCEPT depth=${r.hierarchy_depth}`; }
  catch (e) { return `REJECT (${e.constructor.name})`; }
});
await record("DirectCoreRustVerifier, correct roster, presenter orchestrator", "ACCEPT", async () => {
  const r = await new DirectCoreRustVerifier(native, ids).verifyMultiple({presenter: "orchestrator", audience, challenge,
    required_permissions: [permission], signed_vp: signedVp}); return `ACCEPT depth=${r.hierarchy_depth}`;
});
console.log(JSON.stringify({credential_id: credentialId, permission, roster_roles: Object.keys(ids),
  poc_policy_presenters: Object.keys(poc.exact_depth_by_presenter).length, results}, null, 1));
process.exit(results.every(r => r.ok) ? 0 : 1);
