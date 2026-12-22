// Closed verifier set: exactly two concrete classes, each pinned per Gateway
// instance to its configured mechanism; no process-wide selection.
import {test} from "node:test";
import assert from "node:assert/strict";
import {
  isTrustedNativeVerifier, mechanismOfVerifier, verifierMatchesMode, verifierModeOf,
  createMechanismVerifier, registerCapAgentVerifierFactory, capAgentVerifierAvailable
} from "../src/trusted-verifier-registry.ts";
import {CapAgentVerifier} from "../src/capagent-verifier.ts";
import {DirectCoreRustVerifier} from "../src/direct-core-verifier.ts";
import {GatewayRuntime} from "../src/runtime.ts";

const ids = {engineer: "did:example:e", orchestrator: "did:example:o"};
const newCapAgent = () => new CapAgentVerifier(
  {verify: () => ({status: 0, library_status: 0, leaf_expired: false, root_mismatch: false, depth: 2}),
   inspect: () => ({expires_at: [0], depth: 2})},
  {rootFor: () => undefined}, ids);
const capagent = newCapAgent();
const nativeLike = Object.create(DirectCoreRustVerifier.prototype);
const duck = {verify: async () => ({}), verifyMultiple: async () => ({}), allowsGiteaScopeCoverage: true};
const subclass = new (class extends CapAgentVerifier {})(
  {verify: () => ({status: 0, library_status: 0, leaf_expired: false, root_mismatch: false, depth: 2}),
   inspect: () => ({expires_at: [0], depth: 2})}, {rootFor: () => undefined}, ids);

test("only the two concrete verifiers are trusted; each maps to exactly one mechanism", () => {
  assert.equal(mechanismOfVerifier(nativeLike), "delemas");
  assert.equal(mechanismOfVerifier(capagent), "capagent");
  assert.equal(mechanismOfVerifier(duck), undefined);
  assert.equal(isTrustedNativeVerifier(duck), false);
  assert.equal(isTrustedNativeVerifier(undefined), false);
  // A subclass is still the concrete class for instanceof; it cannot be built
  // without the binding and provider of the trusted owner (constructor checks).
  assert.equal(mechanismOfVerifier(subclass), "capagent");
  assert.equal(verifierModeOf("delemas"), "core-rust");
  assert.equal(verifierModeOf("capagent"), "capagent");
  assert.throws(() => verifierModeOf("vc" as never), /Unknown delegation mechanism/u);
});

test("a verifier matches only the mode of its own mechanism", () => {
  assert.equal(verifierMatchesMode(nativeLike, "core-rust"), true);
  assert.equal(verifierMatchesMode(nativeLike, "capagent"), false);
  assert.equal(verifierMatchesMode(capagent, "capagent"), true);
  assert.equal(verifierMatchesMode(capagent, "core-rust"), false);
  assert.equal(verifierMatchesMode(duck, "core-rust"), false);
});

test("the Gateway runtime refuses a verifier of the other mechanism", () => {
  const base = {bind_host: "127.0.0.1", bind_port: 0,
    prepare: {audience: "a", request_ttl_ms: 1000, repository: {authority: "gitea.local", owner: "o", repository: "r"}},
    opa_url: "http://127.0.0.1:1", opa_timeout_ms: 100, provider_mode: "gitea",
    gitea_base_url: "http://127.0.0.1:1", gitea_gateway_token: "token-token", gitea_timeout_ms: 100};
  assert.throws(() => new GatewayRuntime({...base, verifier_mode: "core-rust"} as never, {verifier: capagent} as never),
    /does not match its configured delegation mechanism/u);
  assert.throws(() => new GatewayRuntime({...base, verifier_mode: "capagent"} as never, {verifier: nativeLike} as never),
    /requires the CapAgent verifier/u);
  assert.throws(() => new GatewayRuntime({...base, verifier_mode: "capagent"} as never, {verifier: duck} as never),
    /requires the CapAgent verifier/u);
  assert.throws(() => new GatewayRuntime({...base, verifier_mode: "both"} as never, {verifier: capagent} as never),
    /Unknown Gateway verifier mode/u);
  // Accepted: each mechanism with its own verifier.
  new GatewayRuntime({...base, verifier_mode: "capagent"} as never, {verifier: capagent} as never);
});

test("mechanism verifiers are built per instance; CapAgent only when provisioned, once", () => {
  let loads = 0;
  const loadNative = () => { loads++; return nativeLike; };
  assert.equal(createMechanismVerifier("delemas", loadNative), nativeLike);
  assert.equal(loads, 1);
  assert.equal(capAgentVerifierAvailable(), false);
  assert.throws(() => createMechanismVerifier("capagent", loadNative), /not provisioned/u);
  assert.equal(loads, 1, "no fallback to the DeleMAS verifier");
  registerCapAgentVerifierFactory(newCapAgent);
  assert.throws(() => registerCapAgentVerifierFactory(newCapAgent), /registration denied/u);
  const a = createMechanismVerifier("capagent", loadNative), b = createMechanismVerifier("capagent", loadNative);
  assert.ok(a instanceof CapAgentVerifier && b instanceof CapAgentVerifier && a !== b);
  assert.equal(loads, 1);
  // DeleMAS sessions are unaffected by the CapAgent registration.
  assert.equal(createMechanismVerifier("delemas", loadNative), nativeLike);
  assert.throws(() => createMechanismVerifier("other" as never, loadNative), /Unknown delegation mechanism/u);
});
