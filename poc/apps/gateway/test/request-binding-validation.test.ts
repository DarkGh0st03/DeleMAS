/**
 * Request binding and replay validation (docs/SECURITY_PROPERTY_VALIDATION.md).
 *
 * The holder signature covers holder, audience, challenge, disclosed
 * permissions and credential (Rust: delegation_verifier.rs rejects a wrong
 * challenge or audience). Everything else of a request is bound through
 * trusted Gateway state: the record stored at Prepare, keyed by request_id
 * and carrying the challenge. These tests check that the Gateway forwards the
 * record's own binding to the verifier, consumes it once, and cannot be
 * steered by the Execute body.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { VerificationRejectedError } from "../src/errors.ts";
import { executeAuthorization } from "../src/execute.ts";
import { InMemoryAuditSink, InMemoryRequestStore, prepareAuthorization } from "../src/prepare.ts";
import type {
  PolicyDecision, PolicyInput, PolicyPort, VerificationRequest, VerifiedDelegation, VerifierPort
} from "../src/types.ts";
import { MockExecutor } from "./fixtures/mock-executor.ts";

const NOW = 1_800_000_000_000;
const config = {
  audience: "cloud-access-gateway",
  request_ttl_ms: 120_000,
  repository: { authority: "gitea.local", owner: "thesis", repository: "sample-app" }
};

function prepare(store: InMemoryRequestStore, audit: InMemoryAuditSink, path: string,
  ids?: { requestId: string; challenge: string }) {
  return prepareAuthorization({
    task_id: "task-backend-1", agent_role: "backend", tool: "read_file",
    arguments: { branch: "feature/sample-change", path }
  }, config, {
    store, audit, nowMs: () => NOW, durationNowMs: () => 1,
    ...(ids ? { requestId: () => ids.requestId, challenge: () => ids.challenge } : {})
  });
}

/** Simulated holder VP: "vp:<challenge>". The verifier models the Rust
 * challenge check (tested on real signed VPs in delegation_verifier.rs). */
const vpFor = (challenge: string) => "vp:" + challenge;

class ChallengeCheckingVerifier implements VerifierPort {
  calls: VerificationRequest[] = [];
  gate?: Promise<void>;
  reject = false;
  async verify(request: VerificationRequest): Promise<VerifiedDelegation> {
    this.calls.push(request);
    if (this.gate) await this.gate;
    if (this.reject || request.signed_vp !== vpFor(request.challenge))
      throw new VerificationRejectedError("VP challenge does not match the authorization context challenge");
    return {
      presenter_id: "did:thesis:backend-agent", credential_id: "urn:credential:backend",
      issuer_id: "did:thesis:orchestrator", permissions: [request.required_permission],
      hierarchy_depth: 1, expiration: "1800000120000000000000"
    };
  }
}
class AllowPolicy implements PolicyPort {
  calls: PolicyInput[] = [];
  async evaluate(input: PolicyInput): Promise<PolicyDecision> {
    this.calls.push(input);
    return { allow: true, policy_version: "validation" };
  }
}
function deps(store: InMemoryRequestStore, audit: InMemoryAuditSink, verifier: VerifierPort,
  executor = new MockExecutor(), now = NOW + 1) {
  return { store, audit, verifier, policy: new AllowPolicy(), repository: config.repository,
    executor, nowMs: () => now, durationNowMs: () => 1 };
}
const code = (expected: string) => (error: unknown) =>
  error instanceof Error && (error as { code?: string }).code === expected;

test("the verifier receives exactly this request's challenge, audience, presenter and permission", async () => {
  const store = new InMemoryRequestStore(), audit = new InMemoryAuditSink();
  const a = prepare(store, audit, "apps/a.ts", { requestId: "req-a", challenge: "challenge-a" });
  const b = prepare(store, audit, "apps/b.ts", { requestId: "req-b", challenge: "challenge-b" });
  const verifier = new ChallengeCheckingVerifier();
  await executeAuthorization({ request_id: b.request_id, signed_vp: vpFor("challenge-b") },
    deps(store, audit, verifier));
  assert.equal(verifier.calls.length, 1);
  const call = verifier.calls[0]!;
  assert.equal(call.challenge, "challenge-b");
  assert.equal(call.audience, "cloud-access-gateway");
  assert.equal(call.presenter, "backend");
  assert.deepEqual(call.required_permission, b.required_permission);
  assert.notDeepEqual(call.required_permission, a.required_permission);
});

test("a VP signed for request A cannot authorize request B", async () => {
  const store = new InMemoryRequestStore(), audit = new InMemoryAuditSink();
  prepare(store, audit, "apps/a.ts", { requestId: "req-a", challenge: "challenge-a" });
  const b = prepare(store, audit, "apps/b.ts", { requestId: "req-b", challenge: "challenge-b" });
  const executor = new MockExecutor();
  await assert.rejects(executeAuthorization({ request_id: b.request_id, signed_vp: vpFor("challenge-a") },
    deps(store, audit, new ChallengeCheckingVerifier(), executor)));
  assert.equal(executor.callCount, 0);
  // B was consumed by the failed attempt: no second chance with the right VP.
  await assert.rejects(executeAuthorization({ request_id: b.request_id, signed_vp: vpFor("challenge-b") },
    deps(store, audit, new ChallengeCheckingVerifier(), executor)), code("replay_detected"));
});

test("concurrent executions of one request: exactly one verification, the other is a replay", async () => {
  const store = new InMemoryRequestStore(), audit = new InMemoryAuditSink();
  const r = prepare(store, audit, "apps/a.ts", { requestId: "req-c", challenge: "challenge-c" });
  const verifier = new ChallengeCheckingVerifier();
  let release!: () => void;
  verifier.gate = new Promise<void>((resolve) => { release = resolve; });
  const executor = new MockExecutor();
  const body = { request_id: r.request_id, signed_vp: vpFor("challenge-c") };
  const first = executeAuthorization(body, deps(store, audit, verifier, executor));
  const second = executeAuthorization(body, deps(store, audit, verifier, executor));
  await assert.rejects(second, code("replay_detected"));
  release();
  assert.equal((await first).decision, "allow");
  assert.equal(verifier.calls.length, 1);
  assert.equal(executor.callCount, 1);
});

test("an expired request is denied before verification and stays consumed", async () => {
  const store = new InMemoryRequestStore(), audit = new InMemoryAuditSink();
  const r = prepare(store, audit, "apps/a.ts", { requestId: "req-e", challenge: "challenge-e" });
  const verifier = new ChallengeCheckingVerifier();
  const late = NOW + config.request_ttl_ms;
  const body = { request_id: r.request_id, signed_vp: vpFor("challenge-e") };
  await assert.rejects(executeAuthorization(body, deps(store, audit, verifier, new MockExecutor(), late)),
    code("expired_request"));
  assert.equal(verifier.calls.length, 0);
  await assert.rejects(executeAuthorization(body, deps(store, audit, verifier)), code("replay_detected"));
});

test("a failed verification consumes the request: no retry with the same challenge", async () => {
  const store = new InMemoryRequestStore(), audit = new InMemoryAuditSink();
  const r = prepare(store, audit, "apps/a.ts", { requestId: "req-f", challenge: "challenge-f" });
  const failing = new ChallengeCheckingVerifier();
  failing.reject = true;
  const body = { request_id: r.request_id, signed_vp: vpFor("challenge-f") };
  await assert.rejects(executeAuthorization(body, deps(store, audit, failing)));
  await assert.rejects(executeAuthorization(body, deps(store, audit, new ChallengeCheckingVerifier())),
    code("replay_detected"));
});

test("the Execute body cannot substitute request parameters and a malformed body consumes nothing", async () => {
  const store = new InMemoryRequestStore(), audit = new InMemoryAuditSink();
  const r = prepare(store, audit, "apps/a.ts", { requestId: "req-s", challenge: "challenge-s" });
  const verifier = new ChallengeCheckingVerifier();
  for (const extra of [
    { tool: "update_file" }, { arguments: { branch: "main", path: "secret.ts" } },
    { challenge: "attacker" }, { audience: "other" }, { required_permission: {} }, { agent_role: "test" }
  ]) {
    await assert.rejects(executeAuthorization(
      { request_id: r.request_id, signed_vp: vpFor("challenge-s"), ...extra } as never,
      deps(store, audit, verifier)), code("invalid_request"));
  }
  await assert.rejects(executeAuthorization({ request_id: "req-unknown", signed_vp: "x" },
    deps(store, audit, verifier)), code("unknown_request"));
  assert.equal(verifier.calls.length, 0);
  // The record is still intact and executes normally with its own binding.
  const ok = await executeAuthorization({ request_id: r.request_id, signed_vp: vpFor("challenge-s") },
    deps(store, audit, verifier));
  assert.equal(ok.decision, "allow");
  assert.equal(verifier.calls[0]!.challenge, "challenge-s");
});

test("default challenges are 256-bit base64url values, unique per Prepare", () => {
  const store = new InMemoryRequestStore(), audit = new InMemoryAuditSink();
  const seen = new Set<string>();
  for (let i = 0; i < 64; i++) {
    const r = prepare(store, audit, `apps/f${i}.ts`);
    assert.match(r.challenge, /^[A-Za-z0-9_-]{43}$/u);
    assert.equal(Buffer.from(r.challenge, "base64url").length, 32);
    seen.add(r.challenge);
  }
  assert.equal(seen.size, 64);
});
