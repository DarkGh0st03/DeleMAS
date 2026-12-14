import assert from "node:assert/strict";
import test from "node:test";
import {
  InMemoryCompositeStore,
  prepareReadCompositeAuthorization,
  executeReadCompositeAuthorization
} from "../src/composite-authorization.ts";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { InMemoryAuditSink } from "../src/prepare.ts";
import { DurableAuditSink } from "../src/durable-audit-sink.ts";
import { GatewayRuntime } from "../src/runtime.ts";
import { VerificationRejectedError } from "../src/errors.ts";
import type { TrustedPlanningRevisions } from "../src/planning-revisions.ts";
import type {
  ExecutionPort, MultipleVerificationRequest, NormalizedToolRequest, PolicyInput,
  PolicyPort, PreparedRequestRecord, VerifiedDelegation, VerifierPort
} from "../src/types.ts";

// Planning read bundles: the Planner reads several files of the pinned
// commit with ONE signed VP. Rust verification and OPA decide every read
// before the first provider call.
const config = {
  audience: "cloud-access-gateway",
  request_ttl_ms: 120_000,
  repository: { authority: "gitea.local", owner: "thesis", repository: "sample-app" }
};
const now = 1_800_000_000_000;
const PINNED = "a".repeat(40);
const reads = {
  task_id: "planning-task", agent_role: "orchestrator",
  actions: [
    { tool: "read_file", arguments: { branch: "main", path: "src/one.ts" } },
    { tool: "read_file", arguments: { branch: "main", path: "src/two.ts" } }
  ]
};
const authorization = (request_id: string) => ({ request_id, signed_vp: "signed.jwt.payload" });

class Verifier implements VerifierPort {
  readonly calls: MultipleVerificationRequest[] = [];
  reject = false;
  async verify(): Promise<VerifiedDelegation> { throw Error("single verification must not be used"); }
  async verifyMultiple(input: MultipleVerificationRequest): Promise<VerifiedDelegation> {
    this.calls.push(input);
    if (this.reject) throw new VerificationRejectedError("bad VP");
    return {
      presenter_id: "did:example:orchestrator", credential_id: "urn:credential:planning",
      issuer_id: "did:example:engineer", permissions: input.required_permissions,
      hierarchy_depth: 0, expiration: "9999999999999999999999"
    };
  }
}
class Policy implements PolicyPort {
  readonly calls: PolicyInput[] = [];
  decision: (index: number) => boolean = () => true;
  async evaluate(input: PolicyInput) {
    this.calls.push(input);
    return { allow: this.decision(this.calls.length), policy_version: "offline-policy-v1" };
  }
}
/** Active Planning session pinned to one immutable revision. */
function planning(active = { value: true }) {
  return {
    authorizePrepare(_task: string, role: string, request: NormalizedToolRequest) {
      return active.value && role === "orchestrator" && "branch" in request.arguments &&
        request.arguments.branch === "main" ? PINNED : undefined;
    },
    assertActiveForExecution(record: PreparedRequestRecord) {
      if (!active.value || record.pinned_revision !== PINNED) throw Error("Planning retired");
    }
  } as unknown as TrustedPlanningRevisions;
}
function reader(calls: PreparedRequestRecord[]): ExecutionPort {
  return {
    provider: "gitea",
    async execute(record) {
      calls.push(record);
      assert.equal(record.pinned_revision, PINNED);
      const req = record.request;
      assert.equal(req.tool, "read_file");
      return { provider: "gitea", performed: true, tool: "read_file", branch: "main",
        path: req.arguments.path, revision: PINNED, blob_sha: "c".repeat(40),
        last_commit_sha: PINNED, size: 5, encoding: "utf-8", content: "hello" };
    }
  } as ExecutionPort;
}
function deps(over: Record<string, unknown> = {}) {
  let counter = 0;
  return {
    config, store: new InMemoryCompositeStore(), audit: new InMemoryAuditSink(),
    verifier: new Verifier(), policy: new Policy(), planningRevisions: planning(),
    executor: reader([]), nowMs: () => now,
    requestId: () => "c-" + (++counter), challenge: () => "challenge-" + counter,
    ...over
  } as Parameters<typeof prepareReadCompositeAuthorization>[1];
}
async function rejected(p: Promise<unknown>, status: number, code: string) {
  await assert.rejects(p, (error: unknown) =>
    error instanceof Error && "statusCode" in error && "code" in error &&
    error.statusCode === status && error.code === code);
}

test("Planning read bundle runs two pinned reads after one multi-VP and two OPA decisions", async () => {
  const verifier = new Verifier(), policy = new Policy(), calls: PreparedRequestRecord[] = [];
  const audit = new InMemoryAuditSink();
  const runtime = new GatewayRuntime({
    bind_host: "127.0.0.1", bind_port: 0, prepare: config, verifier_mode: "core-rust",
    opa_url: "http://unused", opa_timeout_ms: 1000, provider_mode: "gitea", gitea_timeout_ms: 1000
  }, { verifier, policy, executor: reader(calls), audit, planningRevisions: planning() });
  const prepared = await runtime.prepareReadComposite(reads);
  assert.equal(prepared.authorization_only, false);
  assert.equal(prepared.pinned_revision, PINNED);
  assert.equal(calls.length, 0);
  const result = await runtime.executeReadComposite(authorization(prepared.request_id));
  assert.deepEqual(result.executions.map(x => x.tool), ["read_file", "read_file"]);
  assert.equal(verifier.calls.length, 1);
  assert.deepEqual(verifier.calls[0].required_permissions, prepared.required_permissions);
  assert.equal(policy.calls.length, 2);
  assert.ok(policy.calls.every(p => p.pinned_revision === PINNED));
  assert.equal(calls.length, 2);
  assert.equal(audit.events.at(-1)?.event, "composite_read_executed");
  assert.equal(audit.events.at(-1)?.provider_result, "success");
  await rejected(runtime.executeReadComposite(authorization(prepared.request_id)), 409, "replay_detected");
});

test("read bundles need an active Planning session, reads only and one branch", async () => {
  await rejected(prepareReadCompositeAuthorization(reads,
    deps({ planningRevisions: planning({ value: false }) })), 403, "composite_trusted_binding_required");
  await rejected(prepareReadCompositeAuthorization(reads,
    deps({ planningRevisions: undefined })), 403, "composite_trusted_binding_required");
  await rejected(prepareReadCompositeAuthorization({ ...reads, actions: [reads.actions[0],
    { tool: "update_file", arguments: { branch: "main", path: "src/two.ts", content: "x" } }] },
    deps()), 403, "composite_read_only");
  await rejected(prepareReadCompositeAuthorization({ ...reads, actions: [reads.actions[0],
    { tool: "read_file", arguments: { branch: "feature/other", path: "src/two.ts" } }] },
    deps()), 403, "composite_branch_mismatch");
  await rejected(prepareReadCompositeAuthorization({ ...reads, actions: [reads.actions[0]] },
    deps()), 400, "invalid_request");
  await rejected(prepareReadCompositeAuthorization({ ...reads, actions: [reads.actions[0], reads.actions[0]] },
    deps()), 400, "duplicate_permission");
});

test("an OPA denial of any read produces zero provider reads", async () => {
  const policy = new Policy(); policy.decision = i => i === 1;
  const calls: PreparedRequestRecord[] = [];
  const d = deps({ policy, executor: reader(calls) });
  const prepared = await prepareReadCompositeAuthorization(reads, d);
  await rejected(executeReadCompositeAuthorization(authorization(prepared.request_id), d), 403, "policy_denied");
  assert.equal(calls.length, 0);
});

test("a rejected VP denies the whole bundle without consulting OPA or the provider", async () => {
  const verifier = new Verifier(); verifier.reject = true;
  const policy = new Policy(), calls: PreparedRequestRecord[] = [];
  const d = deps({ verifier, policy, executor: reader(calls) });
  const prepared = await prepareReadCompositeAuthorization(reads, d);
  await rejected(executeReadCompositeAuthorization(authorization(prepared.request_id), d),
    403, "verification_rejected");
  assert.equal(policy.calls.length, 0);
  assert.equal(calls.length, 0);
});

test("a Planning session retired after verification blocks every read", async () => {
  const active = { value: true }, calls: PreparedRequestRecord[] = [];
  const d = deps({ planningRevisions: planning(active), executor: reader(calls) });
  const prepared = await prepareReadCompositeAuthorization(reads, d);
  active.value = false;
  await rejected(executeReadCompositeAuthorization(authorization(prepared.request_id), d),
    403, "composite_binding_denied");
  assert.equal(calls.length, 0);
});

test("an expired bundle is consumed and cannot be replayed", async () => {
  let clock = now;
  const d = deps({ nowMs: () => clock });
  const prepared = await prepareReadCompositeAuthorization(reads, d);
  clock = now + config.request_ttl_ms + 1;
  await rejected(executeReadCompositeAuthorization(authorization(prepared.request_id), d), 410, "expired_request");
  await rejected(executeReadCompositeAuthorization(authorization(prepared.request_id), d), 409, "replay_detected");
});

test("accountability: composite reads carry the verified attribution; provider failure is allow + error", async () => {
  const d = deps();
  const prepared = await prepareReadCompositeAuthorization(reads, d);
  await executeReadCompositeAuthorization(authorization(prepared.request_id), d);
  const events = (d.audit as InMemoryAuditSink).events as unknown as Record<string, unknown>[];
  const verified = events.find(e => e.event === "composite_authorization_verified")!;
  const executed = events.find(e => e.event === "composite_read_executed")!;
  for (const e of [verified, executed]) {
    assert.equal(e.attribution, "verified");
    assert.equal(e.presenter_id, "did:example:orchestrator");
    assert.equal(e.credential_id, "urn:credential:planning");
    assert.equal(e.issuer_id, "did:example:engineer");
  }
  assert.equal(executed.execution_outcome, "executed");
  // Measurement: one verification for the whole composite, OPA and provider
  // summed over the reads, total inclusive of them; never on the prepare record.
  for (const k of ["verification_ms", "opa_ms", "provider_ms", "total_ms"])
    assert.ok(typeof executed[k] === "number" && (executed[k] as number) >= 0, k);
  assert.ok((executed.total_ms as number) + 1e-9 >= (executed.verification_ms as number) +
    (executed.opa_ms as number) + (executed.provider_ms as number) - 1);
  assert.equal(executed.vp_size_bytes, Buffer.byteLength(JSON.stringify(authorization(prepared.request_id).signed_vp)) - 2);
  assert.equal(verified.verification_ms, undefined);
  // Replay: an unverified attempt related to the original verified presentation.
  await rejected(executeReadCompositeAuthorization(authorization(prepared.request_id), d), 409, "replay_detected");
  const replay = events.at(-1)!;
  assert.equal(replay.event, "authorization_rejected");
  assert.equal(replay.attribution, "unverified");
  assert.equal((replay.original as Record<string, unknown>).presenter_id, "did:example:orchestrator");
  // Provider failure after authorization: allowed, failed, never a denial.
  const failing = deps({ executor: { provider: "gitea", async execute() { throw Error("Gitea down"); } } });
  const p2 = await prepareReadCompositeAuthorization(reads, failing);
  await assert.rejects(executeReadCompositeAuthorization(authorization(p2.request_id), failing));
  const last = ((failing.audit as InMemoryAuditSink).events as unknown as Record<string, unknown>[]).at(-1)!;
  assert.equal(last.event, "composite_read_executed");
  assert.equal(last.decision, "allow");
  assert.equal(last.provider_result, "error");
  assert.equal(last.execution_outcome, "failed");
});

test("accountability: an unknown composite request is an unverified rejection", async () => {
  const d = deps();
  await rejected(executeReadCompositeAuthorization(authorization("c-unknown"), d), 404, "unknown_request");
  const e = ((d.audit as InMemoryAuditSink).events as unknown as Record<string, unknown>[]).at(-1)!;
  assert.equal(e.event, "authorization_rejected");
  assert.equal(e.stage, "composite_execute");
  assert.equal(e.request_id, "c-unknown");
  assert.equal(e.attribution, "unverified");
});

// --- Final consistency review: durable composite read records ---

function durable() {
  const dir = mkdtempSync(join(tmpdir(), "composite-acc-"));
  const audit = new DurableAuditSink({ directory: join(dir, "audit"), session_id: "s-planning" });
  const records = () => readFileSync(audit.path, "utf8").trim().split("\n").filter(Boolean)
    .map(l => JSON.parse(l) as Record<string, unknown>);
  return { audit, records, cleanup: () => { audit.close(); rmSync(dir, { recursive: true, force: true }); } };
}

test("accountability: the durable trail names every read operation and resource of a composite", async () => {
  const t = durable();
  try {
    const calls: PreparedRequestRecord[] = [];
    const d = deps({ audit: t.audit, executor: reader(calls) });
    const prepared = await prepareReadCompositeAuthorization(reads, d);
    await executeReadCompositeAuthorization(authorization(prepared.request_id), d);
    const expected = prepared.required_permissions.map(p =>
      ({ tool: "read_file", operation: p.operation, resource_uri: p.resource }));
    assert.equal(new Set(expected.map(e => e.resource_uri)).size, 2);
    const records = t.records();
    const verified = records.find(r => r.event === "composite_authorization_verified")!;
    const executed = records.find(r => r.event === "composite_read_executed")!;
    // The authorization record precedes the first read and carries every resource.
    assert.ok((verified.seq as number) < (executed.seq as number));
    for (const r of [verified, executed]) {
      assert.deepEqual(r.operations, expected);
      assert.equal(r.presenter_id, "did:example:orchestrator");
      assert.equal(r.credential_id, "urn:credential:planning");
      assert.equal(r.request_id, prepared.request_id);
    }
    assert.equal(executed.started_operations, 2);
    assert.equal(executed.completed_operations, 2);
    assert.equal(executed.failed_operation_index, undefined);
    assert.equal(calls.length, 2);
    const text = readFileSync(t.audit.path, "utf8");
    for (const secret of ["hello", "signed.jwt.payload", "challenge-"]) assert.ok(!text.includes(secret), secret);
  } finally { t.cleanup(); }
});

test("accountability: a composite failing between reads records which reads were performed", async () => {
  const t = durable();
  try {
    const ok = reader([]);
    let n = 0;
    const d = deps({ audit: t.audit, executor: { provider: "gitea", async execute(record: PreparedRequestRecord) {
      if (++n === 2) throw Error("Gitea down"); return ok.execute(record); } } as ExecutionPort });
    const prepared = await prepareReadCompositeAuthorization(reads, d);
    await assert.rejects(executeReadCompositeAuthorization(authorization(prepared.request_id), d));
    const executed = t.records().at(-1)!;
    assert.equal(executed.event, "composite_read_executed");
    assert.equal(executed.decision, "allow");
    assert.equal(executed.execution_outcome, "failed");
    assert.equal(executed.started_operations, 2);
    assert.equal(executed.completed_operations, 1);
    assert.equal(executed.failed_operation_index, 1);
    assert.equal((executed.operations as unknown[]).length, 2);
  } finally { t.cleanup(); }
});

test("accountability: no composite read starts if its authorization record cannot be persisted", async () => {
  const t = durable();
  try {
    const calls: PreparedRequestRecord[] = [];
    const verifier = new Verifier();
    const original = verifier.verifyMultiple.bind(verifier);
    // An attributed record above the size limit cannot be persisted.
    verifier.verifyMultiple = async input => ({ ...(await original(input)),
      credential_id: "urn:credential:" + "x".repeat(600_000) });
    const d = deps({ audit: t.audit, verifier, executor: reader(calls) });
    const prepared = await prepareReadCompositeAuthorization(reads, d);
    await rejected(executeReadCompositeAuthorization(authorization(prepared.request_id), d), 503, "audit_unavailable");
    assert.equal(calls.length, 0);
    assert.equal(t.audit.available, false);
    assert.ok(!t.records().some(r => r.event === "composite_authorization_verified"));
  } finally { t.cleanup(); }
});

test("accountability: closing the trail during a composite keeps it open until the outcome is recorded", async () => {
  const t = durable();
  try {
    let open!: () => void;
    const gate = new Promise<void>(r => { open = r; });
    const calls: PreparedRequestRecord[] = [];
    const ok = reader(calls);
    const d = deps({ audit: t.audit, executor: { provider: "gitea", async execute(record: PreparedRequestRecord) {
      await gate; return ok.execute(record); } } as ExecutionPort });
    const prepared = await prepareReadCompositeAuthorization(reads, d);
    const running = executeReadCompositeAuthorization(authorization(prepared.request_id), d);
    while (!t.records().some(r => r.event === "composite_authorization_verified"))
      await new Promise(r => setImmediate(r));
    t.audit.close();
    assert.equal(t.audit.open, true);
    open();
    await running;
    assert.equal(t.audit.open, false);
    assert.equal(t.records().at(-1)!.event, "composite_read_executed");
  } finally { t.cleanup(); }
});

test("accountability: the largest admissible composite record is persisted intact", async () => {
  const t = durable();
  try {
    // 12 reads; branch (255) and paths (2048) of 3-byte UTF-8 characters,
    // each percent-encoded to 9 bytes; 4096-character identifiers.
    const branch = "\u4e2d".repeat(255);
    const actions = Array.from({ length: 12 }, (_, i) => ({ tool: "read_file",
      arguments: { branch, path: String(i).padStart(2, "0") + "/" + "\u4e2d".repeat(2045) } }));
    const long = (p: string) => p + "x".repeat(4096 - p.length);
    const verifier = new Verifier();
    const original = verifier.verifyMultiple.bind(verifier);
    verifier.verifyMultiple = async input => ({ ...(await original(input)), presenter_id: long("did:o:"),
      credential_id: long("urn:c:"), issuer_id: long("did:e:"), root_credential_id: long("urn:r:") });
    const d = deps({ audit: t.audit, verifier,
      planningRevisions: { authorizePrepare: () => PINNED, assertActiveForExecution() {} } as unknown as TrustedPlanningRevisions,
      executor: { provider: "gitea", async execute(r: PreparedRequestRecord) {
        const a = r.request.arguments as { branch: string; path: string };
        return { provider: "gitea", performed: true, tool: "read_file", branch: a.branch, path: a.path,
          revision: PINNED, blob_sha: "c".repeat(40), last_commit_sha: PINNED, size: 1, encoding: "utf-8",
          content: "x" }; } } as ExecutionPort });
    const prepared = await prepareReadCompositeAuthorization(
      { task_id: "t".repeat(256), agent_role: "orchestrator", actions }, d);
    await executeReadCompositeAuthorization(authorization(prepared.request_id), d);
    const lines = readFileSync(t.audit.path, "utf8").trim().split("\n");
    const largest = Math.max(...lines.map(l => Buffer.byteLength(l, "utf8")));
    assert.ok(largest > 262_144, String(largest)); // above the former limit
    const records = lines.map(l => JSON.parse(l) as Record<string, unknown>);
    const executed = records.find(r => r.event === "composite_read_executed")!;
    assert.equal(executed.diagnostics_omitted, undefined);
    assert.deepEqual((executed.operations as { resource_uri: string }[]).map(o => o.resource_uri),
      prepared.required_permissions.map(p => p.resource));
    assert.equal(executed.credential_id, long("urn:c:"));
    assert.equal(t.audit.available, true);
  } finally { t.cleanup(); }
});
