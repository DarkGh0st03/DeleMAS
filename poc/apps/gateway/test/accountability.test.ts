/**
 * Accountability (docs/ACCOUNTABILITY.md): every decision of the Gateway is
 * attributable and durably recorded. These tests run the production
 * Prepare/Execute/HTTP code with the production durable sink; only the
 * verifier, OPA and provider are fixtures. The verifier fixture stands for
 * the native Rust result: the Gateway must copy ITS identities, never the
 * caller's claims.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { mkdtempSync, readFileSync, statSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { executeAuthorization } from "../src/execute.ts";
import { InMemoryRequestStore, prepareAuthorization } from "../src/prepare.ts";
import { DurableAuditSink } from "../src/durable-audit-sink.ts";
import { GatewayRuntime } from "../src/runtime.ts";
import { createGatewayHttpServer } from "../src/http.ts";
import { ProviderConflictError, ProviderUnavailableError, VerificationRejectedError } from "../src/errors.ts";
import type {
  ExecutionPort, PolicyDecision, PolicyPort, PreparedRequestRecord, VerificationRequest,
  VerifiedDelegation, VerifierPort
} from "../src/types.ts";

const NOW = 1_800_000_000_000;
const config = {
  audience: "cloud-access-gateway",
  request_ttl_ms: 120_000,
  repository: { authority: "gitea.local", owner: "thesis", repository: "sample-app" }
};
const VP = "eyJ.signed-presentation.sig";
const CHALLENGE = "challenge-acc-7f3a";
const PRESENTER = "did:ethr:0x7a69:0xbackend";
const CHILD = "urn:operational-child:7";
const ROOT = "urn:operational-root:3";
const ORCHESTRATOR = "did:ethr:0x7a69:0xorchestrator";

class Verifier implements VerifierPort {
  reject = false;
  identity = { presenter_id: PRESENTER, credential_id: CHILD, issuer_id: ORCHESTRATOR, root_credential_id: ROOT };
  async verify(request: VerificationRequest): Promise<VerifiedDelegation> {
    if (this.reject) throw new VerificationRejectedError("bad VP");
    return {
      ...this.identity,
      permissions: [request.required_permission], hierarchy_depth: 1,
      expiration: "1800000120000000000000"
    };
  }
}
class Policy implements PolicyPort {
  allow = true;
  async evaluate(): Promise<PolicyDecision> { return { allow: this.allow, policy_version: "acc-v1" }; }
}
class Provider implements ExecutionPort {
  readonly provider = "gitea" as const;
  calls = 0;
  fail: Error | undefined;
  gate: Promise<void> | undefined;
  async execute(record: PreparedRequestRecord) {
    this.calls++;
    if (this.gate) await this.gate;
    if (this.fail) throw this.fail;
    return { provider: "gitea", performed: true, tool: "read_file", branch: "feature/x",
      path: (record.request.arguments as { path: string }).path, revision: "a".repeat(40),
      blob_sha: "b".repeat(40), last_commit_sha: "a".repeat(40), size: 1, encoding: "utf-8",
      content: "SECRET-FILE-CONTENT" } as never;
  }
}

function world(sinkOptions: { maxRejections?: number } = {}) {
  const dir = mkdtempSync(join(tmpdir(), "acc-"));
  const audit = new DurableAuditSink({ directory: join(dir, "audit"), session_id: "s-accountability", ...sinkOptions });
  const store = new InMemoryRequestStore();
  const verifier = new Verifier(), policy = new Policy(), provider = new Provider();
  let n = 0;
  const prepare = (body: Record<string, unknown> = {
    task_id: "runtime-task-9", agent_role: "backend", tool: "read_file",
    arguments: { branch: "feature/x", path: "apps/a.ts" } }) =>
    prepareAuthorization(body, config, { store, audit, nowMs: () => NOW, durationNowMs: () => 1,
      requestId: () => `req-acc-${++n}`, challenge: () => CHALLENGE });
  const deps = { store, audit, verifier, policy, repository: config.repository, executor: provider,
    nowMs: () => NOW + 1, durationNowMs: () => 1 };
  const execute = (body: unknown) => executeAuthorization(body, deps);
  const records = () => readFileSync(audit.path, "utf8").trim().split("\n").filter(Boolean)
    .map(line => JSON.parse(line) as Record<string, unknown>);
  const cleanup = () => { audit.close(); rmSync(dir, { recursive: true, force: true }); };
  return { dir, audit, store, verifier, policy, provider, prepare, execute, records, cleanup };
}

const prepareRead = (path: string) => ({ task_id: "runtime-task-9", agent_role: "backend",
  tool: "read_file", arguments: { branch: "feature/x", path } });
const code = (c: string) => (e: unknown) => (e as { code?: string }).code === c;

test("an allowed operation is attributed to the verified presenter, credential, issuer and Root, durably", async () => {
  const w = world();
  try {
    const prepared = w.prepare();
    await w.execute({ request_id: prepared.request_id, signed_vp: VP });
    const records = w.records();
    assert.deepEqual(records.map(r => r.event),
      ["authorization_prepared", "authorization_granted", "authorization_executed"]);
    assert.deepEqual(records.map(r => r.seq), [1, 2, 3]);
    assert.ok(records.every(r => r.session_id === "s-accountability"));
    const [, granted, executed] = records;
    for (const r of [granted!, executed!]) {
      assert.equal(r.attribution, "verified");
      assert.equal(r.presenter_id, PRESENTER);
      assert.equal(r.credential_id, CHILD);
      assert.equal(r.issuer_id, ORCHESTRATOR);
      assert.equal(r.root_credential_id, ROOT);
      assert.equal(r.request_id, prepared.request_id);
      assert.equal(r.task_id, "runtime-task-9");
      assert.equal(r.agent_role, "backend");
      assert.equal(r.operation, "read_file");
      assert.equal(r.resource_uri, prepared.required_permission.resource);
      assert.equal(r.policy_version, "acc-v1");
    }
    assert.equal(executed!.decision, "allow");
    assert.equal(executed!.execution_outcome, "executed");
    assert.equal(executed!.provider_revision, "a".repeat(40));
    assert.equal(executed!.chain_depth, 1);
    // Owner-private file; no VP, challenge, permission list or file content.
    assert.equal(statSync(w.audit.path).mode & 0o777, 0o600);
    assert.equal(statSync(join(w.dir, "audit")).mode & 0o777, 0o700);
    const text = readFileSync(w.audit.path, "utf8");
    for (const secret of [VP, CHALLENGE, "SECRET-FILE-CONTENT", "\"permissions\""])
      assert.ok(!text.includes(secret), secret);
  } finally { w.cleanup(); }
});

test("records survive the end of the session and a Gateway restart appends to the same trail", async () => {
  const w = world();
  try {
    const prepared = w.prepare();
    await w.execute({ request_id: prepared.request_id, signed_vp: VP });
    const path = w.audit.path;
    w.audit.close();
    const reopened = new DurableAuditSink({ directory: join(w.dir, "audit"), session_id: "s-accountability" });
    assert.equal(reopened.path, path);
    const lines = readFileSync(path, "utf8").trim().split("\n").map(l => JSON.parse(l));
    assert.equal(lines.at(-1).event, "authorization_executed");
    assert.equal(lines.at(-1).presenter_id, PRESENTER);
    reopened.close();
  } finally { w.cleanup(); }
});

test("a failed verification is never attributed to an identity", async () => {
  const w = world();
  try {
    w.verifier.reject = true;
    const prepared = w.prepare();
    await assert.rejects(w.execute({ request_id: prepared.request_id, signed_vp: VP }),
      code("verification_rejected"));
    const executed = w.records().find(r => r.event === "authorization_executed")!;
    assert.equal(executed.decision, "deny");
    assert.equal(executed.attribution, "unverified");
    for (const k of ["presenter_id", "credential_id", "issuer_id", "root_credential_id"])
      assert.equal(executed[k], undefined, k);
    assert.equal(executed.execution_outcome, "not_executed");
    assert.equal(w.provider.calls, 0);
  } finally { w.cleanup(); }
});

test("a policy denial is attributed and records that nothing was executed", async () => {
  const w = world();
  try {
    w.policy.allow = false;
    const prepared = w.prepare();
    await assert.rejects(w.execute({ request_id: prepared.request_id, signed_vp: VP }), code("policy_denied"));
    const records = w.records();
    assert.equal(records.some(r => r.event === "authorization_granted"), false);
    const executed = records.find(r => r.event === "authorization_executed")!;
    assert.equal(executed.decision, "deny");
    assert.equal(executed.reason, "policy_denied");
    assert.equal(executed.presenter_id, PRESENTER);
    assert.equal(executed.execution_outcome, "not_executed");
    assert.equal(w.provider.calls, 0);
  } finally { w.cleanup(); }
});

test("an allowed request that fails at the provider is never recorded as an executed effect", async () => {
  for (const [fail, outcome, reason] of [
    [new ProviderConflictError("HEAD moved"), "failed", "provider_conflict"],
    [new ProviderUnavailableError("timeout after send"), "uncertain", "provider_unavailable"]
  ] as const) {
    const w = world();
    try {
      w.provider.fail = fail;
      const prepared = w.prepare();
      await assert.rejects(w.execute({ request_id: prepared.request_id, signed_vp: VP }));
      const records = w.records();
      // The authorization was durably recorded BEFORE the provider call.
      const granted = records.findIndex(r => r.event === "authorization_granted");
      const executed = records.findIndex(r => r.event === "authorization_executed");
      assert.ok(granted >= 0 && granted < executed);
      const e = records[executed]!;
      assert.equal(e.decision, "allow");
      assert.equal(e.provider_result, "error");
      assert.equal(e.reason, reason);
      assert.equal(e.execution_outcome, outcome);
      assert.equal(e.presenter_id, PRESENTER);
    } finally { w.cleanup(); }
  }
});

test("replay, unknown and malformed requests are recorded as unverified attempts", async () => {
  const w = world();
  try {
    const prepared = w.prepare();
    await w.execute({ request_id: prepared.request_id, signed_vp: VP });
    await assert.rejects(w.execute({ request_id: prepared.request_id, signed_vp: "another.vp.sig" }),
      code("replay_detected"));
    await assert.rejects(w.execute({ request_id: "req-never-prepared", signed_vp: VP }), code("unknown_request"));
    await assert.rejects(w.execute({ request_id: "x\n{\"event\":\"authorization_executed\",\"decision\":\"allow\"}",
      signed_vp: VP }), code("unknown_request"));
    await assert.rejects(w.execute({ request_id: prepared.request_id }), code("invalid_request"));
    await assert.rejects(w.execute("not an object"), code("invalid_request"));
    const rejected = w.records().filter(r => r.event === "authorization_rejected");
    assert.equal(rejected.length, 5);
    assert.ok(rejected.every(r => r.attribution === "unverified" && r.stage === "execute"));
    for (const r of rejected) for (const k of ["presenter_id", "credential_id"]) assert.equal(r[k], undefined);
    const [replay, unknown, injected, missingVp, notObject] = rejected;
    // Replay: the ORIGINAL verified operation is related, the replayer is not identified.
    assert.equal(replay!.reason, "replay_detected");
    assert.equal(replay!.request_id, prepared.request_id);
    assert.deepEqual((replay!.original as Record<string, unknown>).presenter_id, PRESENTER);
    assert.equal((replay!.original as Record<string, unknown>).credential_id, CHILD);
    assert.equal(replay!.task_id, "runtime-task-9");
    assert.equal(unknown!.reason, "unknown_request");
    assert.equal(unknown!.request_id, "req-never-prepared");
    assert.match(String(injected!.request_id), /^<invalid:\d+>$/u);
    assert.equal(missingVp!.reason, "invalid_request");
    assert.equal(notObject!.request_id, undefined);
    // One line per record: the injected newline did not create a record.
    const lines = readFileSync(w.audit.path, "utf8").trim().split("\n");
    assert.equal(lines.length, w.audit.recordsWritten);
    assert.equal(lines.filter(l => l.includes("\"decision\":\"allow\"")).length, 1);
    assert.ok(!readFileSync(w.audit.path, "utf8").includes(VP));
  } finally { w.cleanup(); }
});

test("Prepare refusals (unauthorized operation, malformed request) are recorded with bounded claims", async () => {
  const w = world();
  try {
    assert.throws(() => w.prepare({ task_id: "t", agent_role: "backend", tool: "delete_repository",
      arguments: {} }));
    assert.throws(() => w.prepare({ task_id: "t", agent_role: "intruder", tool: "read_file",
      arguments: { branch: "feature/x", path: "../../etc/passwd" } }));
    assert.throws(() => w.prepare({ task_id: "t", agent_role: "backend", tool: "read_file",
      arguments: { branch: "feature/x", path: "a.ts" }, required_permission: { resource: "x" } }));
    const rejected = w.records().filter(r => r.event === "authorization_rejected");
    assert.equal(rejected.length, 3);
    assert.ok(rejected.every(r => r.stage === "prepare" && r.attribution === "unverified"));
    assert.equal(rejected[0]!.claimed_tool, "delete_repository");
    assert.equal(rejected[1]!.claimed_agent_role, "<unrecognized>");
    assert.equal(rejected[0]!.claimed_agent_role, "backend");
  } finally { w.cleanup(); }
});

test("rejected attempts cannot grow the trail without bound", async () => {
  const w = world({ maxRejections: 3 });
  try {
    for (let i = 0; i < 20; i++)
      await assert.rejects(w.execute({ request_id: "flood-" + i, signed_vp: VP }), code("unknown_request"));
    const records = w.records();
    assert.equal(records.filter(r => r.event === "authorization_rejected").length, 3);
    assert.equal(records.filter(r => r.event === "audit_rejections_suppressed").length, 1);
    assert.equal(w.audit.suppressedRejections, 17);
    assert.equal(w.audit.available, true);
  } finally { w.cleanup(); }
});

test("an unwritable trail fails closed: no Prepare, no Execute, no provider call", async () => {
  const w = world();
  try {
    const prepared = w.prepare();
    w.audit.close();
    await assert.rejects(w.execute({ request_id: prepared.request_id, signed_vp: VP }), code("audit_unavailable"));
    assert.throws(() => w.prepare(), code("audit_unavailable"));
    assert.equal(w.provider.calls, 0);
  } finally { w.cleanup(); }
});

test("if the authorization record cannot be persisted, the provider is not called", async () => {
  const w = world();
  try {
    const original = w.audit.emit.bind(w.audit);
    let broken = false;
    // The disk fails exactly when the pre-effect record is written.
    w.audit.emit = (event) => {
      if (event.event === "authorization_granted") { broken = true; w.audit.close(); }
      original(event);
    };
    const prepared = w.prepare();
    await assert.rejects(w.execute({ request_id: prepared.request_id, signed_vp: VP }), code("audit_unavailable"));
    assert.equal(broken, true);
    assert.equal(w.provider.calls, 0);
  } finally { w.cleanup(); }
});

test("requests refused at the HTTP layer are recorded as unverified transport rejections", async () => {
  const dir = mkdtempSync(join(tmpdir(), "acc-http-"));
  const audit = new DurableAuditSink({ directory: join(dir, "audit"), session_id: "s-http" });
  const runtime = new GatewayRuntime({
    bind_host: "127.0.0.1", bind_port: 0, prepare: config, verifier_mode: "core-rust",
    opa_url: "http://unused", opa_timeout_ms: 1000, provider_mode: "gitea", gitea_timeout_ms: 1000
  }, { verifier: new Verifier(), policy: new Policy(), executor: new Provider(), audit });
  const server = createGatewayHttpServer(runtime);
  await new Promise<void>(resolve => server.listen(0, "127.0.0.1", resolve));
  try {
    const base = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
    const bad = await fetch(base + "/v1/authorization/execute", { method: "POST", body: "{not json" });
    assert.equal(bad.status, 400);
    const unknown = await fetch(base + "/v1/authorization/execute", { method: "POST",
      body: JSON.stringify({ request_id: "req-x", signed_vp: VP }) });
    assert.equal(unknown.status, 404);
    const route = await fetch(base + "/v1/admin", { method: "POST", body: "{}" });
    assert.equal(route.status, 404);
    const records = readFileSync(audit.path, "utf8").trim().split("\n").map(l => JSON.parse(l));
    assert.deepEqual(records.map(r => [r.stage, r.reason]),
      [["transport", "invalid_json"], ["execute", "unknown_request"], ["transport", "not_found"]]);
    assert.ok(records.every(r => r.attribution === "unverified"));
  } finally {
    await new Promise(resolve => server.close(resolve));
    audit.close();
    rmSync(dir, { recursive: true, force: true });
  }
});

// --- Final consistency review: record-size limit and sink lifecycle ---

test("essential attribution survives the largest admissible record unchanged", async () => {
  const w = world();
  try {
    // Largest admissible inputs: a 2048-character path whose characters are
    // percent-encoded in the resource URI, and 4096-character identifiers.
    const segment = "\u00e9".repeat(203);
    const path = Array(10).fill(segment).join("/") + "/" + "\u00e9".repeat(8);
    assert.equal(path.length, 2048);
    const long = (p: string) => p + "x".repeat(4096 - p.length);
    w.verifier.identity = { presenter_id: long("did:ethr:0x7a69:"), credential_id: long("urn:child:"),
      issuer_id: long("did:ethr:0x7a69:i"), root_credential_id: long("urn:root:") };
    const prepared = w.prepare(prepareRead(path));
    await w.execute({ request_id: prepared.request_id, signed_vp: VP });
    const records = w.records();
    assert.deepEqual(records.map(r => r.event),
      ["authorization_prepared", "authorization_granted", "authorization_executed"]);
    for (const r of records.slice(1)) {
      assert.equal(r.diagnostics_omitted, undefined);
      assert.equal(r.record_reduced, undefined);
      assert.equal(r.resource_uri, prepared.required_permission.resource);
      assert.ok((r.resource_uri as string).length > 12_000);
      assert.deepEqual([r.presenter_id, r.credential_id, r.issuer_id, r.root_credential_id],
        Object.values(w.verifier.identity));
    }
    assert.equal(w.audit.available, true);
  } finally { w.cleanup(); }
});

test("an attributed record that cannot fit is never reduced: the provider is not called", async () => {
  const w = world();
  try {
    w.verifier.identity = { ...w.verifier.identity, credential_id: "urn:child:" + "x".repeat(600_000) };
    const prepared = w.prepare();
    await assert.rejects(w.execute({ request_id: prepared.request_id, signed_vp: VP }), code("audit_unavailable"));
    assert.equal(w.provider.calls, 0);
    assert.equal(w.audit.available, false);
    // No grant record without its attribution was written in its place.
    assert.deepEqual(w.records().map(r => r.event), ["authorization_prepared"]);
    assert.throws(() => w.prepare(), code("audit_unavailable"));
  } finally { w.cleanup(); }
});

test("oversized optional diagnostics are dropped, identities and operation kept", () => {
  const w = world();
  try {
    w.audit.emit({ event: "authorization_executed", timestamp: new Date(NOW).toISOString(),
      request_id: "req-d", task_id: "t", agent_role: "backend", tool: "read_file", operation: "read",
      resource_uri: "gitea://r", decision: "allow", reason: "ok", provider_result: "error",
      provider_error_detail: "e".repeat(600_000), attribution: "verified", presenter_id: PRESENTER,
      credential_id: CHILD, issuer_id: ORCHESTRATOR, root_credential_id: ROOT } as never);
    const [r] = w.records();
    assert.equal(r!.diagnostics_omitted, true);
    assert.equal(r!.provider_error_detail, undefined);
    assert.deepEqual([r!.presenter_id, r!.credential_id, r!.issuer_id, r!.root_credential_id, r!.request_id,
      r!.operation, r!.resource_uri], [PRESENTER, CHILD, ORCHESTRATOR, ROOT, "req-d", "read", "gitea://r"]);
    // Unauthenticated rejections are reduced to their bounded essentials.
    w.audit.emit({ event: "authorization_rejected", timestamp: new Date(NOW).toISOString(), stage: "execute",
      reason: "unknown_request", status: 404, attribution: "unverified",
      claimed_tool: "x".repeat(600_000) } as never);
    const reduced = w.records().at(-1)!;
    assert.equal(reduced.record_reduced, true);
    assert.equal(reduced.reason, "unknown_request");
    assert.equal(reduced.claimed_tool, undefined);
    assert.equal(w.audit.available, true);
  } finally { w.cleanup(); }
});

test("close() refuses new requests at once and closes the file", async () => {
  const w = world();
  try {
    const prepared = w.prepare();
    w.audit.close();
    assert.equal(w.audit.open, false);
    assert.equal(w.audit.available, false);
    await assert.rejects(w.execute({ request_id: prepared.request_id, signed_vp: VP }), code("audit_unavailable"));
    assert.throws(() => w.prepare(), code("audit_unavailable"));
    assert.equal(w.provider.calls, 0);
  } finally { w.cleanup(); }
});

test("close() during an admitted operation keeps the trail open until its outcome is recorded", async () => {
  const w = world();
  try {
    let open!: () => void;
    w.provider.gate = new Promise(resolve => { open = resolve; });
    const prepared = w.prepare();
    const running = w.execute({ request_id: prepared.request_id, signed_vp: VP });
    while (w.provider.calls === 0) await new Promise(r => setImmediate(r));
    w.audit.close(); // session cleanup while the provider call is in flight
    assert.equal(w.audit.open, true);
    assert.equal(w.audit.inflight, 1);
    assert.throws(() => w.prepare(), code("audit_unavailable"));
    open();
    await running;
    assert.equal(w.audit.open, false);
    const last = w.records().at(-1)!;
    assert.equal(last.event, "authorization_executed");
    assert.equal(last.execution_outcome, "executed");
    assert.equal(last.presenter_id, PRESENTER);
  } finally { w.cleanup(); }
});
