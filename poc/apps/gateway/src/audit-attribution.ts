/**
 * Accountability helpers (docs/ACCOUNTABILITY.md).
 *
 * Authenticated attribution comes ONLY from the trusted verifier result
 * (`VerifiedDelegation`, Rust-verified VP whose ancestors are bound by the
 * issuers' signatures) and from Gateway-owned request state. Values received
 * from a caller before verification are recorded, if at all, as bounded and
 * sanitized claims and are never labelled verified.
 */
import { GatewayError } from "./errors.ts";
import type {
  AuditSink, PreparedRequestRecord, RejectedAuditEvent, VerifiedAttribution, VerifiedDelegation
} from "./types.ts";

/** Verified attribution of one VP verification (no permissions, no VP). */
export function verifiedAttribution(verified: VerifiedDelegation): VerifiedAttribution {
  return {
    attribution: "verified",
    presenter_id: verified.presenter_id,
    credential_id: verified.credential_id,
    issuer_id: verified.issuer_id,
    ...(verified.root_credential_id === undefined
      ? {} : { root_credential_id: verified.root_credential_id }),
    chain_depth: verified.hierarchy_depth,
    disclosed_permission_count: verified.permissions.length
  };
}

/**
 * The Gateway-owned context of a prepared request: session binding digest
 * and Engineer-plan Task identifier (authority-only), never caller input.
 */
export function recordContext(record: PreparedRequestRecord): {
  authority_digest?: string; plan_task_id?: string;
} {
  return {
    ...(record.authority_only_digest ? { authority_digest: record.authority_only_digest } : {}),
    ...(record.authority_only_plan_task_id ? { plan_task_id: record.authority_only_plan_task_id } : {})
  };
}

const SAFE_ID = /^[A-Za-z0-9._:@/#%+=-]{1,160}$/u;

/**
 * Untrusted identifier for an audit record: kept only if it is a short,
 * single-token value; otherwise replaced by a marker with its length, so a
 * malformed input can neither inject lines nor grow the log.
 */
export function untrustedId(value: unknown): string {
  if (typeof value === "string" && SAFE_ID.test(value)) return value;
  if (typeof value === "string") return `<invalid:${Math.min(value.length, 9_999_999)}>`;
  return `<${value === null ? "null" : Array.isArray(value) ? "array" : typeof value}>`;
}

/** Untrusted enumerated value: kept only if it belongs to `allowed`. */
export function untrustedEnum(value: unknown, allowed: readonly string[]): string {
  return typeof value === "string" && allowed.includes(value) ? value : "<unrecognized>";
}

/** Sinks that persist records may become unavailable (durable sink). */
export interface AvailabilityAwareSink extends AuditSink {
  readonly available: boolean;
}

function availability(sink: AuditSink): boolean {
  const value = (sink as Partial<AvailabilityAwareSink>).available;
  return value === undefined ? true : value === true;
}

/**
 * Fail closed when the audit trail cannot be written: no new authorization
 * is processed, so no effect can exist without its attribution record.
 */
export function assertAuditAvailable(sink: AuditSink): void {
  if (!availability(sink))
    throw new GatewayError(503, "audit_unavailable",
      "Authorization audit trail is unavailable; requests are refused");
}

/**
 * Hold the sink for one admitted operation until its outcome is recorded
 * (a closing sink keeps its file open until every hold is released).
 */
export function holdAudit(sink: AuditSink): () => void {
  const lifecycle = sink as Partial<{ acquire(): void; release(): void }>;
  if (typeof lifecycle.acquire !== "function" || typeof lifecycle.release !== "function") return () => {};
  lifecycle.acquire();
  let released = false;
  return () => { if (!released) { released = true; lifecycle.release!(); } };
}

/** True if the sink accepted and persisted every record emitted so far. */
export function auditAvailable(sink: AuditSink): boolean {
  return availability(sink);
}

const AUDITED = new WeakSet<object>();

/** Mark an error as already recorded (avoids duplicate records upstream). */
export function markAudited(error: unknown): void {
  if (error !== null && typeof error === "object") AUDITED.add(error);
}
export function isAudited(error: unknown): boolean {
  return error !== null && typeof error === "object" && AUDITED.has(error);
}
const KNOWN_ROLES: readonly string[] = [
  "orchestrator", "backend", "frontend", "docs", "data", "devops", "test"
];

/**
 * Record a refused Prepare (single, read batch, write batch, composite) with
 * bounded caller claims only. An error already recorded by a nested Prepare
 * (batch items use the single Prepare) is not recorded twice.
 */
export function recordRejection(
  stage: RejectedAuditEvent["stage"], raw: unknown, error: unknown, sink: AuditSink,
  nowMs: number, extra: Partial<RejectedAuditEvent> = {}
): void {
  if (error !== null && typeof error === "object") {
    if (AUDITED.has(error)) return;
    AUDITED.add(error);
  }
  const body = raw !== null && typeof raw === "object" && !Array.isArray(raw)
    ? raw as Record<string, unknown> : undefined;
  const code = error instanceof GatewayError ? error.code : `${stage}_rejected`;
  const status = error instanceof GatewayError ? error.statusCode : 400;
  // Gateway-generated reason text, single line and bounded (owner-only record).
  const detail = error instanceof Error && !(error instanceof GatewayError)
    ? error.message.replace(/[\u0000-\u001f\u007f]+/gu, " ").slice(0, 160) : undefined;
  sink.emit({
    event: "authorization_rejected", timestamp: new Date(nowMs).toISOString(),
    stage, reason: code, status, attribution: "unverified",
    ...(detail ? { detail } : {}),
    ...(body && "request_id" in body ? { request_id: untrustedId(body.request_id) } : {}),
    ...(body && "task_id" in body ? { claimed_task_id: untrustedId(body.task_id) } : {}),
    ...(body && "agent_role" in body
      ? { claimed_agent_role: untrustedEnum(body.agent_role, KNOWN_ROLES) } : {}),
    ...(body && "tool" in body ? { claimed_tool: untrustedId(body.tool) } : {}),
    ...extra
  });
}
