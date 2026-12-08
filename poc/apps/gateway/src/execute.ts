import {TrustedAuthorityOnlyBranchExecutor} from './trusted-authority-only-branch-executor.ts';
import { GiteaExecutor } from "./gitea-executor.ts";
import { OpaPolicyClient } from "./policy-client.ts";
import {TrustedAuthorityOnlyGiteaMutationExecutor}
 from "./trusted-authority-only-mutation-executor.ts";
import {TrustedAuthorityOnlyGiteaCreateExecutor}
 from "./trusted-authority-only-create-executor.ts";
import {TrustedAuthorityOnlyRunnerExecutor,AuthenticatedRunnerFailure}
 from "./trusted-authority-only-runner-executor.ts";
import {TrustedAuthorityOnlyPullRequestExecutor}
 from "./trusted-authority-only-pull-request-executor.ts";
import {DirectCoreRustVerifier} from "./direct-core-verifier.ts";
import {giteaPermissionCovers,isProjectTestCreateGrant}
 from "../../../packages/plan-contracts/src/gitea-permission-containment.mjs";
import { performance } from "node:perf_hooks";
import {
  GatewayError,
  PolicyUnavailableError,
  ProviderConflictError,
  ProviderNotFoundError,
  ProviderOperationUnavailableError,
  ProviderUnavailableError,
  VerificationRejectedError,
  VerificationUnavailableError
} from "./errors.ts";
import { buildPolicyInput } from "./policy-input.ts";
import type { TrustedPlanningRevisions } from "./planning-revisions.ts";
import type { TrustedAuthorityOnlyGatewayAdmissions } from "./trusted-authority-only-admissions.ts";
import type { TrustedGatewayGiteaReadEvidencePublisher }
 from "./trusted-authority-only-gitea-publisher.ts";
import { InMemoryRequestStore } from "./prepare.ts";
import { TrustedReadBatchStore, verifyReadBatchItem } from "./trusted-read-batch.ts";
import { TrustedWriteBatchStore, verifyWriteBatchItem } from "./trusted-write-batch.ts";
import { TrustedAuthorityOnlyWriteSetExecutor } from "./trusted-authority-only-write-set-executor.ts";
import {
  assertAuditAvailable, auditAvailable, holdAudit, markAudited, recordContext, untrustedId, verifiedAttribution
} from "./audit-attribution.ts";
import type {
  AuditSink,
  ExecuteAuditEvent,
  ExecutionOutcome,
  RejectedAuditEvent,
  VerifiedAttribution,
  ExecuteAuthorizationRequest,
  ExecuteAuthorizationResponse,
  ExecutionPort,
  ExecutionResult,
  GatewayRepositoryConfig,
  Permission,
  PolicyDecision,
  PolicyPort,
  PreparedRequestRecord,
  VerifierPort,
  VerifiedDelegation
} from "./types.ts";
import {APPLICATION_ROLES} from "../../../packages/plan-contracts/src/agent-roles.mjs";

type JsonObject = Record<string, unknown>;

function validateExecuteRequest(raw: unknown): ExecuteAuthorizationRequest {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new GatewayError(400, "invalid_request", "execute request must be an object");
  }
  const value = raw as JsonObject;
  const keys = Object.keys(value);
  if (
    keys.some((key) => !["request_id", "signed_vp"].includes(key)) ||
    !("request_id" in value) ||
    !("signed_vp" in value)
  ) {
    throw new GatewayError(
      400,
      "invalid_request",
      "execute request accepts only request_id and signed_vp"
    );
  }
  if (typeof value.request_id !== "string" || value.request_id.trim().length === 0) {
    throw new GatewayError(400, "invalid_request", "request_id cannot be empty");
  }
  if (typeof value.signed_vp !== "string" || value.signed_vp.trim().length === 0) {
    throw new GatewayError(400, "invalid_request", "signed_vp cannot be empty");
  }
  if (value.signed_vp.length > 2_000_000) {
    throw new GatewayError(413, "vp_too_large", "signed_vp exceeds 2 MiB");
  }
  return {
    request_id: value.request_id,
    signed_vp: value.signed_vp
  };
}

function includesPermission(permissions: Permission[], required: Permission): boolean {
  return permissions.some(
    (permission) =>
      permission.resource === required.resource &&
      permission.operation === required.operation
  );
}

function validateVerifiedDelegation(
  verified: VerifiedDelegation,
  record: PreparedRequestRecord,
  allowVerifiedScope:boolean
): void {
  if (!includesPermission(verified.permissions, record.required_permission)&&
      !(allowVerifiedScope&&verified.permissions.some(
        p=>giteaPermissionCovers(p,record.required_permission)))) {
    throw new VerificationUnavailableError(
      "Verifier response did not contain the required permission"
    );
  }
}

function elapsed(start: number, durationNow: () => number): number {
  return Math.max(0, durationNow() - start);
}


/** Bounded single-line message for the OWNER audit sink only. */
function providerErrorDetail(error: unknown): string {
  const text = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
  return text.replace(/[\r\n\t]+/gu, " ").slice(0, 300);
}
/** Outcome of an emitted Execute decision, from its provider result. */
function outcomeOf(event: Pick<ExecuteAuditEvent, "provider_result" | "reason">): ExecutionOutcome {
  if (event.provider_result === "not_called") return "not_executed";
  if (event.provider_result === "success") return "executed";
  // Tests ran on the signed HEAD and failed: an executed, authenticated outcome.
  if (event.reason === "tests_failed") return "executed";
  if (event.reason === "provider_conflict" || event.reason === "provider_not_found" ||
      event.reason === "provider_operation_unavailable") return "failed";
  return "uncertain";
}

/**
 * Record a request refused before its own presentation was verified. Only
 * bounded, sanitized caller values; Gateway-owned values of a known record;
 * never the VP or the challenge.
 */
function rejectExecute(
  raw: unknown, error: unknown, dependencies: ExecuteDependencies, nowMs: number,
  record?: PreparedRequestRecord
): void {
  const code = error instanceof GatewayError ? error.code : "execute_rejected";
  const status = error instanceof GatewayError ? error.statusCode : 500;
  const body = raw !== null && typeof raw === "object" && !Array.isArray(raw)
    ? raw as JsonObject : undefined;
  const vp = typeof body?.signed_vp === "string" ? body.signed_vp : undefined;
  const event: RejectedAuditEvent = {
    event: "authorization_rejected", timestamp: new Date(nowMs).toISOString(),
    stage: "execute", reason: code, status, attribution: "unverified",
    ...(body && "request_id" in body ? { request_id: untrustedId(body.request_id) } : {}),
    ...(record ? {
      task_id: record.task_id, agent_role: record.agent_role, tool: record.request.tool,
      resource_uri: record.required_permission.resource,
      operation: record.required_permission.operation, ...recordContext(record),
      ...(record.verified_attribution ? { original: record.verified_attribution } : {})
    } : {}),
    ...(vp === undefined ? {} : { vp_size_bytes: Buffer.byteLength(vp, "utf8") })
  };
  markAudited(error);
  dependencies.audit.emit(event);
}

export interface ExecuteDependencies {
  store: InMemoryRequestStore;
  audit: AuditSink;
  verifier: VerifierPort;
  policy: PolicyPort;
  repository: GatewayRepositoryConfig;
  executor: ExecutionPort;
  planningRevisions?: TrustedPlanningRevisions;
  authorityOnlyAdmissions?: TrustedAuthorityOnlyGatewayAdmissions;
  /** Owner-only result publisher, required for opt-in authority-only reads. */
  authorityOnlyReceiptWriter?: TrustedGatewayGiteaReadEvidencePublisher;
  /** Owner-only opt-in for one durably reserved Gitea read per Task. */
  authorityOnlyReadEnabled?: boolean;
  /** Owner-only, opt-in atomic HEAD-CAS mutation; never the legacy PUT. */
  authorityOnlyMutationExecutor?:TrustedAuthorityOnlyGiteaMutationExecutor;
  authorityOnlyMutationEnabled?:boolean;
  /** Explicit original owner create HEAD-CAS; never legacy POST. */
  authorityOnlyCreateExecutor?:TrustedAuthorityOnlyGiteaCreateExecutor;
  authorityOnlyCreateEnabled?:boolean;
  /** Opt-in owner-controlled native Test Runner; never the legacy Runner. */
  authorityOnlyRunnerExecutor?:TrustedAuthorityOnlyRunnerExecutor;
  authorityOnlyRunnerEnabled?:boolean;
  authorityOnlyBranchExecutor?:TrustedAuthorityOnlyBranchExecutor;
  authorityOnlyBranchEnabled?:boolean;
  authorityOnlyPullRequestExecutor?:TrustedAuthorityOnlyPullRequestExecutor;
  authorityOnlyPullRequestEnabled?:boolean;
  /** Batch reads: owner-only store of operational read batches (one VP per batch). */
  readBatches?: TrustedReadBatchStore;
  /** Write sets (opt-in): write-set batches and their one-shot publisher. */
  writeBatches?: TrustedWriteBatchStore;
  authorityOnlyWriteSetExecutor?: TrustedAuthorityOnlyWriteSetExecutor;
  nowMs?: () => number;
  durationNowMs?: () => number;
  signal?: AbortSignal;
}

export async function executeAuthorization(
  raw: unknown,
  dependencies: ExecuteDependencies
): Promise<ExecuteAuthorizationResponse> {
  try {
    return await executeAuthorizationOnce(raw, dependencies);
  } catch (error) {
    // Batch reads fail-closed: a failed Execute of ANY item of a read batch
    // (verification, OPA, binding, provider, receipt, replay) terminates the
    // batch, so no later item can reuse its verified VP.
    if (dependencies.readBatches instanceof TrustedReadBatchStore)
      dependencies.readBatches.failForRequest(
        (raw as { request_id?: unknown } | null)?.request_id);
    // Write sets: same fail-closed rule; the admissions classify the write-set
    // from their own state (never "failed" once the CAS request was sent).
    if (dependencies.writeBatches instanceof TrustedWriteBatchStore)
      dependencies.writeBatches.failForRequest(
        (raw as { request_id?: unknown } | null)?.request_id);
    throw error;
  }
}

async function executeAuthorizationOnce(
  raw: unknown,
  dependencies: ExecuteDependencies
): Promise<ExecuteAuthorizationResponse> {
  // No request is processed while its audit record could not be written.
  assertAuditAvailable(dependencies.audit);
  // Keep the trail open until this request's outcome is recorded.
  const release = holdAudit(dependencies.audit);
  try {
    return await executeAdmitted(raw, dependencies);
  } finally {
    release();
  }
}

async function executeAdmitted(
  raw: unknown,
  dependencies: ExecuteDependencies
): Promise<ExecuteAuthorizationResponse> {
  try {
    assertExecutionBindings(dependencies);
  } catch (error) {
    rejectExecute(raw, error, dependencies, (dependencies.nowMs ?? Date.now)());
    throw error;
  }
  let request: ExecuteAuthorizationRequest;
  try {
    request = validateExecuteRequest(raw);
  } catch (error) {
    rejectExecute(raw, error, dependencies, (dependencies.nowMs ?? Date.now)());
    throw error;
  }
  try {
    return await executeValidatedAuthorization(raw, request, dependencies);
  } catch (error) {
    // Every refusal of a known request is recorded inside (decision or
    // rejection event); never record it again at the transport layer.
    markAudited(error);
    throw error;
  }
}

function assertExecutionBindings(dependencies: ExecuteDependencies): void {
  if(dependencies.authorityOnlyAdmissions&&
     dependencies.planningRevisions)
    throw new GatewayError(403,"authority_only_binding_denied",
      "Authority-only and legacy Gateway modes cannot share provider effects");
  if(dependencies.authorityOnlyRunnerExecutor&&
     (!dependencies.authorityOnlyAdmissions||
      !dependencies.authorityOnlyRunnerExecutor.isForAdmissions(
       dependencies.authorityOnlyAdmissions)))
    throw new GatewayError(403,"authority_only_binding_denied",
      "Runner Test Agent owner differs from trusted Gateway authority");
  if(dependencies.authorityOnlyMutationExecutor&&
     (!dependencies.authorityOnlyAdmissions||
      !dependencies.authorityOnlyMutationExecutor.isForAdmissions(
       dependencies.authorityOnlyAdmissions)))
    throw new GatewayError(403,"authority_only_binding_denied",
      "Atomic mutation owner differs from trusted Gateway authority");
  if(dependencies.authorityOnlyCreateExecutor&&
     (!dependencies.authorityOnlyAdmissions||
      !(dependencies.authorityOnlyCreateExecutor instanceof
       TrustedAuthorityOnlyGiteaCreateExecutor)||
      !TrustedAuthorityOnlyGiteaCreateExecutor.prototype.isForAdmissions.call(
       dependencies.authorityOnlyCreateExecutor,
       dependencies.authorityOnlyAdmissions)))
    throw new GatewayError(403,"authority_only_binding_denied",
      "Create CAS executor differs from original native Gateway authority");
  if(dependencies.authorityOnlyBranchExecutor&&
     (!dependencies.authorityOnlyAdmissions||
      !TrustedAuthorityOnlyBranchExecutor.isNativeForAdmissions(
       dependencies.authorityOnlyBranchExecutor,dependencies.authorityOnlyAdmissions)))
    throw new GatewayError(403,"authority_only_binding_denied","branch owner differs from original Gateway");
  if(dependencies.authorityOnlyPullRequestExecutor&&
     (!dependencies.authorityOnlyAdmissions||
      !TrustedAuthorityOnlyPullRequestExecutor.isNativeForAdmissions(
       dependencies.authorityOnlyPullRequestExecutor,dependencies.authorityOnlyAdmissions)))
    throw new GatewayError(403,"authority_only_binding_denied",
      "PR executor differs from original Gateway authority");
  if(dependencies.authorityOnlyReceiptWriter&&
     (!dependencies.authorityOnlyAdmissions||
      !dependencies.authorityOnlyReceiptWriter.isForAdmissions(
       dependencies.authorityOnlyAdmissions)))
    throw new GatewayError(403,"authority_only_binding_denied",
      "Gateway receipt writer must belong to the exact trusted admission instance");
}

async function executeValidatedAuthorization(
  raw: unknown,
  request: ExecuteAuthorizationRequest,
  dependencies: ExecuteDependencies
): Promise<ExecuteAuthorizationResponse> {
  const nowMs = (dependencies.nowMs ?? Date.now)();
  const durationNow = dependencies.durationNowMs ?? (() => performance.now());
  const totalStarted = durationNow();

  const record = dependencies.store.get(request.request_id);
  if (!record) {
    const error = new GatewayError(404, "unknown_request", "Prepared authorization request was not found");
    rejectExecute(raw, error, dependencies, nowMs);
    throw error;
  }
  const provider =
    dependencies.executor.providerFor?.(record) ?? dependencies.executor.provider;
  if (record.consumed) {
    // The replaying party is NOT authenticated: its VP is not verified. The
    // original verified operation, if any, is attached as `original`.
    const error = new GatewayError(409, "replay_detected", "Prepared authorization request was already consumed");
    rejectExecute(raw, error, dependencies, nowMs, record);
    throw error;
  }

  record.consumed = true;

  // Every decision event of this request carries the Gateway-owned context
  // and, once verified, the authenticated attribution; never VP or challenge.
  const context = recordContext(record);
  let attribution: VerifiedAttribution | undefined;
  const emit = (event: ExecuteAuditEvent): void => {
    dependencies.audit.emit({
      ...event, ...context,
      ...(attribution ?? { attribution: "unverified" as const }),
      execution_outcome: event.execution_outcome ?? outcomeOf(event)
    });
  };

  if (nowMs >= record.expires_at_ms) {
    emit({
      event: "authorization_executed",
      timestamp: new Date(nowMs).toISOString(),
      request_id: record.request_id,
      task_id: record.task_id,
      agent_role: record.agent_role,
      tool: record.request.tool,
      resource_uri: record.required_permission.resource,
      operation: record.required_permission.operation,
      decision: "deny",
      reason: "expired_request",
      verification_ms: 0,
      opa_ms: 0,
      policy_decision: "not_evaluated",
      provider_ms: 0,
      provider_result: "not_called",
      total_ms: elapsed(totalStarted, durationNow),
      vp_size_bytes: Buffer.byteLength(request.signed_vp, "utf8"),
      provider
    });
    throw new GatewayError(410, "expired_request", "Prepared authorization request has expired");
  }

  // Durable record of the authorization BEFORE the provider is called; if it
  // cannot be persisted, the provider is not called (fail closed).
  const granted = (policyVersion: string | undefined, target: "mock" | "gitea" | "runner"): void => {
    dependencies.audit.emit({
      event: "authorization_granted", timestamp: new Date(nowMs).toISOString(),
      request_id: record.request_id, task_id: record.task_id, agent_role: record.agent_role,
      tool: record.request.tool, resource_uri: record.required_permission.resource,
      operation: record.required_permission.operation,
      ...(policyVersion === undefined ? {} : { policy_version: policyVersion }),
      provider: target, ...context, ...batchAudit,
      ...(record.pinned_revision ? { pinned_revision: record.pinned_revision } : {}),
      ...(attribution ?? {})
    } as never);
    if (!auditAvailable(dependencies.audit))
      throw new GatewayError(503, "audit_unavailable",
        "Authorization audit record could not be persisted; the operation was not executed");
  };
  const verificationStarted = durationNow();
  let verified: VerifiedDelegation;
  // Batch reads: a record created by prepareReadBatch is verified once per batch
  // (multi-permission VP over all Gateway-derived permissions), then the
  // SAME byte-identical VP result is reused; OPA/binding stay per record.
  const readBatch = dependencies.readBatches instanceof TrustedReadBatchStore
    ? dependencies.readBatches.forRequest(record.request_id) : undefined;
  let batchAudit: { read_batch_id?: string; write_batch_id?: string;
    batch_verification?: "performed" | "reused" } = {};
  const writeBatch = dependencies.writeBatches instanceof TrustedWriteBatchStore
    ? dependencies.writeBatches.forRequest(record.request_id) : undefined;
  try {
    if (writeBatch) {
      if (!record.authority_only_digest || !dependencies.authorityOnlyAdmissions ||
          dependencies.authorityOnlyAdmissions.batchWritesEnabled !== true ||
          !(dependencies.verifier instanceof DirectCoreRustVerifier) ||
          !(dependencies.authorityOnlyWriteSetExecutor instanceof TrustedAuthorityOnlyWriteSetExecutor) ||
          !dependencies.authorityOnlyWriteSetExecutor.isForAdmissions(dependencies.authorityOnlyAdmissions) ||
          dependencies.planningRevisions)
        throw new VerificationRejectedError("Write batches require the native authority-only write-set path");
      const result = await verifyWriteBatchItem(writeBatch, record, request.signed_vp,
        dependencies.verifier, nowMs);
      verified = result.verified;
      batchAudit = { write_batch_id: result.batch_id, batch_verification: result.batch_verification };
    } else if (readBatch) {
      if (!record.authority_only_digest || !dependencies.authorityOnlyAdmissions ||
          dependencies.authorityOnlyReadEnabled !== true ||
          !(dependencies.verifier instanceof DirectCoreRustVerifier) ||
          dependencies.planningRevisions)
        throw new VerificationRejectedError("Read batches require the native authority-only read path");
      const result = await verifyReadBatchItem(readBatch, record, request.signed_vp,
        dependencies.verifier, nowMs);
      verified = result.verified;
      batchAudit = { read_batch_id: result.batch_id, batch_verification: result.batch_verification };
    } else verified = await dependencies.verifier.verify({
      presenter: record.agent_role,
      audience: record.audience,
      challenge: record.challenge,
      required_permission: record.required_permission,
      signed_vp: request.signed_vp
    });
    // Scope expansion is confined to the authority-only read flow.
    // The concrete native Rust verifier must have explicitly verified the
    // required leaf against a signed directory grant and its chain.
    validateVerifiedDelegation(verified, record,
      dependencies.verifier instanceof DirectCoreRustVerifier&&
      dependencies.verifier.allowsGiteaScopeCoverage&&
      (
        // Existing authority-only signed Task read, unchanged.
        (!!record.authority_only_digest&&
         dependencies.authorityOnlyReadEnabled===true&&
         dependencies.authorityOnlyAdmissions!==undefined&&
         record.request.tool==="read_file")||
        // Separately bounded ORIGINAL preliminary Planning Root.
        // No operational-approved Task can inherit this ancestor scope.
        (!!record.pinned_revision&&
         dependencies.planningRevisions!==undefined&&
         dependencies.authorityOnlyAdmissions===undefined&&
         record.agent_role==="orchestrator"&&
         (record.request.tool==="read_file"||
          record.request.tool==="list_directory"))
      ));
  } catch (error) {
    const verificationMs = elapsed(verificationStarted, durationNow);
    const unavailable = error instanceof VerificationUnavailableError;
    const reason = unavailable ? "verifier_unavailable" : "verification_rejected";
    emit({
      event: "authorization_executed",
      timestamp: new Date(nowMs).toISOString(),
      request_id: record.request_id,
      task_id: record.task_id,
      agent_role: record.agent_role,
      tool: record.request.tool,
      resource_uri: record.required_permission.resource,
      operation: record.required_permission.operation,
      decision: "deny",
      reason,
      verification_ms: verificationMs,
      opa_ms: 0,
      policy_decision: "not_evaluated",
      provider_ms: 0,
      provider_result: "not_called",
      total_ms: elapsed(totalStarted, durationNow),
      vp_size_bytes: Buffer.byteLength(request.signed_vp, "utf8"),
      provider
    });

    if (unavailable) {
      throw new GatewayError(503, reason, "Delegation verification is unavailable");
    }
    if (error instanceof VerificationRejectedError) {
      throw new GatewayError(403, reason, "Delegation proof was rejected");
    }
    throw new GatewayError(503, reason, "Delegation verification failed closed");
  }

  const verificationMs = elapsed(verificationStarted, durationNow);
  // Authenticated attribution: presenter, presented credential, its issuer
  // and the Root of its signed issuance chain, from the verifier result only.
  attribution = verifiedAttribution(verified);
  record.verified_attribution = attribution;
  const policyInput = buildPolicyInput(record, dependencies.repository, verified);
  const opaStarted = durationNow();
  let policyDecision: PolicyDecision;
  try {
    policyDecision = await dependencies.policy.evaluate(policyInput);
  } catch (error) {
    const opaMs = elapsed(opaStarted, durationNow);
    emit({
      event: "authorization_executed",
      timestamp: new Date(nowMs).toISOString(),
      request_id: record.request_id,
      task_id: record.task_id,
      agent_role: record.agent_role,
      tool: record.request.tool,
      resource_uri: record.required_permission.resource,
      operation: record.required_permission.operation,
      decision: "deny",
      reason: "policy_unavailable",
      verification_ms: verificationMs,
      opa_ms: opaMs,
      policy_decision: "error",
      provider_ms: 0,
      provider_result: "not_called",
      total_ms: elapsed(totalStarted, durationNow),
      vp_size_bytes: Buffer.byteLength(request.signed_vp, "utf8"),
      chain_depth: verified.hierarchy_depth,
      disclosed_permission_count: verified.permissions.length,
      provider
    });
    if (error instanceof PolicyUnavailableError) {
      throw new GatewayError(503, "policy_unavailable", "OPA policy evaluation is unavailable");
    }
    throw new GatewayError(503, "policy_unavailable", "OPA policy evaluation failed closed");
  }

  const opaMs = elapsed(opaStarted, durationNow);
  if (!policyDecision.allow) {
    emit({
      event: "authorization_executed",
      timestamp: new Date(nowMs).toISOString(),
      request_id: record.request_id,
      task_id: record.task_id,
      agent_role: record.agent_role,
      tool: record.request.tool,
      resource_uri: record.required_permission.resource,
      operation: record.required_permission.operation,
      decision: "deny",
      reason: "policy_denied",
      verification_ms: verificationMs,
      opa_ms: opaMs,
      policy_decision: "deny",
      policy_version: policyDecision.policy_version,
      provider_ms: 0,
      provider_result: "not_called",
      total_ms: elapsed(totalStarted, durationNow),
      vp_size_bytes: Buffer.byteLength(request.signed_vp, "utf8"),
      chain_depth: verified.hierarchy_depth,
      disclosed_permission_count: verified.permissions.length,
      provider
    });
    throw new GatewayError(403, "policy_denied", "Workflow policy denied the operation");
  }

  // Write sets: a write-set item is bound by the admissions to the staged
  // write-set (canonical order, exact VP scope, digest, batch). Only the
  // LAST validated item publishes, through the one-shot write-set executor.
  if (writeBatch) {
    const admissions = dependencies.authorityOnlyAdmissions!;
    let binding: ReturnType<TrustedAuthorityOnlyGatewayAdmissions["assertTrustedWriteSetItemBinding"]>;
    try {
      binding = admissions.assertTrustedWriteSetItemBinding(record, verified,
        writeBatch.write_set_digest!, writeBatch.batch_id);
    } catch {
      emit({
        event: "authorization_executed", timestamp: new Date(nowMs).toISOString(),
        request_id: record.request_id, task_id: record.task_id, agent_role: record.agent_role,
        tool: record.request.tool, resource_uri: record.required_permission.resource,
        operation: record.required_permission.operation, decision: "deny",
        reason: "authority_only_execution_not_enabled", verification_ms: verificationMs,
        opa_ms: opaMs, policy_decision: "allow", policy_version: policyDecision.policy_version,
        provider_ms: 0, provider_result: "not_called", total_ms: elapsed(totalStarted, durationNow),
        vp_size_bytes: Buffer.byteLength(request.signed_vp, "utf8"), ...batchAudit, provider
      });
      throw new GatewayError(403, "authority_only_execution_not_enabled",
        "Write-set item is not bound to the staged write-set");
    }
    if (!binding.validated_all) {
      emit({
        event: "authorization_executed", timestamp: new Date(nowMs).toISOString(),
        request_id: record.request_id, task_id: record.task_id, agent_role: record.agent_role,
        tool: record.request.tool, resource_uri: record.required_permission.resource,
        operation: record.required_permission.operation, decision: "allow",
        reason: "verified_policy_allowed_write_set_item_staged", verification_ms: verificationMs,
        opa_ms: opaMs, policy_decision: "allow", policy_version: policyDecision.policy_version,
        provider_ms: 0, provider_result: "not_called", total_ms: elapsed(totalStarted, durationNow),
        vp_size_bytes: Buffer.byteLength(request.signed_vp, "utf8"),
        chain_depth: verified.hierarchy_depth, disclosed_permission_count: verified.permissions.length,
        ...batchAudit, provider
      });
      return {
        request_id: record.request_id, decision: "allow", verified_delegation: verified,
        policy: policyDecision,
        execution: { provider: "gitea", performed: false, tool: record.request.tool,
          write_set_item_validated: true, write_batch_id: writeBatch.batch_id,
          sequence: binding.sequence } as never
      };
    }
    const records = writeBatch.request_ids.map(id => dependencies.store.get(id)!);
    granted(policyDecision.policy_version, "gitea");
    const providerStarted = durationNow();
    try {
      const published = await dependencies.authorityOnlyWriteSetExecutor!.publishAfterVerifiedRustOpa({
        batch: writeBatch, records, policy: policyDecision, verified });
      emit({
        event: "authorization_executed", timestamp: new Date(nowMs).toISOString(),
        request_id: record.request_id, task_id: record.task_id, agent_role: record.agent_role,
        tool: record.request.tool, resource_uri: record.required_permission.resource,
        operation: record.required_permission.operation, decision: "allow",
        reason: "verified_policy_allowed_gitea_write_set_published", verification_ms: verificationMs,
        opa_ms: opaMs, policy_decision: "allow", policy_version: policyDecision.policy_version,
        // The strict second verification is authorization cost, not provider time.
        provider_ms: Math.max(0, elapsed(providerStarted, durationNow) - published.reverification_ms),
        provider_result: "success",
        total_ms: elapsed(totalStarted, durationNow),
        vp_size_bytes: Buffer.byteLength(request.signed_vp, "utf8"),
        chain_depth: verified.hierarchy_depth, disclosed_permission_count: verified.permissions.length,
        provider_commit_sha: published.commit_sha, ...batchAudit,
        write_set_digest: published.write_set_digest, write_set_reverified: published.reverified,
        write_set_reverification_ms: published.reverification_ms,
        provider: "gitea"
      } as never);
      return { request_id: record.request_id, decision: "allow", verified_delegation: verified,
        policy: policyDecision, execution: published as never };
    } catch (error) {
      const conflict = error instanceof ProviderConflictError;
      // The admissions' write-set phase is authoritative: "published" means
      // the commit is on the branch even if its evidence could not be sealed.
      const phase = record.authority_only_plan_task_id
        ? admissions.writeSetPhase(record.authority_only_plan_task_id) : undefined;
      const writeSetOutcome: ExecutionOutcome | undefined =
        phase === "published" ? "executed" : phase === "failed" ? "failed" : undefined;
      emit({
        ...(writeSetOutcome ? { execution_outcome: writeSetOutcome } : {}),
        ...(phase ? { write_set_phase: phase } : {}),
        event: "authorization_executed", timestamp: new Date(nowMs).toISOString(),
        request_id: record.request_id, task_id: record.task_id, agent_role: record.agent_role,
        tool: record.request.tool, resource_uri: record.required_permission.resource,
        operation: record.required_permission.operation, decision: "allow",
        reason: conflict ? "provider_conflict" : "provider_unavailable", verification_ms: verificationMs,
        opa_ms: opaMs, policy_decision: "allow", policy_version: policyDecision.policy_version,
        provider_ms: elapsed(providerStarted, durationNow), provider_result: "error",
        total_ms: elapsed(totalStarted, durationNow),
        vp_size_bytes: Buffer.byteLength(request.signed_vp, "utf8"),
        provider_error_detail: providerErrorDetail(error), ...batchAudit, provider
      });
      if (conflict) throw new GatewayError(409, "provider_conflict", (error as Error).message);
      throw new GatewayError(503, "provider_unavailable", "Write-set publication failed or is ambiguous");
    }
  }

  // Native VP and OPA have both executed. Only an explicitly enabled,
  // durably reserved read may pass the authority-only binding gate.
  if(record.authority_only_digest||dependencies.authorityOnlyAdmissions){
    try{
      if(!dependencies.authorityOnlyAdmissions)
        throw Error("authority-only binding guard missing");
      if(dependencies.authorityOnlyReadEnabled===true&&
         dependencies.authorityOnlyReceiptWriter&&
         dependencies.executor instanceof GiteaExecutor&&
         record.request.tool==="read_file"){
        dependencies.authorityOnlyAdmissions.assertTrustedCompletedReadEvidenceBinding(
          record,verified);
      }else if(record.request.tool==="update_file"&&
         dependencies.authorityOnlyMutationEnabled===true&&
         dependencies.authorityOnlyMutationExecutor instanceof
           TrustedAuthorityOnlyGiteaMutationExecutor&&
         dependencies.authorityOnlyMutationExecutor.isForAdmissions(
           dependencies.authorityOnlyAdmissions)&&
         dependencies.verifier instanceof DirectCoreRustVerifier&&
         dependencies.policy instanceof OpaPolicyClient&&
         dependencies.executor instanceof GiteaExecutor&&
         !dependencies.planningRevisions){
        // No old blob-only PUT adapter, synthetic verifier, injected OPA,
        // legacy signed DAG, or unsupported provider may write here.
        dependencies.authorityOnlyAdmissions.assertTrustedCompletedMutationEvidenceBinding(
          record,verified);
      }else if(record.request.tool==="create_file"&&
         (APPLICATION_ROLES.includes(record.agent_role)||
          (record.agent_role==="test"&&
           isProjectTestCreateGrant([record.required_permission],
             dependencies.authorityOnlyAdmissions?.projectTestSourceProfile)))&&
         dependencies.authorityOnlyCreateEnabled===true&&
         dependencies.authorityOnlyCreateExecutor instanceof
           TrustedAuthorityOnlyGiteaCreateExecutor&&
         TrustedAuthorityOnlyGiteaCreateExecutor.prototype.isForAdmissions.call(
           dependencies.authorityOnlyCreateExecutor,
           dependencies.authorityOnlyAdmissions)&&
         dependencies.verifier instanceof DirectCoreRustVerifier&&
         dependencies.policy instanceof OpaPolicyClient&&
         dependencies.executor instanceof GiteaExecutor&&
         !dependencies.planningRevisions){
        // Test CREATE is additionally constrained to one exact tests/*
        // project source by the original signed Child and Gateway admission.
        // The ORIGINAL consumed Prepare, signed single-file Child and
        // durable Task flight are checked only after actual Rust VP + OPA.
        // Neither a mock verifier nor a legacy Gitea create can reach CAS.
        dependencies.authorityOnlyAdmissions.assertTrustedCreateNativeAdmissionBinding(
          record,verified);
      }else if(record.request.tool==="run_tests"&&
         record.agent_role==="test"&&
         dependencies.authorityOnlyRunnerEnabled===true&&
         dependencies.authorityOnlyRunnerExecutor instanceof
           TrustedAuthorityOnlyRunnerExecutor&&
         dependencies.authorityOnlyRunnerExecutor.isForAdmissions(
           dependencies.authorityOnlyAdmissions)&&
         dependencies.verifier instanceof DirectCoreRustVerifier&&
         dependencies.policy instanceof OpaPolicyClient&&
         dependencies.executor instanceof GiteaExecutor&&
         !dependencies.planningRevisions){
        // Exactly the pre-enrolled Test Child + immutable Runner commit,
        // never a legacy RunnerClient fallback or agent-chosen tested SHA.
        dependencies.authorityOnlyAdmissions.assertTrustedCompletedRunnerEvidenceBinding(
          record,verified);
      }else if(record.request.tool==="create_branch"&&record.agent_role==="orchestrator"&&
         dependencies.authorityOnlyBranchEnabled===true&&
         TrustedAuthorityOnlyBranchExecutor.isNativeForAdmissions(
          dependencies.authorityOnlyBranchExecutor,dependencies.authorityOnlyAdmissions)&&
         dependencies.verifier instanceof DirectCoreRustVerifier&&
         dependencies.policy instanceof OpaPolicyClient&&
         dependencies.executor instanceof GiteaExecutor&&
         !dependencies.planningRevisions){
        dependencies.authorityOnlyAdmissions.assertTrustedCompletedBranchEvidenceBinding(record,verified);
      }else if(record.request.tool==="create_pull_request"&&record.agent_role==="orchestrator"&&
         dependencies.authorityOnlyPullRequestEnabled===true&&
         TrustedAuthorityOnlyPullRequestExecutor.isNativeForAdmissions(
          dependencies.authorityOnlyPullRequestExecutor,dependencies.authorityOnlyAdmissions)&&
         dependencies.verifier instanceof DirectCoreRustVerifier&&
         dependencies.policy instanceof OpaPolicyClient&&
         dependencies.executor instanceof GiteaExecutor&&
         !dependencies.planningRevisions){
        dependencies.authorityOnlyAdmissions.assertTrustedCompletedPullRequestEvidenceBinding(
         record,verified);
      }else{
        dependencies.authorityOnlyAdmissions.assertVerifiedVpAndPolicyForExecution(
          record,verified);
      }
    }catch{
      emit({
        event:"authorization_executed",
        timestamp:new Date(nowMs).toISOString(),request_id:record.request_id,
        task_id:record.task_id,agent_role:record.agent_role,
        tool:record.request.tool,resource_uri:record.required_permission.resource,
        operation:record.required_permission.operation,
        decision:"deny",reason:"authority_only_execution_not_enabled",
        verification_ms:verificationMs,opa_ms:opaMs,
        policy_decision:"allow",policy_version:policyDecision.policy_version,
        provider_ms:0,provider_result:"not_called",
        total_ms:elapsed(totalStarted,durationNow),
        vp_size_bytes:Buffer.byteLength(request.signed_vp,"utf8"),
        chain_depth:verified.hierarchy_depth,
        disclosed_permission_count:verified.permissions.length,
        provider
      });
      throw new GatewayError(403,"authority_only_execution_not_enabled",
        "Authority-only Child DC/VP/Task execution binding is not enabled");
    }

  }

  // A pending challenge must not survive trusted Planning expiry/revocation.
  // Recheck after asynchronous cryptography/OPA, before any provider read.
  dependencies.planningRevisions?.assertActiveForExecution(record);
  granted(policyDecision.policy_version, provider);
  const providerStarted = durationNow();
  let execution: ExecutionResult;
  try {
    dependencies.signal?.throwIfAborted();
    if(record.authority_only_digest&&record.request.tool==="update_file"){
      // Reached ONLY after independent native Rust VP, real OPA and durable
      // owner-bound Task flight. Failure must not retry a pending CAS.
      if(dependencies.authorityOnlyMutationEnabled!==true||
         !dependencies.authorityOnlyMutationExecutor)
        throw new ProviderOperationUnavailableError(
          "Signed authority-only mutation executor is not configured");
      execution=await dependencies.authorityOnlyMutationExecutor
        .executeAfterVerifiedRustOpa(record,verified,policyDecision);
    }else if(record.authority_only_digest&&record.request.tool==="create_file"){
      if(dependencies.authorityOnlyCreateEnabled!==true||
         !(dependencies.authorityOnlyCreateExecutor instanceof
           TrustedAuthorityOnlyGiteaCreateExecutor))
        throw new ProviderOperationUnavailableError(
          "Signed native create CAS executor is not configured");
      // Invoke the original class implementation, not an overridden
      // public/provider/mocked method on an untrusted injection.
      execution=await TrustedAuthorityOnlyGiteaCreateExecutor.prototype
        .executeAfterVerifiedRustOpa.call(dependencies.authorityOnlyCreateExecutor,
          record,verified,policyDecision);
    }else if(record.authority_only_digest&&record.request.tool==="run_tests"){
      if(dependencies.authorityOnlyRunnerEnabled!==true||
         !dependencies.authorityOnlyRunnerExecutor)
        throw new ProviderOperationUnavailableError(
          "Signed Test Agent Runner executor is not configured");
      // A FAIL or ambiguous provider response is terminal, never retried.
      execution=await dependencies.authorityOnlyRunnerExecutor
        .executeAfterVerifiedRustOpa(record,verified,policyDecision);
    }else if(record.authority_only_digest&&record.request.tool==="create_branch"){
      if(dependencies.authorityOnlyBranchEnabled!==true||!dependencies.authorityOnlyBranchExecutor)
       throw new ProviderOperationUnavailableError("Original branch executor is not configured");
      execution=await TrustedAuthorityOnlyBranchExecutor.prototype.executeAfterVerifiedRustOpa.call(
       dependencies.authorityOnlyBranchExecutor,record,verified,policyDecision);
    }else if(record.authority_only_digest&&record.request.tool==="create_pull_request"){
      if(dependencies.authorityOnlyPullRequestEnabled!==true||
         !dependencies.authorityOnlyPullRequestExecutor)
       throw new ProviderOperationUnavailableError("Original PR executor is not configured");
      execution=await TrustedAuthorityOnlyPullRequestExecutor.prototype
       .executeAfterVerifiedRustOpa.call(dependencies.authorityOnlyPullRequestExecutor,
        record,verified,policyDecision);
    }else{
      execution = await dependencies.executor.execute(
        record,dependencies.signal);
    }
  } catch (error) {
    const providerMs = elapsed(providerStarted, durationNow);
    const common = {
      event: "authorization_executed" as const,
      timestamp: new Date(nowMs).toISOString(),
      request_id: record.request_id,
      task_id: record.task_id,
      agent_role: record.agent_role,
      tool: record.request.tool,
      resource_uri: record.required_permission.resource,
      operation: record.required_permission.operation,
      decision: "allow" as const,
      verification_ms: verificationMs,
      opa_ms: opaMs,
      policy_decision: "allow" as const,
      policy_version: policyDecision.policy_version,
      provider_ms: providerMs,
      provider_result: "error" as const,
      total_ms: elapsed(totalStarted, durationNow),
      vp_size_bytes: Buffer.byteLength(request.signed_vp, "utf8"),
      chain_depth: verified.hierarchy_depth,
      disclosed_permission_count: verified.permissions.length,
      ...(record.pinned_revision ? {pinned_revision:record.pinned_revision} : {}),
      provider,
      provider_error_detail: providerErrorDetail(error)
    };

    if (error instanceof ProviderNotFoundError) {
      emit({ ...common, reason: "provider_not_found" });
      throw new GatewayError(404, "provider_not_found", error.message);
    }
    if (error instanceof ProviderConflictError) {
      emit({ ...common, reason: "provider_conflict" });
      throw new GatewayError(409, "provider_conflict", error.message);
    }
    if (error instanceof ProviderOperationUnavailableError) {
      emit({ ...common, reason: "provider_operation_unavailable" });
      throw new GatewayError(501, "provider_operation_unavailable", error.message);
    }
    if (error instanceof ProviderUnavailableError) {
      emit({ ...common, reason: "provider_unavailable" });
      throw new GatewayError(503, "provider_unavailable", error.message);
    }

    if (error instanceof AuthenticatedRunnerFailure) {
      // Same HTTP contract as any provider failure; only the wording says
      // what happened: the tests ran and failed on the signed HEAD.
      emit({ ...common, reason: "tests_failed" });
      throw new GatewayError(503, "provider_unavailable",
        "Project tests ran on the exact branch HEAD and failed (authenticated Runner FAIL); the Orchestrator receives the verified failure details");
    }
    emit({ ...common, reason: "provider_unavailable" });
    throw new GatewayError(503, "provider_unavailable", "Protected provider failed");
  }

  // owner-only provenance publication must happen AFTER a *real*
  // GiteaExecutor success (it carries a private WeakMap result witness).
  // Only results admitted by the authority-only binding gate above reach it.
  try {
  if(record.authority_only_digest){
    if(execution.performed!==true)
      throw new GatewayError(403,"authority_only_binding_denied",
       "Authority-only provider result cannot be authenticated");
    if(execution.provider==="gitea"&&execution.tool==="read_file"){
      if(!dependencies.authorityOnlyReceiptWriter)
        throw new GatewayError(403,"authority_only_binding_denied",
         "Authority-only read lacks trusted result publisher");
      await dependencies.authorityOnlyReceiptWriter.publishSuccessfulRead({
       record,verified,policy:policyDecision,execution
      });
    }else if(execution.provider==="gitea"&&
             execution.tool==="update_file"&&
             !!dependencies.authorityOnlyMutationExecutor&&
             dependencies.authorityOnlyMutationEnabled===true){
      // Already independently attested and fsync'd in mutation executor.
    }else if(execution.provider==="gitea"&&
             execution.tool==="create_file"&&
             dependencies.authorityOnlyCreateEnabled===true&&
             dependencies.authorityOnlyCreateExecutor instanceof
               TrustedAuthorityOnlyGiteaCreateExecutor&&
             dependencies.authorityOnlyAdmissions&&
             TrustedAuthorityOnlyGiteaCreateExecutor.prototype.isForAdmissions.call(
               dependencies.authorityOnlyCreateExecutor,
               dependencies.authorityOnlyAdmissions)){
      // A one-shot CAS and TWO independent authenticated observations were
      // already sealed durably inside the private CREATE executor.
    }else if(execution.provider==="runner"&&
             execution.tool==="run_tests"&&execution.status==="pass"&&
             !!dependencies.authorityOnlyRunnerExecutor&&
             dependencies.authorityOnlyRunnerEnabled===true){
      // Runner PASS receipt already independently attested and sealed.
    }else if(execution.provider==="gitea"&&execution.tool==="create_branch"&&
             dependencies.authorityOnlyBranchEnabled===true&&dependencies.authorityOnlyAdmissions&&
             TrustedAuthorityOnlyBranchExecutor.isNativeForAdmissions(
              dependencies.authorityOnlyBranchExecutor,dependencies.authorityOnlyAdmissions)){
      TrustedAuthorityOnlyBranchExecutor.prototype.assertExecutionResult.call(
       dependencies.authorityOnlyBranchExecutor,record,execution);
    }else if(execution.provider==="gitea"&&execution.tool==="create_pull_request"&&
             dependencies.authorityOnlyPullRequestEnabled===true&&
             dependencies.authorityOnlyAdmissions&&
             TrustedAuthorityOnlyPullRequestExecutor.isNativeForAdmissions(
              dependencies.authorityOnlyPullRequestExecutor,dependencies.authorityOnlyAdmissions)){
      // POST, independent GET and tested HEAD were confirmed by this exact
      // executor. This witness is not a separately completed PR Task.
      TrustedAuthorityOnlyPullRequestExecutor.prototype.assertExecutionResult.call(
       dependencies.authorityOnlyPullRequestExecutor,record,execution);
    }else{
      throw new GatewayError(403,"authority_only_binding_denied",
       "Unauthorized authority-only provider result");
    }
  }
  } catch (error) {
    // The provider was called and answered, but its result could not be
    // authenticated or its receipt not sealed: not a confirmed effect.
    emit({
      event: "authorization_executed", timestamp: new Date(nowMs).toISOString(),
      request_id: record.request_id, task_id: record.task_id, agent_role: record.agent_role,
      tool: record.request.tool, resource_uri: record.required_permission.resource,
      operation: record.required_permission.operation, decision: "allow",
      reason: error instanceof GatewayError && error.code === "authority_only_binding_denied"
        ? "provider_result_unauthenticated" : "provider_evidence_unavailable",
      verification_ms: verificationMs, opa_ms: opaMs, policy_decision: "allow",
      policy_version: policyDecision.policy_version,
      provider_ms: elapsed(providerStarted, durationNow), provider_result: "error",
      total_ms: elapsed(totalStarted, durationNow),
      vp_size_bytes: Buffer.byteLength(request.signed_vp, "utf8"),
      provider_error_detail: providerErrorDetail(error), ...batchAudit, provider
    });
    throw error;
  }
  const providerMs = elapsed(providerStarted, durationNow);
  const totalMs = elapsed(totalStarted, durationNow);
  const providerIdentifiers =
    execution.provider === "gitea"
      ? {
          ...("revision" in execution ? { provider_revision: execution.revision } : {}),
          ...("commit_sha" in execution
            ? { provider_commit_sha: execution.commit_sha }
            : {}),
          ...("blob_sha" in execution ? { provider_blob_sha: execution.blob_sha } : {}),
          ...("pull_request_id" in execution
            ? { provider_pull_request_id: execution.pull_request_id }
            : {}),
          ...("pull_request_number" in execution
            ? { provider_pull_request_number: execution.pull_request_number }
            : {}),
          ...("url" in execution && execution.url !== undefined
            ? { provider_pull_request_url: execution.url }
            : {})
        }
      : execution.provider === "runner"
        ? {
            provider_revision: execution.revision,
            runner_tested_commit_sha: execution.tested_commit_sha,
            runner_profile: execution.runner_profile,
            runner_status: execution.status,
            ...(execution.project_tests === undefined
              ? {}
              : { runner_project_tests_status: execution.project_tests.status }),
            ...(execution.log_reference === undefined
              ? {}
              : { runner_log_reference: execution.log_reference })
          }
        : {};

  emit({
    event: "authorization_executed",
    timestamp: new Date(nowMs).toISOString(),
    request_id: record.request_id,
    task_id: record.task_id,
    agent_role: record.agent_role,
    tool: record.request.tool,
    resource_uri: record.required_permission.resource,
    operation: record.required_permission.operation,
    decision: "allow",
    reason: `verified_policy_allowed_${execution.provider}_execution`,
    verification_ms: verificationMs,
    opa_ms: opaMs,
    policy_decision: "allow",
    policy_version: policyDecision.policy_version,
    provider_ms: providerMs,
    provider_result: "success",
    total_ms: totalMs,
    vp_size_bytes: Buffer.byteLength(request.signed_vp, "utf8"),
    chain_depth: verified.hierarchy_depth,
    disclosed_permission_count: verified.permissions.length,
    ...providerIdentifiers,
    ...(record.pinned_revision ? {pinned_revision:record.pinned_revision} : {}),
    ...batchAudit,
    provider: execution.provider
  });

  return {
    request_id: record.request_id,
    decision: "allow",
    verified_delegation: verified,
    policy: policyDecision,
    execution
  };
}
