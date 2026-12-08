import type { Operation as RustOperation } from "./operation-catalog.ts";
import {SPECIALIST_ROLES} from "../../../packages/plan-contracts/src/agent-roles.mjs";

export const AGENT_ROLES = ["orchestrator",...SPECIALIST_ROLES] as const;
export type AgentRole = (typeof AGENT_ROLES)[number];

export const TOOL_NAMES = [
  "read_repository",
  "list_directory",
  "read_file",
  "update_file",
  "create_file",
  "create_branch",
  "create_pull_request",
  "run_tests"
] as const;
export type ToolName = (typeof TOOL_NAMES)[number];

/** Catalog membership is not provider support or delegated authority. */
export type Operation = RustOperation;

export interface Permission {
  resource: string;
  operation: Operation;
}

export type NormalizedToolRequest =
  | {
      tool: "read_repository";
      arguments: Record<string, never>;
    }
  | {
      tool: "list_directory";
      arguments: { branch: string; path: string };
    }
  | {
      tool: "read_file";
      arguments: { branch: string; path: string };
    }
  | {
      tool: "update_file";
      arguments: { branch: string; path: string; content: string };
    }
  | {
      tool: "create_file";
      arguments: { branch: string; path: string; content: string };
    }
  | {
      tool: "create_branch";
      arguments: { base_branch: string; branch: string };
    }
  | {
      tool: "create_pull_request";
      arguments: {
        head_branch: string;
        base_branch: string;
        title: string;
        body?: string;
      };
    }
  | {
      tool: "run_tests";
      arguments: { branch: string; profile: "poc-default" };
    };

export interface PrepareAuthorizationRequest {
  task_id: string;
  agent_role: AgentRole;
  tool: ToolName;
  arguments: unknown;
}

export interface PreparedAuthorizationResponse {
  request_id: string;
  audience: string;
  challenge: string;
  required_permission: Permission;
  expires_at: string;
}

export interface PreparedRequestRecord {
  request_id: string;
  task_id: string;
  agent_role: AgentRole;
  request: NormalizedToolRequest;
  required_permission: Permission;
  audience: string;
  challenge: string;
  request_fingerprint: string;
  /** Trusted Gateway-only Planning pin, never accepted in caller tool args. */
  pinned_revision?: string;
  /** Trusted, staged authority binding. Not execution authority. */
  authority_only_digest?: string;
  authority_only_plan_task_id?: string;
  authority_only_agent_did?: string;
  /** Engineer-signed session work branch (authority-only), for OPA. */
  authority_only_work_branch?: string;
  created_at_ms: number;
  expires_at_ms: number;
  consumed: boolean;
  /** Owner-side only: attribution of the verification of this request, kept
   * so that a later replay can be related to the original operation. */
  verified_attribution?: VerifiedAttribution;
}

export interface GatewayRepositoryConfig {
  authority: string;
  owner: string;
  repository: string;
}

export interface GatewayPrepareConfig {
  audience: string;
  request_ttl_ms: number;
  repository: GatewayRepositoryConfig;
}

/**
 * Authenticated attribution of a verification, taken only from the trusted
 * verifier result (docs/ACCOUNTABILITY.md). Present on every event emitted
 * after a successful VP verification, including reused batch verifications.
 */
export interface VerifiedAttribution {
  attribution: "verified";
  /** DID that presented the credential (VP holder = presenter = delegatee). */
  presenter_id: string;
  /** Presented (leaf) Delegation Credential. */
  credential_id: string;
  /** Issuer of the presented credential (the delegator). */
  issuer_id: string;
  /** Root of the authenticated issuance chain (recursive parent binding). */
  root_credential_id?: string;
  chain_depth: number;
  disclosed_permission_count: number;
}

/** Attribution fields of an event, or the explicit absence of verification. */
export type AttributionFields =
  | VerifiedAttribution
  | { attribution: "unverified" };

/**
 * Provider outcome of an operation: `executed` (provider result confirmed;
 * for run_tests this includes an authenticated FAIL of the tests),
 * `not_executed` (provider not called), `failed` (provider refused without
 * an effect: CAS conflict, not found, operation unavailable), `uncertain`
 * (provider called, no confirmed result: the owner's intent journal and the
 * provider state decide).
 */
export type ExecutionOutcome = "executed" | "not_executed" | "failed" | "uncertain";

/** Gateway-owned context of the prepared request. */
export interface RequestContext {
  /** Session authority binding (authority-only flows), same as effect receipts. */
  authority_digest?: string;
  /** Engineer-signed plan Task (authority-only flows). */
  plan_task_id?: string;
}

/**
 * Written durably BEFORE the provider is called: who was authorized to do
 * what. If it cannot be persisted, the provider is not called.
 */
export interface GrantedAuditEvent extends RequestContext {
  event: "authorization_granted";
  timestamp: string;
  request_id: string;
  task_id: string;
  agent_role: AgentRole;
  tool: ToolName;
  resource_uri: string;
  operation: Operation;
  policy_version?: string;
  provider: "mock" | "gitea" | "runner";
  read_batch_id?: string;
  write_batch_id?: string;
  batch_verification?: "performed" | "reused";
  pinned_revision?: string;
}

/**
 * A request refused before (or without) a successful verification of its
 * own presentation: malformed body, unknown or expired request, replay,
 * binding guard, Prepare rejection. Caller-supplied values are bounded and
 * sanitized claims; `attribution` is always "unverified". For a replay of a
 * request that was verified earlier, `original` holds that verified
 * attribution, which is NOT the identity of the party replaying it.
 */
export interface RejectedAuditEvent extends RequestContext {
  event: "authorization_rejected";
  timestamp: string;
  stage: "prepare" | "execute" | "composite_prepare" | "composite_execute" | "transport";
  reason: string;
  status: number;
  attribution: "unverified";
  request_id?: string;
  claimed_task_id?: string;
  claimed_agent_role?: string;
  claimed_tool?: string;
  /** Gateway-owned values of a known prepared request (not caller claims). */
  task_id?: string;
  agent_role?: AgentRole;
  tool?: ToolName;
  resource_uri?: string;
  operation?: Operation;
  /** Trusted in-process worker channel that submitted it (canonical deployment). */
  channel_role?: string;
  /** Bounded Gateway-generated reason text (owner-only). */
  detail?: string;
  vp_size_bytes?: number;
  original?: VerifiedAttribution;
}

export interface PrepareAuditEvent {
  event: "authorization_prepared";
  timestamp: string;
  request_id: string;
  task_id: string;
  agent_role: AgentRole;
  tool: ToolName;
  resource_uri: string;
  operation: Operation;
  prepare_ms: number;
  pinned_revision?: string;
}

export interface ExecuteAuditEvent extends RequestContext, Partial<Omit<VerifiedAttribution, "attribution">> {
  event: "authorization_executed";
  /** "verified" when the VP was verified (or a batch verification reused). */
  attribution?: "verified" | "unverified";
  execution_outcome?: ExecutionOutcome;
  timestamp: string;
  request_id: string;
  task_id: string;
  agent_role: AgentRole;
  tool: ToolName;
  resource_uri: string;
  operation: Operation;
  decision: "allow" | "deny";
  reason: string;
  verification_ms: number;
  opa_ms: number;
  policy_decision: "allow" | "deny" | "error" | "not_evaluated";
  policy_version?: string;
  provider_ms: number;
  provider_result: "success" | "error" | "not_called";
  /** Owner-side audit only (never returned to agents): bounded, single-line
   * reason of a provider failure, so the operator can see why it failed. */
  provider_error_detail?: string;
  total_ms: number;
  vp_size_bytes: number;
  chain_depth?: number;
  disclosed_permission_count?: number;
  pinned_revision?: string;
  provider_revision?: string;
  provider_commit_sha?: string;
  provider_blob_sha?: string;
  provider_pull_request_id?: number;
  provider_pull_request_number?: number;
  provider_pull_request_url?: string;
  runner_tested_commit_sha?: string;
  runner_profile?: "poc-default";
  runner_status?: "pass" | "fail";
  runner_project_tests_status?: "pass" | "fail";
  runner_log_reference?: string;
  /** Phase R: operational read batch and whether this item ran or reused its VP verification. */
  read_batch_id?: string;
  /** Phase W: write batch of the item and the published write-set. */
  write_batch_id?: string;
  write_set_digest?: string;
  write_set_reverified?: boolean;
  /** Admissions' write-set phase when publication raised an error. */
  write_set_phase?: string;
  /** Duration of the strict second verification (excluded from provider_ms). */
  write_set_reverification_ms?: number;
  batch_verification?: "performed" | "reused";
  provider: "mock" | "gitea" | "runner";
}

export interface CompositeAuthorizationAuditEvent extends Partial<Omit<VerifiedAttribution, "attribution">> {
  event: "composite_authorization_prepared" | "composite_authorization_verified";
  attribution?: "verified" | "unverified";
  /** Gateway-derived operations of the request (never content or VP). */
  operations?: { tool: string; operation: string; resource_uri: string }[];
  timestamp: string;
  request_id: string;
  task_id: string;
  agent_role: AgentRole;
  permission_count: number;
  decision: "pending" | "allow" | "deny";
  reason: string;
  provider_result: "not_called";
}

export type AuditEvent =
  | PrepareAuditEvent
  | ExecuteAuditEvent
  | CompositeAuthorizationAuditEvent
  | GrantedAuditEvent
  | RejectedAuditEvent
  | ({
      event:"composite_read_executed";
      timestamp:string;request_id:string;task_id:string;agent_role:AgentRole;
      permission_count:number;decision:"allow"|"deny";
      reason:string;provider_result:"success"|"error"|"not_called";
      execution_outcome?:ExecutionOutcome;
      operations?:{tool:string;operation:string;resource_uri:string}[];
      started_operations?:number;completed_operations?:number;failed_operation_index?:number;
      pinned_revision:string;
    } & Partial<VerifiedAttribution>);

export interface AuditSink {
  emit(event: AuditEvent): void;
}

export interface ExecuteAuthorizationRequest {
  request_id: string;
  signed_vp: string;
}

export interface VerifiedDelegation {
  presenter_id: string;
  credential_id: string;
  issuer_id: string;
  /** Rust-authenticated root provenance. Optional for historical verifier fixtures. */
  root_credential_id?: string;
  permissions: Permission[];
  hierarchy_depth: number;
  expiration: string | number;
}

export interface VerificationRequest {
  presenter: AgentRole;
  audience: string;
  challenge: string;
  required_permission: Permission;
  signed_vp: string;
}

export interface VerifierPort {
  verify(request: VerificationRequest): Promise<VerifiedDelegation>;
  /** Optional during migration: absence must fail closed for composite requests. */
  verifyMultiple?(request: MultipleVerificationRequest): Promise<VerifiedDelegation>;
}

export interface MultipleVerificationRequest {
  presenter: AgentRole;
  audience: string;
  challenge: string;
  required_permissions: Permission[];
  signed_vp: string;
}

export interface MockExecutionResult {
  provider: "mock";
  performed: false;
  tool: ToolName;
  request_fingerprint: string;
}

export interface GiteaReadRepositoryExecutionResult {
  provider: "gitea";
  performed: true;
  tool: "read_repository";
  full_name: string;
  default_branch: string;
  revision: string;
  object_format_name?: string;
}

export interface GiteaDirectoryEntry {
  name: string;
  path: string;
  type: "file" | "dir";
  size?: number;
}

export interface GiteaListDirectoryExecutionResult {
  provider: "gitea";
  performed: true;
  tool: "list_directory";
  branch: string;
  path: string;
  revision: string;
  entries: GiteaDirectoryEntry[];
}

export interface GiteaReadFileExecutionResult {
  provider: "gitea";
  performed: true;
  tool: "read_file";
  branch: string;
  path: string;
  revision: string;
  blob_sha: string;
  last_commit_sha: string;
  size: number;
  encoding: "utf-8";
  content: string;
}

export interface GiteaCreateBranchExecutionResult {
  provider: "gitea";
  performed: true;
  tool: "create_branch";
  branch: string;
  base_branch: string;
  revision: string;
  commit_sha: string;
}

export interface GiteaCreateFileExecutionResult {
  provider: "gitea";
  performed: true;
  tool: "create_file";
  branch: string;
  path: string;
  revision: string;
  commit_sha: string;
  blob_sha: string;
}

export interface GiteaUpdateFileExecutionResult {
  provider: "gitea";
  performed: true;
  tool: "update_file";
  branch: string;
  path: string;
  revision: string;
  commit_sha: string;
  blob_sha: string;
  precondition_blob_sha: string;
}

export interface GiteaCreatePullRequestExecutionResult {
  provider: "gitea";
  performed: true;
  tool: "create_pull_request";
  pull_request_id: number;
  pull_request_number: number;
  url?: string;
  head_branch: string;
  base_branch: string;
  revision: string;
}

export interface RunnerPhaseExecutionResult {
  /** A phase of the Engineer-approved project profile. */
  phase: string;
  status: "pass" | "fail" | "skipped";
  passed?: number;
  failed?: number;
  errors?: string[];
}

export interface RunnerProjectTestsExecutionResult {
  status: "pass" | "fail";
  phases: RunnerPhaseExecutionResult[];
}

export interface RunnerExecutionResult {
  provider: "runner";
  performed: true;
  tool: "run_tests";
  branch: string;
  revision: string;
  tested_commit_sha: string;
  runner_profile: "poc-default";
  status: "pass" | "fail";
  phases: RunnerPhaseExecutionResult[];
  project_tests?: RunnerProjectTestsExecutionResult;
  log_reference?: string;
  /** Sanitized compiler locations, never raw stderr/source. */
  typecheck_diagnostics?: import("../../test-runner-controller/src/typecheck-diagnostics.ts").TypecheckLocation[];
  /** Whitelisted TypeScript codes; not a signed Task grant. */
  typecheck_error_codes?: string[];
  /** Bounded Vitest failed file paths, never text or source. */
  failing_test_files?: string[];
  project_e2e_failure?: NonNullable<ReturnType<typeof import("../../test-runner-controller/scripts/project-e2e-failure-diagnostic.mjs").safeProjectE2eFailureDiagnostic>>;
}

export type ExecutionResult =
  | MockExecutionResult
  | GiteaReadFileExecutionResult
  | GiteaReadRepositoryExecutionResult
  | GiteaListDirectoryExecutionResult
  | GiteaCreateBranchExecutionResult
  | GiteaCreateFileExecutionResult
  | GiteaUpdateFileExecutionResult
  | GiteaCreatePullRequestExecutionResult
  | RunnerExecutionResult;

export interface ExecutionPort {
  readonly provider: "mock" | "gitea";
  providerFor?(record: PreparedRequestRecord): "mock" | "gitea" | "runner";
  execute(record: PreparedRequestRecord, signal?: AbortSignal): Promise<ExecutionResult>;
  /** Trusted provider's immutable commit for an authorized read-only bundle. */
  resolveReadRevision?(branch:string):Promise<string>;
}

export interface ExecuteAuthorizationResponse {
  request_id: string;
  decision: "allow";
  verified_delegation: VerifiedDelegation;
  policy: PolicyDecision;
  execution: ExecutionResult;
}

export interface PolicyInput {
  request_id: string;
  task_id: string;
  agent_role: AgentRole;
  tool: ToolName;
  arguments: Record<string, unknown>;
  required_permission: Permission;
  pinned_revision?: string;
  /** Server-injected from the signed session; never from tool arguments. */
  session_work_branch?: string;
  repository: GatewayRepositoryConfig;
  verified_delegation: {
    presenter_id: string;
    credential_id: string;
    issuer_id: string;
    hierarchy_depth: number;
  };
}

export interface PolicyDecision {
  allow: boolean;
  policy_version: string;
}

export interface PolicyPort {
  evaluate(input: PolicyInput): Promise<PolicyDecision>;
}
