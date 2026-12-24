import {modelCallContext} from "./model-call-context.mjs";
import {
  BaseLlm,
  InMemorySessionService,
  Runner,
  type BaseLlmConnection,
  type LlmRequest,
  type LlmResponse
} from "@google/adk";
import {roleWalletSocket} from "./native-crypto-ipc.ts";
import type { AgentTaskContext, AgentArtifactPayload } from "./contracts.ts";
import { modelVisibleTaskContext } from "./task-context.ts";
import { DelegationEvidenceHandler, type PresentationSigner, type NativePresentationWorker } from "./delegation-evidence-handler.ts";
import { GatewayControlledToolClient } from "./gateway-tool-client.ts";
import {TrustedEffectStagingTaskRegistry} from "./trusted-effect-staging-task-registry.ts";
import {LocalCryptoMcpBridge} from "./local-crypto-mcp-bridge.ts";
import type { PrivateMcpTaskRegistry } from "./private-mcp-task-registry.ts";
import { createAdkSpecializedAgent, type AdkControlledToolOutcome,
 type AdkGenerationConfig,type TrustedAdditionalReadOnlyAdkRole}
 from "./adk-specialized-agents.ts";
import {safeSignedTaskRef} from "./signed-task-diagnostic-ref.mjs";
import type { DeterministicTaskHandler } from "./executor.ts";
import { inspectAdkFailure, type AdkFailureCategory, type AdkSafeFailureDiagnostic } from "./adk-failure-categories.ts";
import { AdkToolProgress } from "./adk-tool-progress.ts";
import {safeAdkRequestShape,safeAdkFunctionHistoryShape} from "./adk-request-shape.ts";
import {safeAdkResponseShape,classifyAdkResponseFailure,
  type SafeAdkResponseShape} from "./adk-response-diagnostics.ts";
import {SPECIALIST_ROLES} from "../../plan-contracts/src/agent-roles.mjs";
import type {SpecialistRole} from "../../plan-contracts/src/agent-roles.mjs";

type FetchLike = typeof fetch;
/** Content-free owner observation, NOT model provenance or signed proof. */
export interface TrustedOriginalModelCallWindow {
 readonly task_id:string;readonly credential_id:string;
 readonly runtime_task_id:string;readonly role:SpecialistRole;
 readonly call_index_before:number;readonly call_index_after:number;
}
function originalModelCalls(model:BaseLlm):number{
 const read=(model as BaseLlm & {
  publicSummary?:()=>{calls_started?:unknown}
 }).publicSummary;
 if(typeof read!=="function")throw Error("Original A2A model call witness NO-GO");
 const n=read.call(model)?.calls_started;
 if(typeof n!=="number"||!Number.isSafeInteger(n)||n<0)
  throw Error("Original A2A model call witness NO-GO");
 return n;
}

export interface AdkA2ATaskHandlerConfig {
  /** Signed Worker startup only; not LLM/A2A-provided role metadata. */
  trustedAdditionalReadOnlyRole?:TrustedAdditionalReadOnlyAdkRole;
  /** Owner-only registry of exact A2A Task/Child/operation bindings. */
  trustedEffectTaskRegistry?:TrustedEffectStagingTaskRegistry;
  /** Original trusted owner only, emitted after a Gateway-confirmed Task. */
  trustedOriginalModelCallWindow?:(
   witness:Readonly<TrustedOriginalModelCallWindow>
  )=>void|Promise<void>;
  /** Offline worker only: owner-pinned Task selected by the ORIGINAL
   * authenticated effect registry, never selected by A2A/model claims. */
  trustedOriginalWorkerIpcTaskBinding?:(
    pin:Readonly<{role:SpecialistRole;
      task_id:string;credential_id:string;runtime_task_id:string}>
  )=>()=>void;
  model: BaseLlm;
  gatewayBaseUrl: string;
  adapterToken: string;
  /** Tests only: explicit fake VP signer (refused in canonical native mode). */
  presentationSigner?: PresentationSigner;
  /** Trusted A2A host only; never selected by Task, MCP or ADK. */
  nativePresentationTransport?: "direct"|"mcp-stdio";
  /** Trusted A2A host only: session-scoped private MCP worker of this
   * agent's wallet (requires mcp-stdio). */
  nativePresentationWorker?: NativePresentationWorker;
  maxModelTurns?: number;
  maxModelCallMs?: number;
  generateContentConfig?: AdkGenerationConfig;
  gatewayTimeoutMs?: number;
  /** Trusted A2A host only: delegation mechanism of this execution session
   * ("delemas" default, or "capagent"); selects the role's wallet of that
   * mechanism. Never selected by a Task, MCP, model or A2A message. */
  delegationMechanism?: "delemas"|"capagent";
  /** Batch reads: trusted host option, one VP for all signed reads of a Task. */
  batchReads?: boolean;
  /** Write sets: write all signed files of a write-set Task with ONE VP (write_files). */
  batchWrites?: boolean;
  /** Private Task signer for one-shot crypto VP proofs; not model tools. */
  mcpTaskRegistry?:PrivateMcpTaskRegistry;
  fetchFn?: FetchLike;
}

const SHA = /^[0-9a-f]{40}$/u;
function object(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? value as Record<string, unknown> : null;
}
function status(value: unknown): "pass" | "fail" | "skipped" | undefined {
  const obj = object(value);
  return obj?.status === "pass" || obj?.status === "fail" || obj?.status === "skipped"
    ? obj.status : undefined;
}

/** A new budget for every A2A task. The model cannot control this boundary. */
class BoundedModel extends BaseLlm {
  turns = 0;
  budgetExceeded = false;
  effectiveModelVersion: string | null = null;
  providerErrorCategory: AdkFailureCategory | null = null;
  lastFinishReason:string|null=null;
  lastHistoryShape={function_call_messages:0,
    function_call_messages_missing_signature:0};
  providerErrorDiagnostic: AdkSafeFailureDiagnostic | null = null;
  readonly delegate: BaseLlm;
  readonly limit: number;
  readonly maxModelCallMs: number;
  readonly #signal?: AbortSignal;
  readonly #onTiming: (duration: number, input: number | null, output: number | null, thinking: number | null, turn: number, response: SafeAdkResponseShape) => void;
  constructor(delegate: BaseLlm, limit: number, maxModelCallMs: number, signal: AbortSignal | undefined,
    onTiming: (duration: number, input: number | null, output: number | null, thinking: number | null, turn: number, response: SafeAdkResponseShape) => void) {
    super({model: delegate.model});
    this.delegate = delegate;
    this.limit = limit;
    this.maxModelCallMs = maxModelCallMs;
    this.#signal = signal;
    this.#onTiming = onTiming;
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
      throw new Error("ADK maxModelTurns must be an integer between 1 and 100");
    }
    if (!Number.isSafeInteger(maxModelCallMs) || maxModelCallMs < 1000 || maxModelCallMs > 360_000) {
      throw new Error("ADK maxModelCallMs must be 1000..360000 milliseconds");
    }
  }
  override async *generateContentAsync(request: LlmRequest, stream?: boolean, signal?: AbortSignal):
    AsyncGenerator<LlmResponse, void> {
    if (this.turns >= this.limit) {
      this.budgetExceeded = true;
      throw new Error("ADK model turn budget exhausted");
    }
    this.turns += 1;
    this.lastFinishReason=null;
    this.lastHistoryShape=safeAdkFunctionHistoryShape(request);
    // Optional, content-free comparison with the successful Gemini ADK smoke.
    // Never log provider payloads, system prompts, tool schema or evidence.
    // Explicitly disabled for routine scripted and production runs.
    if (process.env.ADK_SAFE_REQUEST_SHAPE_DIAGNOSTICS === "true") {
      process.stdout.write(JSON.stringify({
        event:"adk_request_shape",turn:this.turns,
        ...safeAdkRequestShape(request)
      }) + "\n");
    }
    const started = performance.now();
    // A single stalled Gemini API request must not occupy the entire A2A
    // deadline. Complex code-generation responses may exceed two minutes,
    // so callers can choose up to six minutes per turn while retaining
    // AbortSignal cancellation; no provider retry or paid fallback.
    const callTimeout = AbortSignal.timeout(this.maxModelCallMs);
    const signals = [callTimeout, this.#signal, signal].filter(
      (candidate): candidate is AbortSignal => candidate !== undefined
    );
    const combinedSignal = AbortSignal.any(signals);
    let promptTokens: number | null = null;
    let outputTokens: number | null = null;
    let thinkingTokens: number | null = null;
    let finishReason: string | null = null;
    let functionCallParts = 0;
    let textParts = 0;
    try {
      for await (const response of this.delegate.generateContentAsync(
        request, stream, combinedSignal
      )) {
        if (typeof response.modelVersion === "string" && response.modelVersion.trim()) {
          this.effectiveModelVersion = response.modelVersion;
        }
        const responseShape = safeAdkResponseShape(response);
        if (responseShape.finish_reason !== null){
          finishReason = responseShape.finish_reason;
          this.lastFinishReason=finishReason;
        }
        functionCallParts += responseShape.function_call_parts;
        textParts += responseShape.text_parts;
        const usage = response.usageMetadata;
        if (typeof usage?.promptTokenCount === "number" && Number.isFinite(usage.promptTokenCount))
          promptTokens = usage.promptTokenCount;
        if (typeof usage?.candidatesTokenCount === "number" && Number.isFinite(usage.candidatesTokenCount))
          outputTokens = usage.candidatesTokenCount;
        // Gemini charges generated reasoning/thought tokens at output rates.
        // Only numeric counters are logged, never the content of any thought.
        const maybeThoughts = (usage as {thoughtsTokenCount?: unknown} | undefined)?.thoughtsTokenCount;
        if (typeof maybeThoughts === "number" && Number.isFinite(maybeThoughts))
          thinkingTokens = maybeThoughts;
        // A provider reply stopped by MAX_TOKENS is incomplete. In particular,
        // never hand a partially generated functionCall to the ADK tool runner:
        // that could otherwise execute a side effect before terminal failure
        // detection. This does not retry a paid request or expand task grants.
        if (responseShape.finish_reason === "MAX_TOKENS")
          throw new Error("ADK model output truncated before controlled tool execution");
        yield response;
      }
    } catch (error) {
      const diagnostic = inspectAdkFailure(error);
      this.providerErrorDiagnostic = callTimeout.aborted
        ? {...diagnostic, category:"api_inference_timeout", http_status:null,
            classification_source:"runtime_timeout"}
        : diagnostic;
      this.providerErrorCategory = this.providerErrorDiagnostic.category;
      throw error;
    } finally {
      this.#onTiming(Math.round(performance.now() - started),
        promptTokens, outputTokens, thinkingTokens, this.turns,
        {finish_reason:finishReason,function_call_parts:functionCallParts,text_parts:textParts});
    }
  }
  override connect(_request: LlmRequest): Promise<BaseLlmConnection> {
    return Promise.reject(new Error("Live model connections are not enabled for protected A2A tasks"));
  }
}

/**
 * Binds a delegated A2A request to a fresh ADK Runner, model turn budget, and
 * per-task Gateway client. Credential and Adapter service token stay in closures;
 * the ADK session sees only modelVisibleTaskContext, never Delegation Evidence.
 *
 * The reported Artifact is derived from successful Gateway results, NOT from
 * untrusted LLM claims or model-generated JSON.
 */
export function createAdkA2ATaskHandler(config: AdkA2ATaskHandlerConfig): DeterministicTaskHandler {
  // Reject bad configuration at server startup, before accepting any requests.
  // Programmatic users of the ADK handler cannot bypass the A2A host's
  // private Task registry or authority-only staged owner when using a real
  // interprocess Rust presentation transport.
  if(config.nativePresentationTransport==="mcp-stdio"&&(
       process.env.DELEMAS_GATEWAY_ARCHITECTURE!=="authority-only"||
       !config.trustedEffectTaskRegistry||!config.mcpTaskRegistry))
    throw Error("private_native_mcp_requires_owner_bound_task");
  if(config.nativePresentationWorker!==undefined&&
     config.nativePresentationTransport!=="mcp-stdio")
    throw Error("private_native_mcp_session_worker_requires_mcp_stdio");
  if(config.trustedOriginalModelCallWindow&&(
     !config.trustedEffectTaskRegistry||
     typeof config.trustedOriginalModelCallWindow!=="function"))
    throw Error("Original A2A model call witness requires owner-pinned Task registry");
  if(config.trustedOriginalWorkerIpcTaskBinding&&(
     !config.trustedEffectTaskRegistry||
     typeof config.trustedOriginalWorkerIpcTaskBinding!=="function"))
    throw Error("Original worker model IPC requires owner-pinned Task registry");
  if(Object.prototype.hasOwnProperty.call(config,"trustedEffectStager"))
    throw Error("unscoped_authority_only_effect_stager_retired");
  if(config.trustedEffectTaskRegistry&&
     !(config.trustedEffectTaskRegistry instanceof TrustedEffectStagingTaskRegistry))
    throw Error("Invalid trusted effect Task registry");
  if(process.env.DELEMAS_GATEWAY_ARCHITECTURE==="authority-only"&&
     !config.trustedEffectTaskRegistry)
    throw Error("Authority-only ADK requires owner-prebound Task staging registry");
  // Reject stale JavaScript configurations rather than silently ignoring
  // authority-bearing options removed from the TypeScript interface.
  if(["mcpSharedUrl","mcpUpdateFile","mcpCreateFile","mcpRunTests"]
       .some(key=>Object.prototype.hasOwnProperty.call(config,key)))
    throw Error("legacy_repository_mcp_retired");
  // Reject even an empty retired field supplied by a stale JavaScript
  // launcher. The ADK executor has no remote cryptographic MCP transport.
  if(Object.prototype.hasOwnProperty.call(config,"mcpCryptoUrl"))
    throw Error("legacy_crypto_http_mcp_retired");
  // The canonical approved DAG uses only task-local MCP crypto and the
  // SAME native Rust issuer holding the root/child credential state.
  // Reject absent native signer and remote MCP configurations at bootstrap.
  if(process.env.APPROVED_RUNNER_NATIVE_MCP==="1"&&(
       !process.env.ADAPTER_ENGINEER_NATIVE_SOCKET||
       !config.mcpTaskRegistry))
    throw Error("Canonical signed A2A requires native Rust and task-local crypto MCP");
  if (!config.adapterToken?.trim() || !config.gatewayBaseUrl?.trim() ||
      (process.env.APPROVED_RUNNER_NATIVE_MCP!=="1"&&!config.presentationSigner)) {
    throw new Error("ADK protected task handler requires Gateway, role token and an available cryptographic transport");
  }
  const turnLimit = config.maxModelTurns ?? 8;
  const maxModelCallMs = config.maxModelCallMs ?? 60_000;
  if (!Number.isSafeInteger(turnLimit) || turnLimit < 1 || turnLimit > 100) {
    throw new Error("ADK maxModelTurns must be an integer between 1 and 100");
  }
  if (!Number.isSafeInteger(maxModelCallMs) || maxModelCallMs < 1000 || maxModelCallMs > 360_000) {
    throw new Error("ADK maxModelCallMs must be 1000..360000 milliseconds");
  }

  if (config.generateContentConfig) {
    const {maxOutputTokens, temperature} = config.generateContentConfig;
    // Gemini 3.8 no longer needs legacy sampling parameters. If omitted,
    // validate only the explicit output ceiling and thinking configuration.
    const validTemperature=temperature===undefined ||
      (Number.isFinite(temperature)&&temperature>=0&&temperature<=2);
    if (!Number.isSafeInteger(maxOutputTokens) || maxOutputTokens < 1 || maxOutputTokens > 32000
        || !validTemperature) {
      throw new Error("Invalid explicit ADK generation configuration");
    }
  }

  return async (context: AgentTaskContext, signal?: AbortSignal): Promise<AgentArtifactPayload> => {
    // This port is claimed once, before model or FunctionTools can run.
    // A forged A2A Task fails here without falling back to shared effects.
    // Measurement only: a Task that ends before its role starts says so, and
    // never reports a role duration that did not exist.
    const roleNotStarted=()=>{try{
      const taskRef=safeSignedTaskRef(context.trusted_gateway_task_id);
      process.stdout.write(JSON.stringify({event:"adk_role_not_started",role:context.role,
        ...(taskRef?{task_ref:taskRef}:{})})+"\n");
    }catch{/* measurement never interferes */}};
    let ownerEffect:ReturnType<NonNullable<typeof config.trustedEffectTaskRegistry>["selectFor"]>|undefined;
    try{ownerEffect=config.trustedEffectTaskRegistry?.selectFor(context);}
    catch(error){roleNotStarted();throw error;}
    let releaseOriginalWorkerIpcTask:(()=>void)|undefined;
    // Measurement only: exactly one adk_role_timing per started role,
    // whatever its end (set once the role starts, called in the finally).
    let roleTiming:(()=>void)|undefined;
    let roleOutcome:"completed"|"no_change"|"incomplete"|"failed"|"interrupted"="failed";
    let failureCategory:string|undefined;
    try{
    // AFTER the original authenticated owner->agent Task/Child binding
    // matched the exact A2A context, allow one Task to use the worker model.
    if(config.trustedOriginalWorkerIpcTaskBinding){
      if(!ownerEffect||!context.trusted_gateway_task_id||
         !SPECIALIST_ROLES.includes(context.role))
        throw Error("Original worker model IPC Task is not authenticated");
      releaseOriginalWorkerIpcTask=config.trustedOriginalWorkerIpcTaskBinding(
        Object.freeze({
          role:context.role as SpecialistRole,
          task_id:context.subtask.subtask_id,
          credential_id:context.delegation_evidence.credential_id,
          runtime_task_id:context.trusted_gateway_task_id
        })
      );
      if(typeof releaseOriginalWorkerIpcTask!=="function")
        throw Error("Original worker model IPC Task release missing");
    }
    // Signed Task/Child/role/operation pins were already matched by selectFor.
    const beforeCalls=config.trustedOriginalModelCallWindow
      ?originalModelCalls(config.model):null;
    if(config.trustedOriginalModelCallWindow&&!ownerEffect)
      throw Error("Original A2A model call witness requires a signed Task");
    const taskStart = performance.now();
    // A signed Test preparation Task may create/update tests without owning
    // the separate final Docker run_tests grant. Never infer the runner
    // capability from its Test role or from another Task's permission.
    if(context.trusted_gateway_task_id===undefined||
       !Array.isArray(context.subtask.approved_file_permissions))
      throw Error("A2A Task is not a signed Task");
    const grants=context.subtask.approved_file_permissions;
    const taskRef=safeSignedTaskRef(context.trusted_gateway_task_id);
    // A Test Task receives Runner ONLY when the original owner
    // explicitly attested run_tests; the Gateway remains authoritative.
    const mayRunTests=context.role==="test"&&
      context.subtask.approved_run_tests===true;
    // The configured turn limits were set for a Task with one read and one
    // write. Each further signed context read costs exactly one more model
    // turn (every grant is single-use), so the Task gets one turn per extra
    // read, never more: the session call budget still bounds the total.
    const signedReads=grants.filter(p=>p.operation==="read_file").length;
    const taskTurnLimit=Math.min(100,turnLimit+Math.max(0,signedReads-1));
    const model = new BoundedModel(config.model, taskTurnLimit, maxModelCallMs, signal,
      (durationMs, inputTokens, outputTokens, thinkingTokens, turn, responseShape) => {
        process.stdout.write(JSON.stringify({
          event:"adk_llm_timing",role:context.role,turn,
          ...(taskRef?{task_ref:taskRef}:{}),
          duration_ms:durationMs,input_tokens:inputTokens,
          output_tokens:outputTokens,thinking_tokens:thinkingTokens,
          ...responseShape,
          estimated_billable_output_tokens:outputTokens===null
            ?null:outputTokens+(thinkingTokens??0)
        }) + "\n");
      });
    const events: AdkControlledToolOutcome[] = [];
    const progress = new AdkToolProgress();
    roleTiming=()=>{process.stdout.write(JSON.stringify({
      event:"adk_role_timing",role:context.role,
      ...(taskRef?{task_ref:taskRef}:{}),outcome:roleOutcome,
      // Static category only, never the text of an error.
      ...(roleOutcome==="failed"||roleOutcome==="interrupted"
        ?{failure_category:failureCategory??"other"}:{}),
      duration_ms:Math.round(performance.now() - taskStart),
      model_turns:model.turns,
      successful_tools:events.filter(e=>e.payload.ok).length,
      ...progress.snapshot()
    }) + "\n");};
    const evidenceHandler = new DelegationEvidenceHandler({
      adapterToken: config.adapterToken,
      evidence: context.delegation_evidence,
      // Trusted signed Tasks sign their VP natively, in the WALLET of
      // this agent's role (only its own key). Native failure is terminal.
      ...(roleWalletSocket(context.role,config.delegationMechanism??"delemas")
        ?{nativeSocketPath:roleWalletSocket(context.role,config.delegationMechanism??"delemas")!}
        :config.presentationSigner?{presentationSigner:config.presentationSigner}:{}),
      ...(config.nativePresentationTransport==="mcp-stdio"
        ?{nativePresentationTransport:"mcp-stdio" as const}:{}),
      ...(config.nativePresentationTransport==="mcp-stdio"&&config.nativePresentationWorker
        ?{nativePresentationWorker:config.nativePresentationWorker}:{}),
      ...(signal ? {signal} : {})
    });
    // The task-local crypto MCP and direct Gateway client use the SAME
    // exact-Child presentation. Never fall back to a generic Adapter bearer.
    const cryptoPresentation = config.mcpTaskRegistry
      ? new LocalCryptoMcpBridge({
          registry:config.mcpTaskRegistry,taskId:context.task_id
        })
      : undefined;
    const gatewayClient = new GatewayControlledToolClient({
      ...(ownerEffect?{trustedEffectStager:ownerEffect}:{}),
      gatewayBaseUrl: config.gatewayBaseUrl,
      agentRole: context.role,
      taskId: context.trusted_gateway_task_id,
      evidenceHandler,
      approvedDiagnosticReadPaths:grants
        .filter(p=>p.operation==="read_file").map(p=>p.path),
      approvedDiagnosticWritePaths:grants
        .filter(p=>p.operation==="update_file").map(p=>p.path),
      ...(cryptoPresentation ? {cryptoPresentation} : {}),
      ...(signal ? {signal} : {}),
      ...(config.gatewayTimeoutMs !== undefined ? {timeoutMs: config.gatewayTimeoutMs} : {}),
      // Signed Test Tasks invoke Docker through the Gateway FunctionTool.
      // Timeout does not grant run_tests or widen signed permissions.
      ...(context.role==="test" ? {runnerExecuteTimeoutMs:960_000} : {}),
      ...(config.fetchFn ? { fetchFn: config.fetchFn } : {})
    });
    // Register only the ACTIVE A2A task. The registry retains this task-scoped
    // Gateway client and its private evidence; MCP never receives them.
    config.mcpTaskRegistry?.begin(context.task_id, gatewayClient, signal,
      { allowedPaths:context.subtask.relevant_paths,
        approvedBranch:context.subtask.branch,
        allowedFilePermissions:grants,
        evidenceHandler});
    const configured = createAdkSpecializedAgent({
      role: context.role, model, gatewayClient, signal,
      ...(config.trustedAdditionalReadOnlyRole?{
        trustedAdditionalReadOnlyRole:config.trustedAdditionalReadOnlyRole
      }:{}),
      ...(context.role==="test"?{trustedRunTestsAllowed:mayRunTests}:{}),
      ...(config.generateContentConfig ? {generateContentConfig: config.generateContentConfig} : {}),
      trustedBranch:context.subtask.branch,
      trustedTaskPaths:context.subtask.relevant_paths,
      trustedFilePermissions:grants,
      ...(config.batchReads===true?{batchReads:true}:{}),
      ...(config.batchWrites===true?{batchWrites:true}:{}),
      ...(taskRef?{diagnosticTaskRef:taskRef}:{}),
      onToolOutcome: event => { events.push(event); progress.observe(event); }
    });
    const {agent} = configured;
    const appName = "delegated_adk_" + context.role;
    const userId = "delegated_a2a";
    const sessionService = new InMemorySessionService();
    const runner = new Runner({agent, appName, sessionService});
    await sessionService.createSession({
      appName, userId, sessionId: context.task_id
    });
    // Never serialize context.delegation_evidence into ADK Runner input/session.
    const visible = modelVisibleTaskContext(context);
    let eventErrorCategory: AdkFailureCategory | null = null;
    let eventErrorDiagnostic: AdkSafeFailureDiagnostic | null = null;
    const failForFreshReview=():never=>{
      failureCategory="repair_requires_new_approval";
      // A failure to repair within signed file grants is never a completed
      // A2A Task, even if the model later emits "done" or tests "passed".
      process.stderr.write(JSON.stringify({
        event:"adk_task_outcome",role:context.role,
        ...(taskRef?{task_ref:taskRef}:{}),
        category:"repair_requires_new_approval",model_turns:model.turns,
        ...(progress.typecheckScopeSummary
          ?{typecheck_scope_summary:progress.typecheckScopeSummary}:{}),
        ...progress.snapshot()
      })+"\n");
      throw new Error("ADK Test repair requires fresh Engineer approval");
    };
    const reportFailure = (category: AdkFailureCategory, diagnostic: AdkSafeFailureDiagnostic | null): void => {
      failureCategory=category;
      // Static labels/counters only. Never log raw error messages, file paths,
      // untrusted LLM text, DC/VP material, task metadata or Gateway tokens.
      process.stderr.write(JSON.stringify({
        event: "adk_safe_diagnostic",
        role: context.role,
        ...(taskRef?{task_ref:taskRef}:{}),
        category,
        // Numeric HTTP status is present ONLY if supplied as a structured
        // provider field. Textual "503" never becomes http_status=503.
        http_status: diagnostic?.http_status ?? null,
        classification_source: diagnostic?.classification_source ?? "fallback",
        error_type: diagnostic?.error_type ?? "other",
        invalid_request_cause:diagnostic?.invalid_request_cause ?? null,
        ...model.lastHistoryShape,
        model_turns: model.turns,
        successful_tools: events.filter(e => e.payload.ok).length,
        rejected_tools: events.filter(e => !e.payload.ok).length,
        duration_ms: Math.round(performance.now() - taskStart),
        ...progress.snapshot()
      }) + "\n");
    };
    try {
      // Telemetry: model calls of this run are attributed to role and Task.
      await modelCallContext.run({role: context.role, task_id: context.subtask?.subtask_id ?? context.task_id ?? null}, async () => {
      for await (const event of runner.runAsync({
        userId, sessionId: context.task_id,
        newMessage: {role: "user", parts: [{text: JSON.stringify({task:visible})}]},
        ...(signal ? {abortSignal: signal} : {})
      })) {
        // ADK can return an error event instead of throwing.
        if (event.errorCode || event.errorMessage) {
          eventErrorDiagnostic = inspectAdkFailure({
            code: event.errorCode, message: event.errorMessage
          }, "adk_event_error");
          eventErrorCategory = eventErrorDiagnostic.category;
        }
      }
      });
    } catch (error) {
      if(context.role==="test"&&progress.requiresFreshEngineerApproval)
        failForFreshReview();
      const diagnostic = model.providerErrorDiagnostic ?? inspectAdkFailure(error);
      const category = model.budgetExceeded ? "model_turn_budget" :
        classifyAdkResponseFailure(
          model.providerErrorCategory ?? diagnostic.category,
          model.lastFinishReason);
      reportFailure(category, model.budgetExceeded ? null : diagnostic);
      throw new Error("ADK protected model failure: " + category);
    }
    if(context.role==="test"&&progress.requiresFreshEngineerApproval)
      failForFreshReview();
    // A final MAX_TOKENS response is incomplete even if ADK ends its run
    // without an explicit error event. Never attest a read-only revision as
    // completed implementation after the last model output was truncated.
    const outputTruncated = model.lastFinishReason === "MAX_TOKENS";
    if (model.budgetExceeded || model.providerErrorCategory ||
        eventErrorCategory || outputTruncated) {
      const category = model.budgetExceeded ? "model_turn_budget" :
        outputTruncated ? "model_output_truncated" :
        classifyAdkResponseFailure(
          model.providerErrorCategory ?? eventErrorCategory ?? "adk_event_error",
          model.lastFinishReason);
      reportFailure(category, model.budgetExceeded || outputTruncated ? null :
        model.providerErrorDiagnostic ?? eventErrorDiagnostic);
      throw new Error("ADK protected model failure: " + category);
    }

    const filesModified = new Set<string>();
    const filesCreated = new Set<string>();
    const errors: string[] = [];
    // A Test FAIL is terminal for this signed Task. Repair requires
    // a fresh Task/child, never an erasure by later model output.
    let outstandingTestFailure = false;
    let revision: string | null = null;
    let readRevision: string | null = null;
    let conflictingReadRevisions = false;
    let readEvidenceCount = 0;
    let testedCommitSha: string | undefined;
    let runnerProfile: "poc-default" | undefined;
    let projectTests: "pass" | "fail" | undefined;
    // Per-file failed outcomes of a write_files call refused by its LOCAL
    // checks before any write-set of this Task was forwarded (marked only by
    // the trusted tool: attempt not consumed, no Gateway request, no effect).
    // Such an outcome is set aside, and cleared ONLY by a LATER outcome of the
    // same path carrying a Gateway-confirmed commit. Whatever is not cleared
    // becomes an error exactly as before. Every other failure is unchanged.
    const unrecoveredLocalRefusals = new Map<string, string>();
    for (const event of events) {
      if (!event.payload.ok) {
        if(event.localRefusal&&(event.name==="update_file"||event.name==="create_file")&&
           typeof event.arguments.path==="string"){
          unrecoveredLocalRefusals.set(event.arguments.path,event.payload.error.kind);
          continue;
        }
        if(event.name==="run_tests"&&
           event.payload.error.kind==="tests_failed"&&
           context.role==="test"&&mayRunTests){
          outstandingTestFailure=true;
          testedCommitSha=undefined;
          runnerProfile=undefined;
          projectTests=undefined;
        }else if(event.payload.error.kind!=="no_change")
          errors.push(event.payload.error.kind);
        // "no_change" never reached the Gateway and consumed no grant.
        continue;
      }
      const result = object(event.payload.result);
      if (!result) {
        if (event.name !== "read_file") errors.push("malformed_tool_result");
        continue;
      }
      if (event.name === "read_file") {
        // Read-only work may complete on the exact, Gateway-proven snapshot.
        const observed = result.revision;
        if (typeof observed === "string" && SHA.test(observed)) {
          if (readRevision !== null && observed !== readRevision)
            conflictingReadRevisions = true;
          readRevision = observed;
          readEvidenceCount++;
        }
      }
      if (event.name === "update_file" || event.name === "create_file") {
        const path = event.arguments.path;
        const commitSha = result.commit_sha;
        if (typeof path !== "string" || typeof commitSha !== "string" || !SHA.test(commitSha)) {
          errors.push("invalid_commit_result");
          continue;
        }
        if (event.name === "update_file") filesModified.add(path);
        else filesCreated.add(path);
        revision = commitSha;
        unrecoveredLocalRefusals.delete(path);
      }
      if (event.name === "run_tests") {
        const sha = result.tested_commit_sha;
        const profile = result.runner_profile;
        const pt = status(result.project_tests);
        if (typeof sha !== "string" || !SHA.test(sha) || profile !== "poc-default"
            || (pt !== "pass" && pt !== "fail")) {
          errors.push("invalid_test_result");
          continue;
        }
        testedCommitSha = sha;
        revision = sha;
        runnerProfile = "poc-default";
        projectTests = pt;
        // A synthetic later PASS never clears this Task's prior FAIL.
      }
    }
    for(const kind of unrecoveredLocalRefusals.values())errors.push(kind);
    if(outstandingTestFailure)errors.push("tests_failed");
    // Unlike a file mutation, read-only work does not produce a new commit.
    // It must still return one consistent provider-authenticated revision.
    if (revision === null && conflictingReadRevisions)
      errors.push("inconsistent_read_revision");
    if (revision === null && readEvidenceCount > 0 &&
        !conflictingReadRevisions) revision = readRevision;
    // Not an acceptable completed A2A task if any controlled tool failed.
    // This also prevents LLM prose from papering over denial or a malformed SHA.
    if (errors.length > 0 || revision === null) {
      failureCategory=errors.length > 0 ? "controlled_tool_failures" : "no_confirmed_revision";
      // No model text, file names or raw tool errors; only static categories
      // and safe aggregate counts. Fail closed exactly as before.
      const staticKinds=new Set([
        "authorization_denied","tests_failed","tool_unavailable",
        "invalid_tool_call","iteration_limit","no_change","invalid_commit_result",
        "invalid_test_result","malformed_tool_result",
        "inconsistent_read_revision"
      ]);
      const staticTools=new Set([
        "read_file","update_file","create_file","run_tests"
      ]);
      // Safe, file-free diagnostic to distinguish a Gateway refusal from
      // malformed MCP evidence and a model's invalid tool request. Never
      // print the original exception, provider payload, paths or credentials.
      const failedKinds=[...new Set(errors.filter(k=>staticKinds.has(k)))].sort();
      const failedOperations=[...new Set(events.filter(e=>!e.payload.ok)
        .map(e=>e.name).filter(name=>staticTools.has(name)))].sort();
      process.stderr.write(JSON.stringify({
        event:"adk_task_outcome",role:context.role,
        ...(taskRef?{task_ref:taskRef}:{}),
        category:errors.length > 0 ? "controlled_tool_failures" : "no_confirmed_revision",
        model_turns:model.turns,
        failed_error_kinds:failedKinds,
        failed_operations:failedOperations,
        ...progress.snapshot()
      }) + "\n");
    }
    // Verified "no change needed": the specialist read the granted files
    // (one or more, all attested) and wrote nothing; an attempted update
    // identical to the file read was answered locally as no_change.
    if(ownerEffect?.stagedTool==="read_then_update"&&ownerEffect.reportNoChange&&
       errors.length===0&&readEvidenceCount>=1&&
       filesModified.size===0&&filesCreated.size===0&&
       events.every(e=>(e.name==="read_file"&&e.payload.ok)||
         (e.name==="update_file"&&!e.payload.ok&&e.payload.error.kind==="no_change"))&&
       !signal?.aborted){
      await ownerEffect.reportNoChange();
      roleOutcome="no_change";
      throw new Error("ADK specialist ended after read without producing an update");
    }
    // A Task with a signed create or write-set is never complete without its
    // Gateway-confirmed commits, whatever the specialist wrote as text. This
    // is not a "no change needed" outcome: the reason stays unknown here.
    const endedBeforeWrite=(ownerEffect?.stagedTool==="read_then_write_set"||
       ownerEffect?.stagedTool==="read_then_create")&&
       filesModified.size===0&&filesCreated.size===0&&!signal?.aborted&&
       // Only attested reads and calls refused locally, never forwarded.
       events.every(e=>(e.name==="read_file"&&e.payload.ok)||
         ((e.name==="update_file"||e.name==="create_file")&&!e.payload.ok&&
          (!!e.localRefusal||e.payload.error.kind==="no_change")));
    // The report only says "ended before any write"; the owner and the
    // Gateway verify it on their own state and may refuse it.
    if(endedBeforeWrite&&readEvidenceCount>=1&&!conflictingReadRevisions&&
       ownerEffect?.reportNoChange)await ownerEffect.reportNoChange();
    if(endedBeforeWrite&&errors.length===0&&readEvidenceCount>=1){
      roleOutcome="incomplete";
      throw new Error("ADK specialist ended without the signed writes of its Task");
    }
    if (errors.length > 0) throw new Error("ADK controlled task failed: " + [...new Set(errors)].join(", "));
    if (revision === null) throw new Error("ADK task produced no confirmed repository revision");

    const testOutcome = projectTests === "pass" ? "pass"
      : projectTests === "fail" ? "fail" : "not_run";
    if (context.role === "test") {
      // A write following successful tests invalidates the tested SHA;
      // functional success cannot attest a newer, untested revision.
      if(mayRunTests&&testedCommitSha!==undefined&&
         revision!==testedCommitSha)
        throw new Error("ADK Test Task changed repository after final Runner");
      if(mayRunTests && testOutcome !== "pass")
        throw new Error("ADK signed Test run requires passing controlled test evidence");
      if(!mayRunTests && (testOutcome!=="not_run"||
         (filesModified.size+filesCreated.size===0&&readEvidenceCount===0)))
        throw new Error("ADK Test preparation Task requires verified Gateway file operations without Runner");
    }
    if(config.trustedOriginalModelCallWindow){
      const afterCalls=originalModelCalls(config.model);
      if(beforeCalls===null||afterCalls<=beforeCalls||
         afterCalls-beforeCalls!==model.turns)
        throw Error("Original A2A model call witness NO-GO");
      await config.trustedOriginalModelCallWindow(Object.freeze({
       task_id:context.subtask.subtask_id,
       credential_id:context.delegation_evidence.credential_id,
       runtime_task_id:context.trusted_gateway_task_id!,
       role:context.role,call_index_before:beforeCalls,
       call_index_after:afterCalls
      }));
    }
    roleOutcome="completed";
    return {
      role: context.role,
      // Deterministic summary of the operations actually performed (Gateway
      // evidence), never model text.
      summary: "ADK " + context.role + " task completed with Gateway-confirmed operations: " +
        [filesModified.size ? `updated ${[...filesModified].join(", ")}` : "",
         filesCreated.size ? `created ${[...filesCreated].join(", ")}` : "",
         readEvidenceCount ? `${readEvidenceCount} verified read(s)` : "",
         testOutcome !== "not_run" ? `tests ${testOutcome}` : "",
         `revision ${String(revision).slice(0, 12)}`].filter(Boolean).join("; "),
      files_modified: [...filesModified],
      files_created: [...filesCreated],
      branch: context.subtask.branch,
      revision, commit_sha: revision, test_outcome: testOutcome, errors: [],
      model_id: model.effectiveModelVersion ?? model.model, model_iterations: model.turns,
      ...(testedCommitSha ? {tested_commit_sha: testedCommitSha} : {}),
      ...(runnerProfile ? {runner_profile: runnerProfile} : {}),
      ...(projectTests ? {project_tests: projectTests} : {})
    };
    }finally{
      if(!roleTiming)roleNotStarted();
      else try{
        if(roleOutcome==="failed"&&signal?.aborted)roleOutcome="interrupted";
        roleTiming();
      }catch{/* measurement never interferes */}
      // Active-task revocation cannot be inferred from model output.
      try{releaseOriginalWorkerIpcTask?.();}
      finally{
        if(ownerEffect)
          config.trustedEffectTaskRegistry!.retireFor(context.trusted_gateway_task_id!);
      }
    }
  };
}
