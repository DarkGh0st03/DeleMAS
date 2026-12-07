import type {AdkControlledToolOutcome} from "./adk-specialized-agents.ts";
import {safeRunnerFailedPhaseHint,type TypecheckScopeSummary}
  from "./safe-runner-failure.ts";

/**
 * Per-task, non-sensitive aggregate. Raw repository paths stay only in memory;
 * no credential, file content or model text is emitted to logs.
 */
export class AdkToolProgress {
  readonly #readPaths = new Set<string>();
  #successfulReads = 0;
  #failedReads = 0;
  #duplicateReads = 0;
  #successfulWrites = 0;
  #failedWrites = 0;
  // write_files calls refused by the local checks before any forwarding
  // (closed-list reasons only; recovered or not, they stay visible).
  readonly #localWriteRefusalCalls = new Set<number>();
  readonly #localWriteRefusalReasons = new Set<string>();
  #requiresFreshEngineerApproval = false;
  #typecheckScopeSummary:TypecheckScopeSummary|null = null;

  /** Sticky trusted control-plane referral. This never creates a permission. */
  get requiresFreshEngineerApproval(): boolean {
    return this.#requiresFreshEngineerApproval;
  }

  get typecheckScopeSummary():TypecheckScopeSummary|null {
    return this.#typecheckScopeSummary;
  }

  observe(event: AdkControlledToolOutcome): void {
    if(event.name === "run_tests" && !event.payload.ok &&
       event.payload.error.kind==="tests_failed"){
      const details=event.payload.error.details;
      // The trusted referral flag is sticky even when an older runner has
      // not supplied a recognized failed phase; never silently clear it.
      if(details!==null&&typeof details==="object"&&!Array.isArray(details)&&
         (details as {repair_requires_new_approval?:unknown})
           .repair_requires_new_approval===true){
        this.#requiresFreshEngineerApproval=true;
        this.#typecheckScopeSummary=
          safeRunnerFailedPhaseHint(details)?.typecheck_scope_summary??null;
      }
    }
    if (event.name === "read_file") {
      if (!event.payload.ok) {
        this.#failedReads++;
        return;
      }
      this.#successfulReads++;
      const path = event.arguments.path;
      if (typeof path === "string") {
        if (this.#readPaths.has(path)) this.#duplicateReads++;
        this.#readPaths.add(path);
      }
      return;
    }
    if (event.name === "update_file" || event.name === "create_file") {
      if (event.payload.ok) this.#successfulWrites++;
      else this.#failedWrites++;
      if (!event.payload.ok && event.localRefusal) {
        this.#localWriteRefusalCalls.add(event.localRefusal.call);
        this.#localWriteRefusalReasons.add(event.localRefusal.reason);
      }
    }
  }

  snapshot(): {
    successful_reads: number;
    distinct_read_paths: number;
    duplicate_reads: number;
    failed_reads: number;
    successful_writes: number;
    failed_writes: number;
    local_write_refusals?: number;
    local_write_refusal_reasons?: string[];
  } {
    return {
      successful_reads: this.#successfulReads,
      distinct_read_paths: this.#readPaths.size,
      duplicate_reads: this.#duplicateReads,
      failed_reads: this.#failedReads,
      successful_writes: this.#successfulWrites,
      failed_writes: this.#failedWrites,
      // Present only when such refusals happened: event shapes are otherwise unchanged.
      ...(this.#localWriteRefusalCalls.size > 0 ? {
        local_write_refusals: this.#localWriteRefusalCalls.size,
        local_write_refusal_reasons: [...this.#localWriteRefusalReasons].sort()
      } : {})
    };
  }
}
