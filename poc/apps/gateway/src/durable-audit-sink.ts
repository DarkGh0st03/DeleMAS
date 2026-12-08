/**
 * Durable Gateway audit trail (docs/ACCOUNTABILITY.md).
 *
 * One JSON Lines file per session, in an owner-private directory (0700, file
 * 0600, no symlinks), appended synchronously and fsync'd record by record.
 * Every record carries the session identifier and a gap-free sequence
 * number. The in-memory event list of the parent class is kept for the
 * console's live view.
 *
 * Persistence failure is not silent: the sink becomes unavailable, reports
 * once on stderr, and the Gateway refuses every later request
 * (`assertAuditAvailable`), so no new effect can happen without its record.
 * Rejected, unauthenticated requests are bounded: after `maxRejections`
 * records one suppression marker is written and further rejections are only
 * counted (the requests are still refused).
 *
 * Size: every admissible record fits the limit (512 KiB). The largest, a
 * composite read of 12 files whose 255-character branch and 2048-character
 * paths are 3-byte UTF-8 characters (percent-encoded in the resource URIs)
 * with 4096-character identifiers, is about 267 KB. Above the limit,
 * optional diagnostics (timings, error detail) are dropped; an attributed record that still does not fit is NOT
 * replaced by a reduced one: persistence fails and the Gateway refuses the
 * operation (fail closed). Only unauthenticated rejection records may be
 * reduced to their bounded essentials.
 *
 * Lifecycle: `close()` refuses every new request at once and closes the
 * file when the operations already admitted (`acquire`/`release`, held by
 * Execute) have recorded their outcome.
 *
 * The file is an accountability record for the trusted owner, not a
 * tamper-evident log: integrity relies on the owner-private directory.
 */
import {
  closeSync, constants, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync, writeSync
} from "node:fs";
import { join } from "node:path";
import { InMemoryAuditSink } from "./prepare.ts";
import type { AuditEvent } from "./types.ts";

const SESSION = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const MAX_RECORD_BYTES = 524_288;
/** Diagnostics that may be dropped to fit the limit; never identities or operations. */
const OPTIONAL_FIELDS = ["provider_error_detail", "detail", "verification_ms", "opa_ms", "provider_ms",
  "total_ms", "write_set_reverification_ms", "vp_size_bytes", "prepare_ms"];

export interface DurableAuditSinkOptions {
  directory: string;
  session_id: string;
  /** Rejections of unauthenticated requests recorded before suppression. */
  maxRejections?: number;
  /** Keep events in memory as well (console live view). Default true. */
  retainInMemory?: boolean;
}

export class DurableAuditSink extends InMemoryAuditSink {
  readonly path: string;
  readonly sessionId: string;
  readonly #maxRejections: number;
  readonly #retain: boolean;
  #fd: number | undefined;
  #seq = 0;
  #rejections = 0;
  #suppressed = 0;
  #available = true;
  #closing = false;
  #inflight = 0;

  constructor(options: DurableAuditSinkOptions) {
    super();
    if (!options || typeof options.directory !== "string" || !options.directory.startsWith("/"))
      throw Error("Durable audit directory must be an absolute path");
    if (typeof options.session_id !== "string" || !SESSION.test(options.session_id))
      throw Error("Durable audit session identifier is invalid");
    this.sessionId = options.session_id;
    this.#maxRejections = options.maxRejections ?? 5000;
    this.#retain = options.retainInMemory ?? true;
    mkdirSync(options.directory, { recursive: true, mode: 0o700 });
    const dir = lstatSync(options.directory);
    if (!dir.isDirectory() || dir.isSymbolicLink() || (dir.mode & 0o077) !== 0 ||
        (typeof process.getuid === "function" && dir.uid !== process.getuid()))
      throw Error("Durable audit directory is not owner-private");
    this.path = join(options.directory, "gateway-audit.jsonl");
    this.#fd = openSync(this.path,
      constants.O_WRONLY | constants.O_CREAT | constants.O_APPEND | constants.O_NOFOLLOW, 0o600);
    const st = fstatSync(this.#fd);
    if (!st.isFile() || st.nlink !== 1 || (st.mode & 0o077) !== 0 ||
        (typeof process.getuid === "function" && st.uid !== process.getuid())) {
      closeSync(this.#fd);
      throw Error("Durable audit file is not an owner-private regular file");
    }
    // Continue an existing session file (Gateway restart): sequence numbers
    // restart, the per-record timestamps and session identifier still order them.
  }

  /** False once any record could not be persisted, or once closing began. */
  get available(): boolean { return this.#available && !this.#closing && this.#fd !== undefined; }
  /** True while the file is open (outcome records can still be written). */
  get open(): boolean { return this.#fd !== undefined; }
  get inflight(): number { return this.#inflight; }

  /** An admitted operation that must still record its outcome. */
  acquire(): void { this.#inflight += 1; }
  release(): void {
    this.#inflight = Math.max(0, this.#inflight - 1);
    if (this.#closing && this.#inflight === 0) this.#closeFile();
  }
  get recordsWritten(): number { return this.#seq; }
  get suppressedRejections(): number { return this.#suppressed; }

  override emit(event: AuditEvent): void {
    if (event.event === "authorization_rejected") {
      this.#rejections += 1;
      if (this.#rejections > this.#maxRejections) {
        this.#suppressed += 1;
        if (this.#suppressed === 1)
          this.#persist({ event: "audit_rejections_suppressed", timestamp: event.timestamp,
            max_rejections: this.#maxRejections } as never);
        return;
      }
    }
    if (this.#retain) super.emit(event);
    this.#persist(event);
  }

  #persist(event: AuditEvent): void {
    if (!this.#available || this.#fd === undefined) {
      this.#available = false;
      return;
    }
    try {
      const sequence = this.#seq + 1;
      const record: Record<string, unknown> = { seq: sequence, session_id: this.sessionId, ...event };
      let line = JSON.stringify(record);
      if (Buffer.byteLength(line, "utf8") > MAX_RECORD_BYTES) {
        for (const field of OPTIONAL_FIELDS) delete record[field];
        record.diagnostics_omitted = true;
        line = JSON.stringify(record);
      }
      if (Buffer.byteLength(line, "utf8") > MAX_RECORD_BYTES) {
        if (record.event !== "authorization_rejected" || record.attribution !== "unverified")
          // Never persist an attributed record without its attribution.
          throw Error("Attributed audit record exceeds the record size limit");
        line = JSON.stringify({ seq: sequence, session_id: this.sessionId, event: record.event,
          timestamp: record.timestamp, stage: record.stage, reason: record.reason, status: record.status,
          attribution: "unverified", record_reduced: true });
      }
      const buffer = Buffer.from(line + "\n", "utf8");
      let offset = 0;
      while (offset < buffer.length) offset += writeSync(this.#fd, buffer, offset);
      fsyncSync(this.#fd);
      this.#seq = sequence;
    } catch (error) {
      this.#available = false;
      process.stderr.write(`gateway audit persistence failed: ${
        error instanceof Error ? error.name : "Error"}; refusing further requests\n`);
    }
  }

  /** Refuse new requests now; close the file once admitted operations ended. */
  close(): void {
    this.#closing = true;
    if (this.#inflight === 0) this.#closeFile();
  }

  #closeFile(): void {
    if (this.#fd !== undefined) {
      try { closeSync(this.#fd); } catch { /* already closed */ }
      this.#fd = undefined;
    }
  }
}
