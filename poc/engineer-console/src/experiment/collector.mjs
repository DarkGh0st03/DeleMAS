/**
 * In-memory collector of the existing timing lines for experimental exports.
 *
 * Measurement only. It never changes, delays or blocks an authorization,
 * audit or model decision: it observes the JSON timing lines the owner
 * process already writes (stdout / stderr, opt-in through
 * DELEMAS_EXPERIMENT_TIMING and DELEMAS_AUTH_TIMING), keeps an allowlisted,
 * sanitised copy in memory for each live session and hands it over when the
 * session ends. No synchronous disk write happens per event; any collector
 * failure is swallowed and only marks the session's measurements incomplete.
 *
 * Not captured here: lines written directly to file descriptor 2 by native
 * code (the Rust verifier's `vc_verification_timing`) and lines of other
 * containers (the Runner's `runner_phase_timing`). Those are ingested offline
 * from timestamped container logs (deploy/diagnostics/experiment-export.mjs).
 */
import {performance} from "node:perf_hooks";

/** Timing events kept for exports (anything else is ignored). */
export const COLLECTED_EVENTS = Object.freeze([
  "credential_lifecycle_timing", "native_crypto_ipc_timing", "mcp_crypto_timing", "mcp_worker_timing",
  "orchestrator_decision_timing", "adk_llm_timing", "adk_role_timing", "adk_role_not_started", "adk_tool_timing", "a2a_timing",
  "capagent_verification_timing", "credential_op_timing", "evm_tx_timing", "vc_verification_timing",
  "runner_phase_timing"
]);
const EVENTS = new Set(COLLECTED_EVENTS);
const MAX_EVENTS_PER_SESSION = 20000;
const MAX_STRING = 120;
const SAFE_STRING = /^[A-Za-z0-9 _.:\/@#=,+-]{0,120}$/u;

/**
 * Allowlisted copy of one event: numbers, booleans, short plain strings and
 * nested objects/arrays of the same (depth ≤ 3). Strings that do not look
 * like identifiers are dropped: no credential, key, presentation or source
 * content can be carried even if a caller made a mistake.
 */
export function sanitizeEvent(value, depth = 0) {
  if (value === null || typeof value === "boolean") return value;
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  if (typeof value === "string") return value.length <= MAX_STRING && SAFE_STRING.test(value) ? value : undefined;
  if (depth >= 3 || typeof value !== "object") return undefined;
  if (Array.isArray(value)) return value.slice(0, 64).map(v => sanitizeEvent(v, depth + 1)).filter(v => v !== undefined);
  const out = {};
  for (const [k, v] of Object.entries(value).slice(0, 64)) {
    if (!/^[a-z][a-z0-9_]{0,63}$/u.test(k)) continue;
    const s = sanitizeEvent(v, depth + 1);
    if (s !== undefined) out[k] = s;
  }
  return out;
}

/** Parse one output line; returns a sanitised event or null. */
export function parseTimingLine(line, receivedAtMs = Date.now()) {
  const text = String(line).trim();
  if (!text.startsWith("{\"") || text.length > 65536) return null;
  let parsed;
  try { parsed = JSON.parse(text); } catch { return null; }
  if (!parsed || typeof parsed.event !== "string" || !EVENTS.has(parsed.event)) return null;
  const event = sanitizeEvent(parsed);
  event.received_at = new Date(receivedAtMs).toISOString();
  return event;
}

export class ExperimentCollector {
  #sessions = new Map(); // id -> {events, dropped, started}
  #installed = false;
  #originals = [];

  /** Start capturing the owner's stdout and stderr lines (idempotent). */
  install(streams = [process.stdout, process.stderr]) {
    if (this.#installed) return;
    this.#installed = true;
    for (const stream of streams) {
      const original = stream.write;
      this.#originals.push([stream, original]);
      let pending = "";
      const collector = this;
      stream.write = function (chunk, ...rest) {
        const result = original.call(this, chunk, ...rest);
        try {
          if (collector.#sessions.size) {
            pending += typeof chunk === "string" ? chunk : Buffer.isBuffer(chunk) ? chunk.toString("utf8") : "";
            if (pending.length > 262144) pending = "";
            let nl;
            while ((nl = pending.indexOf("\n")) >= 0) {
              const line = pending.slice(0, nl); pending = pending.slice(nl + 1);
              collector.observeLine(line);
            }
          } else pending = "";
        } catch { /* measurement never interferes */ }
        return result;
      };
    }
  }

  uninstall() {
    for (const [stream, original] of this.#originals) stream.write = original;
    this.#originals = []; this.#installed = false;
  }

  /** A session starts collecting (Planning start). */
  begin(id) {
    if (!this.#sessions.has(id)) this.#sessions.set(id, {events: [], dropped: 0, ambiguous: 0, started: performance.now()});
  }

  /** Attribute one line to the live session; ambiguous when several sessions are live. */
  observeLine(line) {
    if (!this.#sessions.size) return;
    const event = parseTimingLine(line);
    if (!event) return;
    const live = [...this.#sessions.values()];
    if (live.length > 1) { for (const s of live) s.ambiguous++; return; }
    const s = live[0];
    if (s.events.length >= MAX_EVENTS_PER_SESSION) { s.dropped++; return; }
    s.events.push(event);
  }

  /** The session ends: returns its events and completeness counters, and stops collecting for it. */
  end(id) {
    const s = this.#sessions.get(id);
    this.#sessions.delete(id);
    if (!s) return {events: [], dropped_events: 0, ambiguous_events: 0, collected: false};
    return {events: s.events, dropped_events: s.dropped, ambiguous_events: s.ambiguous, collected: this.#installed};
  }

  isCollecting(id) { return this.#sessions.has(id); }
}
