/**
 * Opt-in timing lines (DELEMAS_EXPERIMENT_TIMING=1; off by default, and then
 * nothing is emitted). Measurement only: never read back, never sent to a model, never part of an
 * authorization decision. One JSON object per line on stdout of the OWNER
 * process (where the existing adk_*, a2a_* timing lines already go), with a
 * wall-clock timestamp and a monotonic high-resolution clock for durations.
 *
 * Never emitted inside an owner-private MCP stdio worker: there stdout is the
 * MCP protocol channel. Fields are restricted by the callers to numbers,
 * counts, sizes, operation names and opaque correlation identifiers: no
 * credential, key, token, signature, presentation or source content.
 */
import {performance} from "node:perf_hooks";

/** Monotonic milliseconds (high resolution) for durations. */
export const monotonicMs = () => performance.now();

/** Rounded duration between two monotonicMs() readings. */
export const elapsedMs = (start, end = performance.now()) => Math.round((end - start) * 1000) / 1000;

const MCP_WORKER = process.env.OWNER_PRIVATE_NATIVE_MCP_WORKER === "1" ||
  typeof process.env.OWNER_PRIVATE_MCP_OPERATION === "string";

/** Whether the opt-in timing hooks are enabled (trusted owner environment). */
export const timingEnabled = (env = process.env) => env.DELEMAS_EXPERIMENT_TIMING === "1";

/** Emit one timing line; any failure is swallowed (measurement never interferes). */
export function emitTiming(event, fields) {
  if (MCP_WORKER || !timingEnabled()) return;
  try {
    process.stdout.write(JSON.stringify({event, at: new Date().toISOString(),
      t_ms: Math.round((performance.timeOrigin + performance.now()) * 1000) / 1000, pid: process.pid, ...fields}) + "\n");
  } catch { /* measurement only */ }
}

/** Byte length of a JSON-serialisable value (sizes only, never content). */
export function jsonBytes(value) {
  try { return typeof value === "string" ? Buffer.byteLength(value, "utf8") : Buffer.byteLength(JSON.stringify(value), "utf8"); }
  catch { return null; }
}
