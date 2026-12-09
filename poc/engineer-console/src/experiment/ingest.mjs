/**
 * Offline ingestion of timing lines from timestamped container logs
 * (`docker compose logs --timestamps --no-color app runner`), for the
 * streams the in-process collector cannot observe: the Rust verifier's
 * `vc_verification_timing` (native stderr) and the Runner's
 * `runner_phase_timing` (another container).
 *
 * A line is attributed to a session only when its timestamp falls inside
 * exactly one session window [created_at, ended_at]; lines in overlapping
 * windows are counted as ambiguous and not attributed.
 */
import {parseTimingLine} from "./collector.mjs";

const PREFIX = /^(?:[\w.-]+\s*\|\s*)?(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z)\s+(.*)$/u;
/** Only the streams not already collected in-process are ingested (no double counting). */
export const INGESTED_EVENTS = new Set(["vc_verification_timing", "runner_phase_timing"]);

export function parseLogLines(text) {
  const out = [];
  for (const raw of String(text).split("\n")) {
    const m = PREFIX.exec(raw.trim());
    if (!m) continue;
    const event = parseTimingLine(m[2], Date.parse(m[1]));
    if (event && INGESTED_EVENTS.has(event.event)) out.push({...event, log_at: new Date(Date.parse(m[1])).toISOString()});
  }
  return out;
}

/** windows: [{id, start, end}] (ISO). Returns {byId: Map(id -> events), ambiguous, unattributed}. */
export function attributeToSessions(events, windows) {
  const byId = new Map(windows.map(w => [w.id, []]));
  let ambiguous = 0, unattributed = 0;
  for (const e of events) {
    const t = Date.parse(e.log_at);
    const hits = windows.filter(w => t >= Date.parse(w.start) && (!w.end || t <= Date.parse(w.end)));
    if (hits.length === 1) byId.get(hits[0].id).push(e);
    else if (hits.length > 1) ambiguous++;
    else unattributed++;
  }
  return {byId, ambiguous, unattributed};
}
