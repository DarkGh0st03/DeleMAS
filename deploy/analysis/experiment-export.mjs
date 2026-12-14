#!/usr/bin/env node
/**
 * Export experimental session records (read-only).
 *
 *   node deploy/analysis/experiment-export.mjs STATE_DIR OUT_DIR [--log FILE]... [--session ID]...
 *
 * STATE_DIR is the console state directory (the `state` volume, mounted
 * read-only). For every session (or only the listed ones) it writes
 * OUT_DIR/sessions/<id>.json (delemas-session-export/v2, with integrity
 * checksums) and the CSV tables OUT_DIR/*.csv. --log ingests timestamped
 * container logs (`docker compose logs --timestamps --no-color app runner`)
 * for the native verifier and Runner timing lines.
 *
 * Never read: keys, approvals, receipts, audit trails or any file other than
 * session.json, experiment-events.json and experiment-final.json.
 */
import {mkdirSync, readFileSync, readdirSync, writeFileSync, existsSync} from "node:fs";
import {join} from "node:path";
import {buildExport, toCsv, sessionRow} from "../../poc/engineer-console/src/experiment/export.mjs";
import {parseLogLines, attributeToSessions} from "../../poc/engineer-console/src/experiment/ingest.mjs";

const args = process.argv.slice(2);
const positional = [], logs = [], only = [];
for (let i = 0; i < args.length; i++) {
  if (args[i] === "--log") logs.push(args[++i]);
  else if (args[i] === "--session") only.push(args[++i]);
  else positional.push(args[i]);
}
const [stateDir, outDir] = positional;
if (!stateDir || !outDir) {
  console.error("usage: node experiment-export.mjs STATE_DIR OUT_DIR [--log FILE]... [--session ID]...");
  process.exit(2);
}
const read = p => { try { return JSON.parse(readFileSync(p, "utf8")); } catch { return null; } };
const root = join(stateDir, "sessions");
const ids = readdirSync(root).filter(n => /^s-[0-9a-f]{12}$/u.test(n) && (!only.length || only.includes(n))).sort();
const records = ids.map(id => {
  const session = read(join(root, id, "session.json"));
  if (!session) return null;
  const events = read(join(root, id, "experiment-events.json"));
  const final = read(join(root, id, "experiment-final.json"));
  if (final?.repository_change) session.repository_change = final.repository_change;
  const end = final?.ended_at ?? session.log?.at(-1)?.at ?? null;
  if (final?.ended_at && session.experiment_manifest && !session.experiment_manifest.timestamps?.ended_at)
    session.experiment_manifest = {...session.experiment_manifest,
      timestamps: {...session.experiment_manifest.timestamps, ended_at: final.ended_at}};
  return {id, session, events: events ?? {events: [], collected: false}, window: {id, start: session.created_at, end}};
}).filter(Boolean);

const ingested = logs.flatMap(f => parseLogLines(readFileSync(f, "utf8")));
const attribution = attributeToSessions(ingested, records.map(r => r.window));
mkdirSync(join(outDir, "sessions"), {recursive: true});
const tables = {sessions: [], model_invocations: [], authorization_decisions: [], credential_operations: [],
  tasks: [], runner_runs: [], failure_events: [], timing_events: []};
const refused = [];
for (const r of records) {
  let bundle;
  try { bundle = buildExport({session: r.session, eventsBundle: r.events, ingested: attribution.byId.get(r.id) ?? []}); }
  catch (error) { refused.push({id: r.id, reason: error.message}); continue; }
  writeFileSync(join(outDir, "sessions", r.id + ".json"), JSON.stringify(bundle, null, 1) + "\n");
  const row = sessionRow(bundle);
  tables.sessions.push(row);
  const key = {session_id: r.id, mechanism: row.mechanism, provider: row.provider, model: row.model,
    run_class: row.run_class, synthetic: row.synthetic};
  for (const t of ["model_invocations", "authorization_decisions", "credential_operations", "tasks", "runner_runs", "failure_events"])
    tables[t].push(...bundle[t].map(x => ({...key, ...x})));
  tables.timing_events.push(...bundle.timing_events.map(e => ({...key, event: e.event, at: e.at ?? e.log_at ?? e.received_at,
    ingested: !!e.ingested, fields: Object.fromEntries(Object.entries(e).filter(([k]) =>
      !["event", "at", "log_at", "received_at", "ingested", "pid", "t_ms"].includes(k)))})));
}
for (const [name, rows] of Object.entries(tables)) writeFileSync(join(outDir, name + ".csv"), toCsv(rows));
const report = {sessions_exported: tables.sessions.length, sessions_refused: refused,
  log_lines_ingested: ingested.length, log_lines_ambiguous: attribution.ambiguous, log_lines_unattributed: attribution.unattributed};
writeFileSync(join(outDir, "export-report.json"), JSON.stringify(report, null, 1) + "\n");
console.log(JSON.stringify(report));
if (!existsSync(join(outDir, "sessions.csv"))) process.exit(1);
