#!/usr/bin/env node
/**
 * Read-only history of DeleMAS console sessions, for diagnosis.
 *
 *   node session-history.mjs STATE_DIR [--csv] [--limit N]
 *
 * STATE_DIR is the console state directory (the `state` volume, mounted
 * read-only, e.g. /state). Only STATE_DIR/sessions/<id>/session.json files
 * are read; nothing is written, and no other file of a session (keys,
 * approvals, receipts, audit trails) is opened.
 *
 * Printed per session, where recorded: id, date, mode, outcome, repository
 * and base revision, requirement (shortened), delegation framework, model
 * provider / model / reasoning setting (Phase 4 sessions), model ids, signed permission
 * count, the Tasks the Orchestrator assigned (role and operations), Gateway
 * decisions, published write-sets, write_files calls, run_tests results,
 * Draft PR, error, and update Tasks that ended without any write (a possible
 * "no change needed" outcome, INFERRED: not recorded explicitly).
 *
 * Never printed: approval ids, signatures, digests, keys, proposals, file
 * contents. Fields absent in older session formats are shown as "-". The
 * configuration switches of a session (DELEMAS_BATCH_WRITES etc.) are NOT
 * recorded in session.json: write-sets are reported only when Gateway
 * decisions show that one was published, never assumed from defaults.
 */
import {readdirSync, readFileSync, statSync} from "node:fs";
import {join} from "node:path";

const args = process.argv.slice(2);
const dir = args.find(a => !a.startsWith("--"));
if (!dir) {
  console.error("usage: node session-history.mjs STATE_DIR [--csv] [--limit N]");
  process.exit(2);
}
const csv = args.includes("--csv");
const limitAt = args.indexOf("--limit");
const limit = limitAt >= 0 ? Number(args[limitAt + 1]) : Infinity;

// Defensive redaction for free text (requirements, errors, previews).
const SECRET = /AIza[0-9A-Za-z_-]{20,}|sk-ant-[0-9A-Za-z_-]{8,}|gh[pousr]_[0-9A-Za-z]{20,}|eyJ[0-9A-Za-z_-]{10,}\.[0-9A-Za-z_-]+|-----BEGIN [A-Z ]+-----/gu;
const clean = (v, n = 160) => v === undefined || v === null || v === "" ? "-"
  : String(v).replace(SECRET, "[redacted]").replace(/\s+/gu, " ").trim().slice(0, n);
const arr = v => Array.isArray(v) ? v : [];
const pathOf = r => typeof r === "string" ? decodeURIComponent(r.split("/files/").pop().split(": ").pop()) : "";

function summarize(s) {
  const decisions = arr(s.gateway_decisions);
  const log = arr(s.log);
  const calls = arr(s.model_calls);
  // Tasks assigned by the Orchestrator: structured entries, or the text form.
  const tasks = [];
  for (const e of log) {
    const a = e?.assignment;
    const m = /^Orchestrator (?:→|->) ([a-z]+): /u.exec(e?.text ?? "");
    if (a || m) tasks.push({at: e.at ?? "", role: a?.agent ?? m[1], ops: a?.operations ?? "", task_id: a?.task_id ?? ""});
  }
  const writes = decisions.filter(d => ["update_file", "create_file", "write_files"].includes(d?.tool));
  const published = decisions.filter(d => /write_set_published/u.test(d?.reason ?? "")).length;
  const staged = decisions.filter(d => /write_set_item_staged/u.test(d?.reason ?? "")).length;
  const singleWrites = writes.filter(d => d?.decision === "allow" && !/write_set/u.test(d?.reason ?? "")).length;
  const writeFilesCalls = calls.filter(c => arr(c?.tools).includes("write_files")).length;
  const runs = decisions.filter(d => d?.tool === "run_tests")
    .map(d => d?.decision !== "allow" ? "denied" : /tests_failed/u.test(d?.reason ?? "") ? "FAIL" : "PASS");
  // Update Tasks that ended without any write of their role before the next
  // assignment: possible verified "no change", or an incomplete Task.
  const noWrite = [];
  tasks.forEach((t, i) => {
    if (!/update_file|write_files/u.test(t.ops)) return;
    const end = tasks[i + 1]?.at ?? "￿";
    const own = decisions.filter(d => d?.agent === t.role && (d?.at ?? "") >= t.at && (d?.at ?? "") < end);
    if (!own.some(d => ["update_file", "create_file", "write_files"].includes(d?.tool) && d?.decision === "allow"))
      noWrite.push(`${t.role}${t.task_id ? "/" + t.task_id : ""}${tasks[i + 1] ? " (session continued)" : " (last Task)"}`);
  });
  // Last model text of each specialist role without tool calls (Gemini sessions only).
  const reports = [];
  for (const role of new Set(calls.map(c => c?.role).filter(r => r && r !== "orchestrator" && r !== "planner"))) {
    const last = calls.filter(c => c?.role === role).at(-1);
    if (last && !arr(last.tools).length && last.preview) reports.push(`${role}: ${clean(last.preview, 200)}`);
  }
  const approval = s.approval ?? {};
  const signed = approval.permission_count ?? (Array.isArray(approval.permission_ids) ? approval.permission_ids.length : undefined);
  return {
    id: s.id ?? "-", created_at: s.created_at ?? "-", mode: s.mode ?? "-", outcome: s.phase ?? "-",
    repository: s.repository ? `${s.repository.owner ?? "?"}/${s.repository.name ?? "?"}` : "-",
    base_sha: (s.base_sha ?? "-").slice(0, 12), requirement: clean(s.requirement),
    framework: s.delegation_mechanism ?? (s.id ? "delemas" : "-"),
    model_provider: s.model_config?.provider ?? (s.mode === "gemini" ? "gemini" : "-"),
    model: s.model_config?.model ?? "-",
    reasoning: s.model_config ? `${s.model_config.reasoning?.parameter}=${s.model_config.reasoning?.value}` : "-",
    models: [...new Set(calls.map(c => c?.model).filter(Boolean))].join(" ") || (calls.length ? "-" : "not recorded"),
    signed_permissions: signed ?? "-",
    tasks: tasks.map(t => `${t.role}[${t.ops || "?"}]`).join("; ") || "-",
    gateway_decisions: decisions.length, denied: decisions.filter(d => d?.decision && d.decision !== "allow").length,
    write_sets_published: published, write_set_items: staged, single_writes: singleWrites,
    write_files_calls: calls.length ? writeFilesCalls : "not recorded",
    write_files_calls_without_publication: calls.length ? Math.max(0, writeFilesCalls - published) : "not recorded",
    update_tasks_without_write: noWrite.join("; ") || "-",
    specialist_last_text: reports.join(" | ") || "-",
    run_tests: runs.join(" ") || "-", draft_pr: s.pull_request?.number ?? "-", error: clean(s.error, 240)
  };
}

const root = join(dir, "sessions");
let ids;
try { ids = readdirSync(root).filter(n => /^s-[0-9a-f]{6,}$/u.test(n)); }
catch (error) { console.error(`cannot read ${root}: ${error.message}`); process.exit(1); }
const rows = [];
for (const id of ids) {
  const file = join(root, id, "session.json");
  try {
    if (!statSync(file).isFile()) continue;
    rows.push(summarize(JSON.parse(readFileSync(file, "utf8"))));
  } catch (error) {
    rows.push({id, created_at: "-", outcome: "unreadable: " + clean(error.message, 80)});
  }
}
rows.sort((a, b) => String(a.created_at).localeCompare(String(b.created_at)));
const shown = rows.slice(-limit);
if (csv) {
  const cols = Object.keys(summarize({}));
  const q = v => `"${String(v ?? "-").replace(/"/gu, '""')}"`;
  console.log(cols.join(","));
  for (const r of shown) console.log(cols.map(c => q(r[c])).join(","));
} else {
  for (const r of shown) {
    console.log("=".repeat(78));
    for (const [k, v] of Object.entries(r)) console.log(`${k.padEnd(38)} ${v}`);
  }
  const ws = rows.filter(r => r.write_sets_published > 0).length;
  console.log("=".repeat(78));
  console.log(`${rows.length} sessions; ${ws} with at least one published write-set; ` +
    `${rows.filter(r => r.update_tasks_without_write && r.update_tasks_without_write !== "-").length} with update Tasks that ended without a write.`);
  console.log("Write-sets are counted only from Gateway decisions; switches are not recorded per session.");
}
