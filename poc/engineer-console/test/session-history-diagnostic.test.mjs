// deploy/diagnostics/session-history.mjs: read-only, tolerant of older session
// formats, never prints secrets, and never infers a write-set from defaults.
import assert from "node:assert/strict";
import test from "node:test";
import {mkdtempSync, mkdirSync, writeFileSync, readdirSync} from "node:fs";
import {tmpdir} from "node:os";
import {join, dirname} from "node:path";
import {fileURLToPath} from "node:url";
import {execFileSync} from "node:child_process";

const script = join(dirname(fileURLToPath(import.meta.url)), "../../../deploy/diagnostics/session-history.mjs");
const run = (dir, ...args) => execFileSync(process.execPath, [script, dir, ...args], {encoding: "utf8"});

test("session history: old and new formats, inferred no-write Tasks, no secrets", () => {
  const dir = mkdtempSync(join(tmpdir(), "hist-"));
  const put = (id, s, extra = {}) => {
    mkdirSync(join(dir, "sessions", id, "keys"), {recursive: true});
    writeFileSync(join(dir, "sessions", id, "session.json"), JSON.stringify(s));
    for (const [f, c] of Object.entries(extra)) writeFileSync(join(dir, "sessions", id, f), c);
  };
  // Older format: no model_calls, no approval, no write-set decisions.
  put("s-aaaaaaaaaaaa", {id: "s-aaaaaaaaaaaa", created_at: "2026-11-20T10:00:00Z", phase: "completed", mode: "gemini",
    repository: {owner: "thesis", name: "demo"}, requirement: "Use key AIzaSyA1234567890123456789012 please",
    gateway_decisions: [{at: "2026-11-20T10:01:00Z", agent: "backend", tool: "update_file", decision: "allow",
      reason: "verified_policy_allowed_gitea_execution", resource: "x/files/src/a.ts"}],
    log: [{at: "2026-11-20T10:00:30Z", text: "Orchestrator → backend: edit a"}]});
  // Newer format: a write-set Task and a single-file update Task without any write.
  put("s-bbbbbbbbbbbb", {id: "s-bbbbbbbbbbbb", created_at: "2026-12-08T10:00:00Z", phase: "completed", mode: "gemini",
    approval: {permission_count: 9, permission_ids: ["p1"], signature: "SECRET-SIGNATURE"},
    model_calls: [{role: "backend", model: "m-1", tools: ["write_files"]}, {role: "frontend", model: "m-1", tools: [], preview: "x.ts already does it"}],
    gateway_decisions: [
      {at: "2026-12-08T10:02:00Z", agent: "backend", tool: "update_file", decision: "allow", reason: "verified_policy_allowed_write_set_item_staged"},
      {at: "2026-12-08T10:02:01Z", agent: "backend", tool: "update_file", decision: "allow", reason: "verified_policy_allowed_gitea_write_set_published"},
      {at: "2026-12-08T10:04:00Z", agent: "frontend", tool: "read_file", decision: "allow", reason: "verified_policy_allowed_gitea_execution"},
      {at: "2026-12-08T10:06:00Z", agent: "test", tool: "run_tests", decision: "allow", reason: "verified_policy_allowed_gitea_execution"}],
    log: [{at: "2026-12-08T10:01:00Z", text: "Orchestrator → backend: write-set", assignment: {agent: "backend", task_id: "task-2", operations: "read_file, update_file"}},
      {at: "2026-12-08T10:03:00Z", text: "Orchestrator → frontend: maybe", assignment: {agent: "frontend", task_id: "task-3", operations: "read_file, update_file"}},
      {at: "2026-12-08T10:05:00Z", text: "Orchestrator → test: run", assignment: {agent: "test", task_id: "task-4", operations: "run_tests"}}],
    pull_request: {number: 7}}, {"keys/engineer.pem": "-----BEGIN PRIVATE KEY-----\nNOT-A-REAL-KEY\n"});
  put("s-cccccccccccc", "not json");
  writeFileSync(join(dir, "sessions", "s-cccccccccccc", "session.json"), "{broken");
  const before = readdirSync(join(dir, "sessions")).length;
  const out = run(dir);
  assert.equal(readdirSync(join(dir, "sessions")).length, before, "nothing written");
  assert.doesNotMatch(out, /AIza|SECRET-SIGNATURE|PRIVATE KEY|NOT-A-REAL-KEY|"p1"/u);
  assert.match(out, /\[redacted\]/u);
  assert.match(out, /unreadable/u);
  const block = id => out.split("=".repeat(78)).find(b => b.includes(id));
  const old = block("s-aaaaaaaaaaaa");
  assert.match(old, /write_sets_published\s+0/u);
  assert.match(old, /write_files_calls\s+not recorded/u);
  assert.match(old, /models\s+not recorded/u);
  assert.match(old, /tasks\s+backend\[\?\]/u);
  const cur = block("s-bbbbbbbbbbbb");
  assert.match(cur, /write_sets_published\s+1/u);
  assert.match(cur, /signed_permissions\s+9/u);
  assert.match(cur, /update_tasks_without_write\s+frontend\/task-3 \(session continued\)/u);
  assert.match(cur, /specialist_last_text\s+frontend: x\.ts already does it/u);
  assert.match(cur, /run_tests\s+PASS/u);
  const csv = run(dir, "--csv").trim().split("\n");
  assert.equal(csv.length, 4, "header + 3 sessions");
  assert.match(csv[0], /^id,created_at,mode,outcome/u);
});

test("session history shows framework, provider, model and reasoning; never a Claude key", () => {
  const dir = mkdtempSync(join(tmpdir(), "hist-model-"));
  mkdirSync(join(dir, "sessions", "s-dddddddddddd"), {recursive: true});
  writeFileSync(join(dir, "sessions", "s-dddddddddddd", "session.json"), JSON.stringify({
    id: "s-dddddddddddd", created_at: "2026-12-09T10:00:00Z", phase: "completed", mode: "live",
    delegation_mechanism: "capagent", requirement: "use sk-ant-api03-ABCDEFGHIJKLMNOP now",
    model_config: {provider: "anthropic", model: "claude-sonnet-5-5", reasoning: {parameter: "effort", value: "low"}},
    model_calls: [{role: "planner", model: "claude-sonnet-5-5", tools: []}]}));
  const out = run(dir);
  assert.match(out, /framework\s+capagent/u);
  assert.match(out, /model_provider\s+anthropic/u);
  assert.match(out, /model\s+claude-sonnet-5-5/u);
  assert.match(out, /reasoning\s+effort=low/u);
  assert.doesNotMatch(out, /sk-ant-api03/u);
});
