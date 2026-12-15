/**
 * FREE, deterministic stand-ins for the Execution models (no AI, no provider).
 *
 * They drive the REAL operational chain: Orchestrator Tasks, one signed Child
 * DC per Task, VPs verified by the Rust core, OPA, read -> CAS update on Gitea,
 * Docker Runner and Draft PR. They do NOT implement the requirement: each
 * worker appends one comment marked SIMULATED to the file it was assigned, so
 * that a real, reviewable diff goes through every authorization step.
 *
 * Models are untrusted input for the owner: the review host re-checks every
 * Task against the Engineer-signed grant whatever these models answer.
 */
import {BaseLlm} from "@google/adk";
import {isProjectTestSource, MAX_TASK_READS} from "../../packages/plan-contracts/src/gitea-permission-containment.mjs";
import {MAX_ADAPTIVE_SOURCE_OBSERVATIONS} from "../../packages/plan-contracts/src/planning-limits.mjs";

const SLASH = /^gitea:\/\/[^/]+\/[^/]+\/[^/]+\/branches\/[^/]+\/files\/(.+)$/u;

const DIRECTORY = /^gitea:\/\/[^/]+\/[^/]+\/[^/]+\/branches\/[^/]+\/directories(?:\/(.+))?$/u;
/** Path of a directory ResourceURI ("" for the root directory), or undefined. */
export function directoryPath(resource) {
  const m = DIRECTORY.exec(resource ?? "");
  return m ? (m[1] ?? "").split("/").filter(Boolean).map(decodeURIComponent).join("/") : undefined;
}

/** Path of a file ResourceURI, or undefined for branch/repository scopes. */
export function permissionPath(resource) {
  const m = SLASH.exec(resource ?? "");
  return m ? m[1].split("/").map(decodeURIComponent).join("/") : undefined;
}

/**
 * Fixed role routing for the free modes. The Test role may edit only the
 * project test sources of the canonical profile (same function the owner
 * uses to admit Tasks); other test-like files (e.g. e2e specs) belong to a
 * file specialist.
 */
export function roleForPath(path, testSources) {
  if (isProjectTestSource(path, testSources)) return "test";
  const name = path.split("/").at(-1);
  // DevOps: container, CI and build configuration.
  if (/^(Dockerfile|Containerfile|\.dockerignore|Makefile|docker-compose\.ya?ml|compose\.ya?ml)$/u.test(name) ||
      /(^|\/)\.(github|gitlab|circleci)\//u.test(path) || /\.(dockerfile)$/u.test(name))
    return "devops";
  // Documentation.
  if (/(^|\/)docs?\//u.test(path) || /\.(md|mdx|rst|adoc)$/u.test(name)) return "docs";
  // Data: seed and data files, schemas and migrations.
  if (/(^|\/)(data|seeds?|fixtures|migrations|db)\//u.test(path) || /\.(sql|csv)$/u.test(name))
    return "data";
  if (/^(tests?|e2e)\//u.test(path) || /\.spec\.[a-z]+$/u.test(path)) return "frontend";
  if (/(^|\/)(frontend|client|web|ui|public|static|www)\//u.test(path) || /\.(tsx|jsx|vue|svelte|css|scss|html)$/u.test(path))
    return "frontend";
  return "backend";
}

/** Scripted specialist report for a file that needs no change (no write). */
export function noChangeReport(path) {
  return `Nessuna modifica necessaria: ${path} soddisfa già il requisito (risposta SIMULATA).`;
}

export function simulatedMarker(path, sessionId) {
  const text = `[delegation ${sessionId}] Modifica SIMULATA: nessuna IA, il requisito non è implementato.`;
  if (/\.(css|scss)$/u.test(path)) return `/* ${text} */`;
  if (/\.(html|vue|svelte|md)$/u.test(path)) return `<!-- ${text} -->`;
  if (/\.(py|rb|sh|ya?ml|toml)$/u.test(path) ||
      /(^|\/)(Dockerfile|Containerfile|Makefile|\.dockerignore)$/u.test(path)) return `# ${text}`;
  if (/\.sql$/u.test(path)) return `-- ${text}`;
  return `// ${text}`;
}

/**
 * Pure plan from the APPROVED permissions only: one Task per file that has
 * both read_file and update_file (or create_file), then one Test Task if
 * run_tests is granted. A Test Task that edits OR creates a test file also
 * reads, in the same Task, the application files changed before it (N signed
 * reads + ONE write, like a real specialist reading the code it tests).
 */
export function simulatedExecutionPlan(approved, sessionId, testSources, {batchWrites = false, noChangeProbe, scopeFiles = []} = {}) {
  const byPath = new Map();
  const directoryGrants = [];
  let runTests, branch, pullRequest;
  for (const p of approved) {
    if (p.operation === "run_tests") runTests = p;
    else if (p.operation === "create_branch") branch = p;
    else if (p.operation === "create_pull_request") pullRequest = p;
    const dir = directoryPath(p.resource);
    if (dir !== undefined && ["read_file", "update_file"].includes(p.operation)) directoryGrants.push({...p, dir});
    const path = permissionPath(p.resource);
    if (!path || !["read_file", "update_file", "create_file"].includes(p.operation)) continue;
    const entry = byPath.get(path) ?? {};
    entry[p.operation] = p;
    byPath.set(path, entry);
  }
  // Hierarchical scopes (Campaign 2 workloads): a Root directory grant covers
  // the selected files below it. Each Task still receives EXACT file
  // permissions (the only Child shape the A2A owner dispatches), derived here
  // from the covering directory grant, so the Child is attenuated from the
  // directory and its presentation carries the directory as ancestor evidence.
  for (const path of scopeFiles) {
    for (const operation of ["read_file", "update_file"]) {
      const entry = byPath.get(path) ?? {};
      if (entry[operation]) continue;
      const grant = directoryGrants.find(g => g.operation === operation &&
        (g.dir === "" || path.startsWith(g.dir + "/")));
      if (!grant) continue;
      entry[operation] = {resource: grant.resource.slice(0, grant.resource.indexOf("/directories")) + "/files/" +
        path.split("/").map(encodeURIComponent).join("/"), operation, covered_by: grant.resource};
      byPath.set(path, entry);
    }
  }
  // Order: (1) application files by Backend/Frontend, (2) the Test agent
  // writes the test files, reading the changed application files in the same
  // Task, (3) one final run_tests. One Child DC per Task; at most 24.
  // Read-only Tasks of the changed files are planned only when no test Task
  // can carry those reads (no granted read of the changed files).
  const work = [], reads = [], tests = [], changed = [];
  for (const [path, entry] of [...byPath].sort(([a], [b]) => a.localeCompare(b))) {
    const role = roleForPath(path, testSources);
    const target = role === "test" ? tests : work;
    if (entry.create_file)
      target.push({agent_id: role, path, op: "create",
        permissions: [pick(entry.create_file)], instruction: `Crea ${path}`});
    else if (entry.read_file && entry.update_file) {
      target.push({agent_id: role, path, op: "update",
        permissions: [pick(entry.read_file), pick(entry.update_file)],
        instruction: `Leggi e aggiorna ${path} (sessione ${sessionId})`});
      if (role !== "test") {
        changed.push({path, read: entry.read_file});
        reads.push({agent_id: "test", path, op: "read", permissions: [pick(entry.read_file)],
          instruction: `Leggi ${path}, modificato da ${role}, per scrivere i test sul comportamento nuovo`});
      }
    }
  }
  // Test knob of the FREE stand-ins only (DELEMAS_SCRIPTED_NO_CHANGE_PROBE=single_file):
  // the first application file to update is a file whose change is uncertain.
  // It stays a single-file Task (never in a write-set) and its specialist
  // reports, after reading it, that no change is needed.
  if (noChangeProbe === "single_file") {
    // Preferably a file that would otherwise be grouped: the first update of a
    // specialist with 3+ writes, so the others still form a write-set.
    const writesOf = role => work.filter(u => u.agent_id === role && (u.op === "update" || u.op === "create")).length;
    const uncertain = work.find(t => t.op === "update" && writesOf(t.agent_id) >= 3) ?? work.find(t => t.op === "update");
    if (uncertain) Object.assign(uncertain, {noChange: true,
      instruction: `Leggi ${uncertain.path} e aggiornalo solo se il requisito lo richiede (sessione ${sessionId})`});
  }
  const context = changed.slice(0, MAX_TASK_READS - 1);
  for (const t of tests) if ((t.op === "update" || t.op === "create") && context.length) {
    t.reads = context.map(c => c.path);
    t.permissions = [...context.map(c => pick(c.read)), ...t.permissions];
    t.instruction = `Leggi ${t.reads.join(", ")} e ${t.op === "create" ? "crea" : "aggiorna"} ` +
      `${t.path} con i test del comportamento nuovo`;
  }
  if (batchWrites) {
    // Write sets: consecutive writes of ONE specialist become one write-set Task
    // (2..8 writes, at most 16 permissions: reads + writes, each update with its read).
    const group = items => {
      const out = [];
      for (const item of items) {
        const last = out.at(-1);
        const perms = t => [...new Map(t.permissions.map(p => [p.resource + "\0" + p.operation, p])).values()];
        if (last && !last.noChange && !item.noChange && last.agent_id === item.agent_id &&
            (last.op === "update" || last.op === "create" || last.op === "write_set") &&
            (item.op === "update" || item.op === "create")) {
          const ws = last.op === "write_set" ? last : {agent_id: last.agent_id, op: "write_set",
            writes: [{path: last.path, op: last.op}], reads: [...(last.reads ?? []), ...(last.op === "update" ? [last.path] : [])],
            permissions: last.permissions};
          const merged = {...ws, writes: [...ws.writes, {path: item.path, op: item.op}],
            reads: [...new Set([...ws.reads, ...(item.reads ?? []), ...(item.op === "update" ? [item.path] : [])])],
            permissions: perms({permissions: [...ws.permissions, ...item.permissions]})};
          if (merged.writes.length <= 8 && merged.permissions.length <= 16) {
            merged.instruction = `Applica in un'unica scrittura atomica (write_files): ${merged.writes.map(w => w.path).join(", ")} (sessione ${sessionId})`;
            out[out.length - 1] = merged;
            continue;
          }
        }
        out.push(item);
      }
      return out;
    };
    work.splice(0, work.length, ...group(work));
    tests.splice(0, tests.length, ...group(tests));
    // Test knob of the FREE stand-ins only (DELEMAS_SCRIPTED_NO_CHANGE_PROBE=write_set):
    // the specialist of the first write-set leaves one file unchanged and,
    // after the local refusal, reports instead of correcting (negative case).
    if (noChangeProbe === "write_set") {
      const ws = [...work, ...tests].find(t => t.op === "write_set" && t.writes.some(w => w.op === "update"));
      if (ws) ws.unchangedReport = true;
    }
  }
  const embedded = tests.some(t => t.reads);
  const room = 24 - work.length - tests.length - (runTests ? 1 : 0);
  // Each read-only Task becomes a bounded source observation for the Orchestrator.
  const readable = Math.max(0, Math.min(room, MAX_ADAPTIVE_SOURCE_OBSERVATIONS));
  const tasks = [...work, ...(tests.length && !embedded ? reads.slice(0, readable) : []), ...tests]
    .map((t, i) => ({task_id: `t${String(i + 1).padStart(2, "0")}-${t.agent_id}${t.op === "read" ? "-read" : ""}`, ...t}));
  if (runTests) tasks.push({task_id: "t99-test", agent_id: "test",
    permissions: [pick(runTests)], instruction: "Esegui i test del progetto sul commit attuale del branch"});
  return {tasks, branch: branch && pick(branch), pullRequest: pullRequest && pick(pullRequest),
    runsTests: !!runTests};
}
const pick = p => ({resource: p.resource, operation: p.operation});

/**
 * The file a repair Task edits again and the reads it needs, for a planned
 * test Task: a single-file Task (op update), or a write-set (the LAST
 * updated file of the set, with the set's context reads only; created files of
 * a set are not repaired: no update permission was granted for them). Pure.
 */
export function repairTarget(task) {
  if (!task || task.agent_id !== "test") return undefined;
  // Single-file Task: unchanged historical rule (any non-read test Task with a path).
  if (task.op !== "write_set" && task.path && task.op !== "read")
    return {path: task.path, reads: [...(task.reads ?? [])]};
  if (task.op !== "write_set") return undefined;
  const target = [...task.writes].reverse().find(w => w.op === "update");
  if (!target) return undefined;
  const written = new Set(task.writes.map(w => w.path));
  return {path: target.path, reads: (task.reads ?? []).filter(r => !written.has(r))};
}

/** Permissions of a repair Task: exactly the granted reads and the update of the target. Pure. */
export function repairPermissions(task, target) {
  // Single-file Task: the Task's own permissions, as before write sets.
  if (task.op !== "write_set") return task.permissions;
  const wanted = new Set([...target.reads.map(r => "read_file\0" + r),
    "read_file\0" + target.path, "update_file\0" + target.path]);
  return task.permissions.filter(p => wanted.has(p.operation + "\0" + permissionPath(p.resource)));
}

const say = text => ({content: {role: "model", parts: [{text}]}});
/**
 * First model turn of a Task: each A2A Task runs in a fresh ADK session, so its
 * first request carries no function call or response yet. Used by the stateful
 * scripted stand-ins: since the specialist run ends right after a successful
 * terminal tool (no report turn), the next Task's first turn closes the
 * previous item.
 */
export function isFirstTaskTurn(request) {
  return !(request?.contents ?? []).some(c => (c?.parts ?? []).some(p => p?.functionCall || p?.functionResponse));
}
const call = (id, name, args) => ({content: {role: "model", parts: [{functionCall: {id, name, args}}]}});

/** Last read_file tool result content in an ADK request. */
export function lastReadContent(request) {
  const found = [];
  const walk = (value, depth) => {
    if (depth > 12 || !value || typeof value !== "object") return;
    if (value.functionResponse && typeof value.functionResponse === "object") {
      const hit = findContent(value.functionResponse.response, 0);
      if (typeof hit === "string") found.push(hit);
      return;
    }
    for (const child of Array.isArray(value) ? value : Object.values(value)) walk(child, depth + 1);
  };
  walk(request?.contents ?? request, 0);
  return found.at(-1);
}
function findContent(value, depth) {
  if (depth > 6 || !value || typeof value !== "object") return undefined;
  if (typeof value.content === "string") return value.content;
  for (const child of Object.values(value)) {
    const hit = typeof child === "string" && child.trim().startsWith("{")
      ? (() => { try { return findContent(JSON.parse(child), depth + 1); } catch { return undefined; } })()
      : findContent(child, depth + 1);
    if (typeof hit === "string") return hit;
  }
  return undefined;
}

/** Whether the runtime offers a tool to the model in this ADK request. */
export function offersTool(request, name) {
  if (request?.toolsDict && Object.hasOwn(request.toolsDict, name)) return true;
  return (request?.config?.tools ?? []).some(t =>
    (t?.functionDeclarations ?? []).some(d => d?.name === name));
}

/** Content of `path` as returned by the latest successful read (single or batch). */
export function readContentFor(request, path) {
  let hit;
  const walk = (value, depth) => {
    if (depth > 14 || !value || typeof value !== "object") return;
    if (typeof value.path === "string" && value.path === path && typeof value.content === "string")
      hit = value.content;
    for (const child of Array.isArray(value) ? value : Object.values(value)) {
      if (typeof child === "string" && child.length < 2_000_000 && child.trim().startsWith("{")) {
        try { walk(JSON.parse(child), depth + 1); } catch { /* plain text */ }
      } else walk(child, depth + 1);
    }
  };
  walk(request?.contents ?? request, 0);
  return hit;
}

/** Task IDs the owner reports as independently Gateway-completed. */
export function completedTaskIds(request) {
  const ids = new Set();
  const walk = (value, depth) => {
    if (depth > 10 || value === null || value === undefined) return;
    if (typeof value === "string") {
      if (value.length < 500000 && value.trim().startsWith("{"))
        try { walk(JSON.parse(value), depth + 1); } catch { /* plain text */ }
      return;
    }
    if (typeof value !== "object") return;
    if (Array.isArray(value.independently_gateway_completed_tasks))
      for (const row of value.independently_gateway_completed_tasks)
        if (typeof row?.task_id === "string") ids.add(row.task_id);
    for (const child of Array.isArray(value) ? value : Object.values(value)) walk(child, depth + 1);
  };
  walk(request, 0);
  return ids;
}

/**
 * Opt-in secret probe (DELEMAS_SECRET_PROBE=1, free scripted models only).
 * The scripted models receive exactly the ADK request a real LLM would get
 * (instructions, history, tool calls and tool responses, Task results). The
 * probe COUNTS markers of delegation material in it and prints only the
 * counts, never the matched text:
 *   hex_key        a 32-byte hex value under a "key" field
 *   vc_credential  a credential body (credentialSubject)
 *   jwt            a compact JWS/JWT (VC/VP)
 */
const PROBE = {
  hex_key: /[\\"]key[\\"]+\s*:\s*[\\"]+[0-9a-f]{64}/gu,
  vc_credential: /credentialSubject/gu,
  jwt: /eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/gu
};
export function secretProbeCounts(request) {
  let text;
  try { text = JSON.stringify(request) ?? ""; } catch { text = String(request); }
  return Object.fromEntries(Object.entries(PROBE).map(([k, re]) => [k, (text.match(re) ?? []).length]));
}
function probe(model, request) {
  if (process.env.DELEMAS_SECRET_PROBE !== "1") return;
  process.stderr.write(JSON.stringify({event: "secret_probe", model, bytes: (JSON.stringify(request) ?? "").length,
    hits: secretProbeCounts(request)}) + "\n");
}
export {probe as secretProbe};

class Scripted extends BaseLlm {
  calls = 0;
  constructor(options) {
    super(options);
    if (process.env.DELEMAS_SECRET_PROBE === "1") {
      const original = this.generateContentAsync;
      this.generateContentAsync = async function* (request, ...rest) {
        probe(this.model, request);
        yield* original.call(this, request, ...rest);
      };
    }
  }
  connect() { throw Error("Scripted model has no live connection"); }
}

/**
 * One Task per assigned file. Update: read_file of each context file, then of
 * the edited file, -> update_file -> report. Create: create_file -> report. Content is the simulated marker appended to
 * what the Gateway returned, or the fixed REFERENCE content when given.
 */
/** Line that makes the Campaign 2 recovery profile fail (see #content). */
export const SCRIPTED_FAILING_TEST_LINE = "// DELEMAS_SCRIPTED_FAILING_TEST: simulated failing assertion (removed by the repair Task)";
export class ScriptedWorkerModel extends Scripted {
  #branch; #queue; #sessionId; #turn = 0; #role; #failureInjected = false; #failurePath;
  constructor({role, branch, files, sessionId, failurePath}) {
    super({model: `scripted-${role}-no-ai`});
    this.#branch = branch; this.#sessionId = sessionId; this.#role = role; this.#failurePath = failurePath;
    this.#queue = files.map(f => typeof f === "string" ? {path: f, op: "update"} : f);
    // Context files first, the edited file last: its content is the last read.
    // A new file is not read (it does not exist yet): only its context.
    for (const f of this.#queue)
      f.readOrder = f.op === "create" || f.op === "write_set" ? [...(f.reads ?? [])] : [...(f.reads ?? []), f.path];
    this.#planned = [...this.#queue];
  }
  #planned = [];
  /** Close the current item (after its report turn, or at the next Task's start). */
  #advance() { this.#queue.shift(); this.#turn = 0; this.onAdvance(); }
  /** Hook for subclasses (one call per closed item). */
  onAdvance() {}
  /** At a Task's first turn, an item left open by a terminal tool is closed. */
  syncTaskBoundary(request) { if (this.#turn > 0 && isFirstTaskTurn(request)) this.#advance(); }
  /** A repair Task edits an already planned file again (same signed reads). */
  requeue(path) {
    const item = this.#planned.find(f => f.path === path) ??
      this.#planned.find(f => f.op === "write_set" && f.writes?.some(w => w.path === path));
    if (!item) return false;
    // A write-set (write set) is repaired as ONE update of the named file.
    const target = item.op === "write_set" ? repairTarget({...item, agent_id: "test"}) : undefined;
    if (item.op === "write_set" && target?.path !== path) return false;
    const reads = target ? target.reads : (item.reads ?? []);
    this.#queue.push({...(target ? {} : item), path, op: "update", reads, readOrder: [...reads, path]});
    return true;
  }
  #content(path, previous) {
    // JSON and CSV have no comments: the simulated change keeps them valid
    // (one extra trailing newline) instead of breaking the data.
    if (/\.(json|csv)$/u.test(path)) return previous + "\n";
    // Test knob of the FREE stand-ins only (Campaign 2 recovery workload,
    // DELEMAS_SCRIPTED_TEST_FAILURE=first_run): the Test agent's first test
    // write carries a line that the recovery project profile rejects, so the
    // first Runner run FAILS; the repair Task (which reads the file again)
    // removes it, so the re-run PASSES.
    // The failing line goes into the file that the repair Task will edit
    // (repairTarget of the last test Task), so that the repair can fix it.
    if (this.#role === "test" && process.env.DELEMAS_SCRIPTED_TEST_FAILURE === "first_run" && path === this.#failurePath) {
      if (previous.includes(SCRIPTED_FAILING_TEST_LINE)) {
        previous = previous.split("\n").filter(l => l !== SCRIPTED_FAILING_TEST_LINE).join("\n");
      } else if (!this.#failureInjected) {
        this.#failureInjected = true;
        return previous + (previous.endsWith("\n") || !previous ? "" : "\n") +
          SCRIPTED_FAILING_TEST_LINE + "\n" + simulatedMarker(path, this.#sessionId) + "\n";
      }
    }
    return previous + (previous.endsWith("\n") || !previous ? "" : "\n") +
      simulatedMarker(path, this.#sessionId) + "\n";
  }
  async *generateContentAsync(request) {
    this.calls++;
    this.syncTaskBoundary(request);
    const item = this.#queue[0];
    if (!item) { yield say("Nessun file assegnato a questo ruolo."); return; }
    const {path, op} = item, turn = ++this.#turn;
    const label = "modifica SIMULATA";
    if (op === "read") {
      if (turn === 1) { yield call(`read-${this.calls}`, "read_file", {branch: this.#branch, path}); return; }
      this.#advance();
      yield say(`Letto ${path}: il comportamento nuovo verrà coperto dai test.`);
      return;
    }
    // Write sets: a write-set Task reads its signed files, then ONE write_files.
    if (op === "write_set") {
      const reads = item.reads ?? [];
      const batchRead = reads.length >= 2 && offersTool(request, "read_files");
      const readTurns = batchRead ? 1 : reads.length;
      if (turn <= readTurns) {
        yield batchRead ? call(`read-${this.calls}`, "read_files", {branch: this.#branch})
          : call(`read-${this.calls}`, "read_file", {branch: this.#branch, path: reads[turn - 1]});
        return;
      }
      // Test knob of the FREE stand-ins only (scripted batteries): the first
      // write-set is one the local checks refuse, as a real model may send
      // (an update identical to the file read; a duplicate path for a
      // create-only set), and the next call is the valid write-set.
      const probeLocalRefusal = process.env.DELEMAS_SCRIPTED_WRITE_PROBE === "unchanged_first";
      // Negative case: after the refused write-set, a truthful report and no correction.
      if (item.unchangedReport && turn === readTurns + 2) {
        this.#advance();
        yield say(`${item.writes.find(w => w.op === "update").path} non richiede modifiche: write-set non pubblicato (${label}).`);
        return;
      }
      if (turn > readTurns && turn <= readTurns + (probeLocalRefusal ? 2 : 1)) {
        const changes = item.writes.map(w => {
          if (w.op === "create") return {path: w.path, operation: "create_file", content: this.#content(w.path, "")};
          const previous = readContentFor(request, w.path);
          if (typeof previous !== "string") throw Error("Scripted worker: read result not found for " + w.path);
          return {path: w.path, operation: "update_file", content: this.#content(w.path, previous)};
        });
        // Test knob of the FREE stand-ins only (scripted batteries): send the
        // write-set in reverse, non-canonical order, as a real model may.
        if (process.env.DELEMAS_SCRIPTED_WRITE_ORDER === "reverse") changes.reverse();
        if (item.unchangedReport && turn === readTurns + 1) {
          const first = changes.map(c => ({...c}));
          const u = first.findIndex(c => c.operation === "update_file");
          first[u].content = readContentFor(request, first[u].path);
          yield call(`write-${this.calls}`, "write_files", {branch: this.#branch, changes: first});
          return;
        }
        if (probeLocalRefusal && turn === readTurns + 1) {
          const first = changes.map(c => ({...c}));
          const u = first.findIndex(c => c.operation === "update_file");
          if (u >= 0) first[u].content = readContentFor(request, first[u].path);
          else first[first.length - 1] = {...first[0]};
          yield call(`write-${this.calls}`, "write_files", {branch: this.#branch, changes: first});
          return;
        }
        yield call(`write-${this.calls}`, "write_files", {branch: this.#branch, changes});
        return;
      }
      this.#advance();
      yield say(`Scritti insieme ${item.writes.map(w => w.path).join(", ")} (${label}).`);
      return;
    }
    // Batch reads: with read_files offered, ONE call reads every signed file.
    const batch = (op === "create" || op === "update") && item.readOrder.length >= 2 &&
      offersTool(request, "read_files");
    if (batch) {
      if (turn === 1) { yield call(`read-${this.calls}`, "read_files", {branch: this.#branch}); return; }
      if (turn === 2) {
        if (op === "create") {
          yield call(`create-${this.calls}`, "create_file",
            {branch: this.#branch, path, content: this.#content(path, "")});
          return;
        }
        if (item.noChange) { this.#advance(); yield say(noChangeReport(path)); return; }
        const previous = readContentFor(request, path);
        if (typeof previous !== "string") throw Error("Scripted worker: batch read result not found for " + path);
        yield call(`update-${this.calls}`, "update_file", {branch: this.#branch, path, content: this.#content(path, previous)});
        return;
      }
      this.#advance();
      yield say(`${op === "create" ? "Creato" : "Aggiornato"} ${path} (${label}).`);
      return;
    }
    if (op === "create") {
      const reads = item.readOrder;
      if (turn <= reads.length) {
        yield call(`read-${this.calls}`, "read_file", {branch: this.#branch, path: reads[turn - 1]});
        return;
      }
      if (turn === reads.length + 1) {
        yield call(`create-${this.calls}`, "create_file",
          {branch: this.#branch, path, content: this.#content(path, "")});
        return;
      }
      this.#advance();
      yield say(`Creato ${path} (${label}).`);
      return;
    }
    const reads = item.readOrder;
    if (turn <= reads.length) {
      yield call(`read-${this.calls}`, "read_file", {branch: this.#branch, path: reads[turn - 1]});
      return;
    }
    if (turn === reads.length + 1) {
      if (item.noChange) { this.#advance(); yield say(noChangeReport(path)); return; }
      const previous = lastReadContent(request);
      if (typeof previous !== "string") throw Error("Scripted worker: read result not found for " + path);
      yield call(`update-${this.calls}`, "update_file", {branch: this.#branch, path, content: this.#content(path, previous)});
      return;
    }
    this.#advance();
    yield say(`Aggiornato ${path} (${label}).`);
  }
}

/** run_tests on the work branch, then a short report. */
export class ScriptedTestModel extends Scripted {
  #branch; #turn = 0; #files; #repaired = "";
  constructor({branch, worker}) {
    super({model: "scripted-test-no-ai"});
    this.#branch = branch; this.#files = worker;
  }
  async *generateContentAsync(request) {
    this.calls++;
    // A successful run_tests (terminal) ends the run with no report turn:
    // the next Task's first turn starts from a clean state.
    this.#files.syncTaskBoundary(request);
    if (this.#turn > 0 && isFirstTaskTurn(request)) this.#turn = 0;
    // A repair Task from the Orchestrator edits its test file again.
    const repairs = [...JSON.stringify(request?.contents ?? request ?? "")
      .matchAll(/Correggi (\S+) dopo il FAIL dei test \(riparazione \d+\)/gu)];
    const repair = repairs.at(-1);
    if (repair && !this.#files.pending && this.#turn === 0 && this.#repaired !== repair[0]) {
      this.#repaired = repair[0];
      this.#files.requeue(repair[1]);
    }
    // Test files assigned to the Test role are edited first, like any worker.
    if (this.#files.pending) { yield* this.#files.generateContentAsync(request); return; }
    const turn = ++this.#turn;
    if (turn === 1) { yield call(`tests-${this.calls}`, "run_tests", {branch: this.#branch, profile: "poc-default"}); return; }
    this.#turn = 0;
    yield say("Risultato dei test ricevuto dal Runner.");
  }
}

/** Worker for the Test role that knows when its file queue is empty. */
export class ScriptedTestFileWorker extends ScriptedWorkerModel {
  #remaining;
  constructor(options) { super(options); this.#remaining = options.files.length; }
  get pending() { return this.#remaining > 0; }
  requeue(path) { const ok = super.requeue(path); if (ok) this.#remaining++; return ok; }
  onAdvance() { this.#remaining--; }
}

/** Orchestrator decisions: delegate the planned Tasks in order, then stop. */
export class ScriptedDecisionModel extends Scripted {
  #plan; #branchTaskId; #index = 0; #repairs = 0; #retest = null; #repairId = null; #probedTestWrite = false;
  constructor({plan, branchTaskId}) {
    super({model: "scripted-orchestrator-no-ai"});
    this.#plan = plan; this.#branchTaskId = branchTaskId;
  }
  async *generateContentAsync(request) {
    this.calls++;
    const tasks = this.#plan.tasks;
    if (this.#index < tasks.length) {
      const task = tasks[this.#index];
      // Depend on the last Task the owner reports as completed (a verified
      // "no change needed" Task is not completed, so it is skipped).
      const done = completedTaskIds(request);
      const previous = tasks.slice(0, this.#index).map(t => t.task_id).reverse()
        .find(id => done.has(id)) ?? this.#branchTaskId;
      this.#index++;
      // Test knob of the FREE stand-ins only (choice diagnostics check): the first
      // specialist choice repeats one permission, a structural error a real
      // model can make; the owner must deny it and record the failed check.
      const probe = process.env.DELEMAS_SCRIPTED_CHOICE_PROBE;
      let permissions = probe === "duplicate_permission" &&
        this.#index === 1 ? [...task.permissions, task.permissions[0]] : task.permissions;
      // "test_application_file": the first Test write targets an application
      // file of the approved grant instead of a test source (the owner must
      // deny it whatever the test-source profile version).
      if (probe === "test_application_file" && task.agent_id === "test" && !this.#probedTestWrite) {
        const appWrite = tasks.flatMap(t => t.agent_id === "test" ? [] : t.permissions)
          .find(p => p.operation === "update_file");
        if (appWrite) {
          this.#probedTestWrite = true;
          permissions = [{resource: appWrite.resource, operation: "read_file"}, appWrite];
        }
      }
      // "outside_root" (Campaign 2, attenuation): the first specialist Task
      // also asks for an update of a file that the Root does not cover
      // (apps/backend/src/server.ts, never selected by the scripted Planner);
      // the owner must deny the choice (permission_outside_root).
      if (probe === "outside_root" && this.#index === 1 && task.agent_id !== "orchestrator") {
        const file = task.permissions.find(p => /\/files\//u.test(p.resource));
        if (file) permissions = [...task.permissions, {operation: "update_file",
          resource: file.resource.slice(0, file.resource.indexOf("/files/")) + "/files/apps/backend/src/server.ts"}];
      }
      yield say(JSON.stringify({action: "delegate", task: {task_id: task.task_id,
        agent_id: task.agent_id, depends_on: [previous], permissions,
        instruction: task.instruction}}));
      return;
    }
    const context = JSON.stringify(request);
    const completed = completedTaskIds(request);
    const lastDone = [...completed].pop() ?? this.#branchTaskId;
    const failed = /independent_runner_failure\\?"\s*:/u.test(context);
    // The last test Task that wrote a file: a single file, or a write-set.
    const testTask = [...this.#plan.tasks].reverse().find(t => repairTarget(t));
    const target = repairTarget(testTask);
    const run = this.#plan.tasks.find(t => t.task_id === "t99-test");
    // After a verified FAIL, like the real Orchestrator: hand the test file to
    // the Test agent, then run the tests again (the owner's budget ends it).
    if (this.#plan.runsTests && testTask && run && (failed || this.#repairId) &&
        !(this.#retest && completed.has(this.#retest))) {
      if (this.#repairId && !this.#retest) {
        this.#retest = `t99-retest-${this.#repairs}`;
        yield say(JSON.stringify({action: "delegate", task: {task_id: this.#retest, agent_id: "test",
          depends_on: [completed.has(this.#repairId) ? this.#repairId : lastDone],
          permissions: run.permissions, instruction: "Esegui di nuovo i test del progetto dopo la correzione"}}));
        return;
      }
      const budget = Number(/trusted_owner_verified_failure_budget\\?"\s*:\s*(\d+)/u.exec(context)?.[1] ?? 1);
      if (this.#repairs + 1 >= budget) {
        yield say(JSON.stringify({action: "blocked",
          reason: "I test falliscono ancora dopo " + this.#repairs + " correzioni: budget di riparazione esaurito"}));
        return;
      }
      this.#repairs++; this.#retest = null;
      this.#repairId = `t98-repair-${this.#repairs}`;
      yield say(JSON.stringify({action: "delegate", task: {task_id: this.#repairId, agent_id: "test",
        depends_on: [lastDone], permissions: repairPermissions(testTask, target),
        instruction: `Correggi ${target.path} dopo il FAIL dei test (riparazione ${this.#repairs})`}}));
      return;
    }
    // Like a cautious real model: readiness only on the explicit owner-derived
    // PASS of the current HEAD (the context FIELD), never on a completed Task alone.
    const passOnHead = /independently_verified_test_pass\\?"\s*:\s*\{[^}]*tests_current_head\\?"\s*:\s*true/u.test(context);
    if (this.#retest && completed.has(this.#retest) && !passOnHead) {
      yield say(JSON.stringify({action: "blocked",
        reason: "Test completato ma nessun PASS verificato sull'HEAD corrente nel contesto"}));
      return;
    }
    if (this.#retest && completed.has(this.#retest)) {
      yield say(JSON.stringify({action: "ready_for_pr",
        reason: "Test PASS verificato dal Runner dopo la correzione"}));
      return;
    }
    if (!this.#plan.runsTests)
      yield say(JSON.stringify({action: "blocked",
        reason: "I test non sono stati autorizzati: senza un esito PASS del Runner non si crea la Draft PR"}));
    // The context FIELD (a verified Runner FAIL), not the word in the prompt.
    else if (/independent_runner_failure\\?"\s*:/u.test(context))
      yield say(JSON.stringify({action: "blocked",
        reason: "Il Runner ha riportato un FAIL verificato: esecuzione simulata, nessuna correzione automatica"}));
    else if (!completed.has("t99-test"))
      yield say(JSON.stringify({action: "blocked",
        reason: "Il Runner non ha restituito un esito di test verificabile: nessuna Draft PR"}));
    else if (!passOnHead)
      yield say(JSON.stringify({action: "blocked",
        reason: "Test completato ma nessun PASS verificato sull'HEAD corrente nel contesto"}));
    else
      yield say(JSON.stringify({action: "ready_for_pr",
        reason: "Test PASS verificato dal Runner sul commit finale del branch"}));
  }
}

/** One-shot Task proposal for the Orchestrator's own root effects. */
export class ScriptedRootTaskModel extends Scripted {
  #task;
  constructor(task) { super({model: "scripted-root-task-no-ai"}); this.#task = task; }
  async *generateContentAsync(request) {
    this.calls++;
    // The Draft PR depends on the LAST completed test run: after a repair
    // that is the retest, not the first (failed) run.
    const runs = [...completedTaskIds(request)].filter(id => /^t99-(test|retest-\d+)$/u.test(id));
    const task = this.#task.task_id === "draft-pr" && runs.length
      ? {...this.#task, depends_on: [runs.at(-1)]} : this.#task;
    yield say(JSON.stringify(task));
  }
}
