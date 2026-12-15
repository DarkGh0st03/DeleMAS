/**
 * FREE, deterministic stand-in for the Planning model (no AI, no provider).
 *
 * It drives the real read-only Planner protocol: first it asks to read one
 * repository file (the read goes through the real Gateway: preliminary Root,
 * VP, Rust verification, OPA, Gitea), then it returns a permission proposal.
 * With `readMode: "composite"` (validation option) the first call asks for
 * the selected files with the Planner's `read_files` tool instead: one
 * composite Gateway request with one multi-permission VP, as a real model
 * can issue it.
 * Files are chosen by matching words of the requirement against file paths.
 * The proposal states explicitly that it was simulated.
 */
import {BaseLlm} from "@google/adk";
import {secretProbe} from "./scripted-execution-models.mjs";

// Code, documentation, data and build/CI configuration (each has its
// specialist); lockfiles are never edited by hand.
const CODE = /\.(ts|tsx|js|jsx|mjs|cjs|py|java|go|rs|rb|php|cs|css|scss|html|vue|svelte|md|json|csv|sql|ya?ml)$|(^|\/)(Dockerfile|Makefile)$/u;
const SOURCE = /\.(ts|tsx|js|jsx|mjs|cjs|py|java|go|rs|rb|php|cs|css|scss|html|vue|svelte)$/u;
const LOCKFILE = /(^|\/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml)$/u;
const STOP = new Set(["allow", "from", "with", "that", "this", "into",
  "should", "must", "able", "using", "when", "page", "make", "have", "also", "their"]);

// Italian requirement words -> English stems used in repository paths.
const ITALIAN = [
  [/^sospe/u, "suspend"], [/^riattiv/u, "reactiv"], [/^attiv/u, "activ"],
  [/^utent/u, "user"], [/^account/u, "account"], [/^amministr/u, "admin"],
  [/^stat[oi]$/u, "status"], [/^pagin/u, "page"], [/^dettagl/u, "detail"],
  [/^elenc|^list/u, "list"], [/^ruol/u, "role"], [/^permess/u, "permission"],
  [/^access|^login|^autentic/u, "auth"], [/^profil/u, "profile"], [/^repart|^dipartiment/u, "department"],
  [/^document/u, "readme"], [/^dati$/u, "data"], [/^libr[io]$/u, "book"], [/^catalog/u, "catalog"],
  [/^contenitor|^container/u, "dockerfile"]
];

function keywords(requirement) {
  const words = (requirement.toLowerCase().normalize("NFD").replace(/[\u0300-\u036f]/gu, "")
    .match(/[a-z]{4,}/gu) ?? [])
    .map(w => ITALIAN.find(([re]) => re.test(w))?.[1] ?? w);
  const stems = new Set();
  for (const word of words) {
    if (STOP.has(word)) continue;
    stems.add(word.replace(/(ations|ation|ing|ed|es|s)$/u, "").slice(0, 7));
  }
  return [...stems].filter(s => s.length >= 4);
}

/** Pure selection, exported for tests. */
export function selectPlanningFiles(files, requirement, limit = 12) {
  const keys = keywords(requirement);
  const scored = files.filter(f => CODE.test(f) && !LOCKFILE.test(f)).map(file => {
    const lower = file.toLowerCase();
    return {file, score: keys.reduce((n, k) => n + (lower.includes(k) ? 1 : 0), 0)};
  });
  let chosen = scored.filter(s => s.score > 0)
    .sort((a, b) => b.score - a.score || a.file.localeCompare(b.file))
    .slice(0, limit).map(s => s.file);
  // No keyword matched: fall back to source code only (never docs/data/config).
  if (!chosen.length) chosen = scored.map(s => s.file).filter(f => SOURCE.test(f))
    .sort().slice(0, Math.min(limit, 6));
  return chosen.sort();
}

/** New files the requirement names explicitly (a path with a folder or an
 * extension that does not exist yet, in an existing folder). Pure. */
export function requestedNewFiles(requirement, files, directories) {
  const existing = new Set(files), dirs = new Set(directories);
  const out = new Set();
  for (const [, path] of String(requirement).matchAll(/`([A-Za-z0-9_./-]{3,120})`/gu)) {
    const parent = path.includes("/") ? path.slice(0, path.lastIndexOf("/")) : "";
    if (!existing.has(path) && dirs.has(parent) && /\.[A-Za-z0-9]{1,8}$/u.test(path) &&
        !path.split("/").some(s => !s || s === "." || s === "..")) out.add(path);
  }
  return [...out].sort().slice(0, 4);
}

/**
 * Authorization scope of the scripted proposal (Campaign 2 workloads; the
 * selected files and the work are the same in every scope):
 *   exact      read_file and update_file on each selected file (default);
 *   directory  read_file and update_file on the PARENT DIRECTORY of each
 *              selected file (one grant covers every selected file in it);
 *   mixed      read_file on the parent directories, update_file exact;
 *   ancestor   read_file on the TOP-LEVEL directory of each selected file
 *              (a shared ancestor of several subtrees), update_file exact.
 * Files at the repository root, and directories absent from the snapshot,
 * always keep exact grants (no grant of the whole repository).
 */
export const SCRIPTED_SCOPES = Object.freeze(["exact", "directory", "mixed", "ancestor"]);
function scopeDirectory(path, scope, directories) {
  const parts = path.split("/");
  if (parts.length < 2) return undefined;
  const dir = scope === "ancestor" ? parts[0] : parts.slice(0, -1).join("/");
  return directories.has(dir) ? dir : undefined;
}
export function scriptedProposal(files, newFiles = [], scope = "exact", directories = []) {
  if (!SCRIPTED_SCOPES.includes(scope)) throw Error("Invalid scripted scope");
  const dirs = new Set(directories);
  const grants = [], seen = new Set();
  const add = (operation, resource_type, path) => {
    const key = operation + "\0" + resource_type + "\0" + path;
    if (!seen.has(key)) { seen.add(key); grants.push({operation, resource_type, path}); }
  };
  for (const path of files) {
    const dir = scope === "exact" ? undefined : scopeDirectory(path, scope, dirs);
    if (dir !== undefined) add("read_file", "directory", dir); else add("read_file", "file", path);
    if (scope === "directory" && dir !== undefined) add("update_file", "directory", dir);
    else add("update_file", "file", path);
  }
  return {
    requested_permissions: [
      {operation: "create_branch", resource_type: "repository", path: null},
      {operation: "create_pull_request", resource_type: "repository", path: null},
      {operation: "run_tests", resource_type: "branch", path: null},
      ...grants,
      ...newFiles.map(path => ({operation: "create_file", resource_type: "file", path}))
    ],
    assumptions: ["Proposta SIMULATA: nessun modello di IA è stato usato. I file sono " +
      "scelti confrontando le parole del requisito con i percorsi della repository."],
    uncertainties: ["La selezione per parole chiave può includere file superflui o " +
      "ometterne di necessari: l'Engineer deve rivedere ogni permesso."]
  };
}

export class ScriptedPlannerModel extends BaseLlm {
  #files; #newFiles; #readTarget; #baseBranch; #composite; #scope; #directories; calls = 0;
  constructor({snapshotFiles, snapshotDirectories = [], requirement, baseBranch = "main", fileLimit = 12,
    readMode = "single", scope = "exact"}) {
    super({model: "scripted-planner-no-ai"});
    if (readMode !== "single" && readMode !== "composite") throw Error("Invalid scripted Planning read mode");
    if (!SCRIPTED_SCOPES.includes(scope)) throw Error("Invalid scripted scope");
    this.#scope = scope;
    this.#directories = [...snapshotDirectories];
    this.#files = selectPlanningFiles(snapshotFiles, requirement, fileLimit);
    this.#newFiles = requestedNewFiles(requirement, snapshotFiles, snapshotDirectories);
    this.#baseBranch = baseBranch;
    this.#readTarget = this.#files[0] ??
      snapshotFiles.find(f => /^readme/iu.test(f)) ?? snapshotFiles[0];
    // The Planner's composite tool takes 2-12 distinct catalog files.
    this.#composite = readMode === "composite" && this.#files.length >= 2;
  }
  get selectedFiles() { return [...this.#files]; }

  async *generateContentAsync(request) {
    secretProbe(this.model, request);
    this.calls++;
    if (this.calls === 1 && this.#composite) {
      yield {content: {role: "model", parts: [{functionCall: {
        id: "scripted-source-read-batch", name: "read_files",
        args: {branch: this.#baseBranch, paths: this.#files.slice(0, 12)}}}]}};
      return;
    }
    if (this.calls === 1 && this.#readTarget) {
      yield {content: {role: "model", parts: [{functionCall: {
        id: "scripted-source-read", name: "read_file",
        args: {branch: this.#baseBranch, path: this.#readTarget}}}]}};
      return;
    }
    yield {content: {role: "model", parts: [{text: JSON.stringify(
      scriptedProposal(this.#files, this.#newFiles, this.#scope, this.#directories))}]}};
  }

  connect() { throw Error("Scripted planner has no live connection"); }
}
