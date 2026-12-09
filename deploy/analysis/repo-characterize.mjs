#!/usr/bin/env node
/**
 * Reproducible repository characterization of a git checkout (read-only).
 *
 *   node deploy/analysis/repo-characterize.mjs CHECKOUT [REVISION] > repo.json
 *
 * Counting procedure (stated in the output):
 * - tracked files: `git ls-tree -r --name-only REVISION`;
 * - directories: distinct parent paths of tracked files;
 * - source files: tracked files whose extension is in SOURCE_EXTENSIONS;
 * - lines of code: non-blank lines of source files at REVISION (comments are
 *   counted; no language-specific comment stripping);
 * - primary languages: by source-file count and line count;
 * - archive size: bytes of `git archive --format=tar REVISION`.
 * It characterizes repository size, not requirement complexity.
 */
import {execFileSync} from "node:child_process";

const [checkout, revision = "HEAD"] = process.argv.slice(2);
if (!checkout) { console.error("usage: node repo-characterize.mjs CHECKOUT [REVISION]"); process.exit(2); }
const git = (...a) => execFileSync("git", ["-C", checkout, ...a], {maxBuffer: 1 << 30});
export const SOURCE_EXTENSIONS = {js: "JavaScript", mjs: "JavaScript", cjs: "JavaScript", jsx: "JavaScript",
  ts: "TypeScript", tsx: "TypeScript", py: "Python", java: "Java", kt: "Kotlin", go: "Go", rs: "Rust",
  rb: "Ruby", php: "PHP", cs: "C#", c: "C", h: "C", cpp: "C++", hpp: "C++", swift: "Swift", scala: "Scala",
  sol: "Solidity", rego: "Rego", sh: "Shell", css: "CSS", scss: "CSS", html: "HTML", vue: "Vue", svelte: "Svelte", sql: "SQL"};

const sha = git("rev-parse", revision).toString().trim();
const files = git("ls-tree", "-r", "--name-only", sha).toString().split("\n").filter(Boolean);
const dirs = new Set(files.flatMap(f => f.split("/").slice(0, -1).map((_, i, p) => p.slice(0, i + 1).join("/"))));
const langs = {};
let loc = 0, sourceFiles = 0;
for (const f of files) {
  const ext = /\.([A-Za-z0-9]+)$/u.exec(f)?.[1]?.toLowerCase();
  const lang = ext && SOURCE_EXTENSIONS[ext];
  if (!lang) continue;
  sourceFiles++;
  let text;
  try { text = git("show", `${sha}:${f}`).toString("utf8"); } catch { continue; }
  if (text.includes("\u0000")) continue;
  const lines = text.split("\n").filter(l => l.trim()).length;
  loc += lines;
  langs[lang] ??= {files: 0, lines: 0};
  langs[lang].files++; langs[lang].lines += lines;
}
const archiveBytes = git("archive", "--format=tar", sha).length;
console.log(JSON.stringify({schema: "delemas-repository-characterization/v1", revision: sha,
  procedure: "tracked files at the revision; LOC = non-blank lines of source files (comments included)",
  tracked_files: files.length, directories: dirs.size, source_files: sourceFiles, lines_of_code: loc,
  languages: Object.fromEntries(Object.entries(langs).sort((a, b) => b[1].lines - a[1].lines)),
  archive_bytes: archiveBytes}, null, 1));
