/**
 * Failed tests from a JUnit XML report, the format most test frameworks can
 * write (Playwright, Vitest, Jest, node:test, pytest, Maven Surefire, ...).
 *
 * The report is written by the test command of the Engineer-approved project
 * profile to a fixed Runner-owned path inside the throw-away container. Its
 * content comes from code that agents wrote, so it is UNTRUSTED DATA:
 *   - it never changes the phase outcome (the exit code alone decides);
 *   - it is parsed by a small bounded scanner, not an XML library: no DTD,
 *     no external or custom entities, only the five predefined entities and
 *     numeric character references;
 *   - every entry is reduced to the existing {file, test, message} shape,
 *     cleaned and bounded like the Vitest messages, and kept only for a
 *     failing file that is a project test source present in the workspace.
 * A missing, oversized or malformed report yields no entries.
 */
import {cleanFailureMessage,cleanTestName,MAX_TEST_FAILURES,type TestFailureMessage}
  from "./test-failure-messages.ts";
import {sanitizeVitestFailureFiles} from "./vitest-failure-files.ts";

export const MAX_JUNIT_REPORT_BYTES = 4 * 1024 * 1024;
const MAX_TESTCASES = 5000;
const MAX_FAILING_FILES = 8;
const WORKSPACE = "/workspace/";

export interface JunitFailures {
  /** Failing project test sources (relative paths), at most 8. */
  readonly files: string[];
  /** Failed tests of those files with their cleaned message. */
  readonly failures: TestFailureMessage[];
}
const NONE: JunitFailures = Object.freeze({files: [], failures: []});

function decodeEntities(text: string): string | undefined {
  let bad = false;
  const out = text.replace(/&(#x[0-9A-Fa-f]{1,6}|#[0-9]{1,7}|[A-Za-z]{2,8});/gu, (_m, ref: string) => {
    if (ref[0] === "#") {
      const code = ref[1] === "x" ? parseInt(ref.slice(2), 16) : parseInt(ref.slice(1), 10);
      if (!Number.isSafeInteger(code) || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff)) {
        bad = true; return "";
      }
      return String.fromCodePoint(code);
    }
    const named: Record<string, string> = {lt: "<", gt: ">", amp: "&", quot: "\"", apos: "'"};
    if (!Object.hasOwn(named, ref)) { bad = true; return ""; }
    return named[ref]!;
  });
  return bad ? undefined : out;
}

function attributes(tag: string): Map<string, string> | undefined {
  const result = new Map<string, string>();
  const body = tag.replace(/^<[A-Za-z_][\w.-]*/u, "").replace(/\/?>$/u, "");
  let rest = body;
  const attr = /^\s+([A-Za-z_][\w:.-]*)\s*=\s*(?:"([^"<]*)"|'([^'<]*)')/u;
  for (let i = 0; i < 64; i++) {
    const m = attr.exec(rest);
    if (!m) break;
    const value = decodeEntities(m[2] ?? m[3] ?? "");
    if (value === undefined || result.has(m[1]!)) return undefined;
    result.set(m[1]!, value);
    rest = rest.slice(m[0].length);
  }
  return rest.trim() ? undefined : result;
}

/** Text of an element body: CDATA sections and escaped text, tags removed. */
function elementText(body: string): string | undefined {
  let text = "";
  let rest = body.slice(0, 200_000);
  while (rest) {
    const cdata = rest.indexOf("<![CDATA[");
    const chunk = cdata < 0 ? rest : rest.slice(0, cdata);
    const decoded = decodeEntities(chunk.replace(/<[^>]*>/gu, ""));
    if (decoded === undefined) return undefined;
    text += decoded;
    if (cdata < 0) break;
    const end = rest.indexOf("]]>", cdata + 9);
    if (end < 0) return undefined;
    text += rest.slice(cdata + 9, end);
    rest = rest.slice(end + 3);
  }
  return text;
}

interface RawCase {name: string; classname: string; file: string; kind: "failure" | "error";
  message: string; text: string}

/** Bounded scan of <testcase> elements with a <failure> or <error> child. */
export function parseJunitFailedCases(raw: string): RawCase[] | undefined {
  if (typeof raw !== "string" || !raw.trim() ||
      Buffer.byteLength(raw, "utf8") > MAX_JUNIT_REPORT_BYTES) return undefined;
  // No document type declarations: no internal subset, no custom or
  // external entities, no entity expansion.
  if (/<!DOCTYPE|<!ENTITY/iu.test(raw)) return undefined;
  if (!/<testsuites?[\s>]/u.test(raw)) return undefined;
  const cases: RawCase[] = [];
  const open = /<testcase\b[^>]*>/gu;
  let seen = 0;
  for (let m = open.exec(raw); m; m = open.exec(raw)) {
    if (++seen > MAX_TESTCASES) break;
    const tag = m[0];
    if (tag.endsWith("/>")) continue;
    const close = raw.indexOf("</testcase>", open.lastIndex);
    if (close < 0) break;
    const body = raw.slice(open.lastIndex, close);
    open.lastIndex = close + 11;
    // A malformed test case is skipped; the others are still read.
    const attrs = attributes(tag);
    const child = /<(failure|error)\b[^>]*?(\/?)>/u.exec(body);
    if (!attrs || !child) continue;
    const childAttrs = attributes(child[0]);
    if (!childAttrs) continue;
    let text = "";
    if (!child[2]) {
      const end = body.indexOf("</" + child[1] + ">", child.index + child[0].length);
      const decoded = end < 0 ? undefined : elementText(body.slice(child.index + child[0].length, end));
      if (decoded === undefined) continue;
      text = decoded;
    }
    cases.push({name: attrs.get("name") ?? "", classname: attrs.get("classname") ?? "",
      file: attrs.get("file") ?? "", kind: child[1] as "failure" | "error",
      message: childAttrs.get("message") ?? "", text});
  }
  return cases;
}

// "path:line[:column]", optionally as a file:// URL (stack frames).
const LOCATION = /(?:^|[\s(])(?:file:\/\/)?((?:\/?[A-Za-z0-9_@.-]+\/)*[A-Za-z0-9_@.-]+\.[A-Za-z0-9]{1,10}):(\d{1,6})(?::(\d{1,5}))?(?=[\s):]|$)/gmu;

function relative(path: string): string {
  return path.startsWith(WORKSPACE) ? path.slice(WORKSPACE.length) : path;
}

/**
 * The repository path of a reported file: an exact project test source, or
 * the single existing project test source whose path ends with it (some
 * frameworks report paths relative to their own test folder).
 */
function resolveFile(candidate: string, sources: readonly string[]): string | undefined {
  const path = relative(candidate.trim()).replace(/^\.\//u, "");
  if (!path || path.length > 240 || path.includes("\\") || path.split("/").some(s => s === ".." || s === "."))
    return undefined;
  if (sources.includes(path)) return path;
  const matches = sources.filter(s => s.endsWith("/" + path));
  return matches.length === 1 ? matches[0] : undefined;
}

function failingLocation(text: string, file: string): string | undefined {
  // Prefer a full workspace path (a stack frame), else any mention of the
  // file name with a line number.
  let fallback: string | undefined;
  for (const m of text.slice(0, 20_000).matchAll(LOCATION)) {
    const path = relative(m[1]!);
    const at = m[3] ? `${m[2]}:${m[3]}` : m[2]!;
    if (m[1]!.startsWith(WORKSPACE) && path === file) return `${file}:${at}`;
    if (!fallback && (path === file || file.endsWith("/" + path))) fallback = `${file}:${at}`;
  }
  return fallback;
}

/** Drop a leading "file:line:col › title" header that repeats the test name. */
function messageBody(text: string): string {
  const lines = text.split(/\r?\n/u);
  const first = lines.findIndex(l => l.trim());
  if (first >= 0 && /^\s*\S+:\d+(?::\d+)?\s+›/u.test(lines[first]!)) lines.splice(first, 1);
  return lines.join("\n");
}

/**
 * Runner side: the failed tests of a JUnit report, for the project test
 * sources listed in `sources` (the workspace files under the profile's
 * test folders). Never throws.
 */
export function extractJunitFailures(rawReport: string, sources: readonly string[]): JunitFailures {
  try {
    const cases = parseJunitFailedCases(rawReport);
    if (!cases?.length) return NONE;
    const files: string[] = [];
    const failures: TestFailureMessage[] = [];
    for (const c of cases) {
      const file = [c.file, c.classname, ...[...c.text.matchAll(LOCATION)].map(m => m[1]!)]
        .map(x => x ? resolveFile(x, sources) : undefined).find(Boolean);
      if (!file || sanitizeVitestFailureFiles([file]).length !== 1) continue;
      if (!files.includes(file)) {
        if (files.length === MAX_FAILING_FILES) continue;
        files.push(file);
      }
      const test = cleanTestName(c.name || c.classname);
      const detail = cleanFailureMessage(messageBody(c.text)) || cleanFailureMessage(c.message) ||
        (c.kind === "error" ? "Test error" : "Test failed");
      const location = failingLocation(c.text, file);
      const message = cleanFailureMessage((location ? `Location: ${location}\n` : "") + detail);
      if (!test || !message) continue;
      failures.push(Object.freeze({file, test, message}));
      if (failures.length === MAX_TEST_FAILURES) break;
    }
    // Every reported file has at least one message, and vice versa.
    const used = files.filter(f => failures.some(x => x.file === f));
    return Object.freeze({files: used, failures});
  } catch {
    return NONE;
  }
}

/** Project test sources among workspace paths listed by the Runner. */
export function projectTestSources(listing: string, roots: readonly string[],
  suffixes: readonly string[]): string[] {
  const result: string[] = [];
  for (const line of String(listing).slice(0, 2_000_000).split("\n").slice(0, 20_000)) {
    const path = line.trim().replace(/^\.\//u, "");
    if (!path || path.length > 240 || path.split("/").some(s => !s || s === "." || s === ".."))
      continue;
    if (!roots.some(r => path.startsWith(r + "/")) || !suffixes.some(s => path.endsWith(s))) continue;
    result.push(path);
  }
  return result;
}
