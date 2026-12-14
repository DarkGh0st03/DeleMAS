/**
 * Project profile: what "the project's tests pass" means for ONE repository.
 *
 * Chosen by the Engineer in the console (never by an agent or a model) and
 * bound by digest to the Engineer's signed approval. It fixes:
 *   - the Docker image the Runner uses for the throw-away test container;
 *   - the ordered test phases (name + shell command) run on the exact commit;
 *   - where the Test agent may write test sources (folders + file suffixes in
 *     version 1, structured naming conventions in version 2).
 * The commands come from the Engineer-controlled profile, NOT from files on
 * the work branch, so agents cannot weaken the tests to obtain a PASS.
 */
import {createHash} from "node:crypto";
import {createTrustedProjectTestSourceProfile} from "./gitea-permission-containment.mjs";

export const PROJECT_PROFILE_VERSION = 1;
export const MAX_PROJECT_PHASES = 8;
const IMAGE = /^[a-z0-9][a-z0-9._/-]{0,150}(?::[A-Za-z0-9][A-Za-z0-9._-]{0,63})?(?:@sha256:[a-f0-9]{64})?$/u;
const PHASE_NAME = /^[a-z][a-z0-9_]{1,31}$/u;
/** A Runner phase name of a project profile. The only rule every component
 * shares for phase names. */
export function isRunnerPhaseName(value) {
  return typeof value === "string" && PHASE_NAME.test(value) && value !== "project_tests";
}
/** Reserved: the Runner's own bookkeeping. */
const RESERVED_PHASES = new Set(["project_tests"]);
/** Machine-readable failure report a phase produces: "vitest" (the Runner
 * adds Vitest's JSON reporter) or "junit" (the phase command writes JUnit XML
 * to the Runner-owned path in $DELEMAS_TEST_REPORT). Diagnostics only. */
const FAILURE_REPORTS = new Set(["vitest", "junit"]);

const fail = reason => { throw Error("Invalid project profile: " + reason); };
const plain = (value, keys) => value && typeof value === "object" && !Array.isArray(value) &&
  Object.getPrototypeOf(value) === Object.prototype &&
  Object.keys(value).every(k => keys.includes(k));

/** Strict validation; returns the canonical, deeply frozen profile. */
export function validateProjectProfile(raw) {
  if (!plain(raw, ["version", "image", "phases", "test_sources"])) fail("unknown or missing fields");
  if (raw.version !== PROJECT_PROFILE_VERSION) fail("unsupported version");
  if (typeof raw.image !== "string" || !IMAGE.test(raw.image) ||
      !(/:[A-Za-z0-9]/u.test(raw.image.split("/").at(-1)) || raw.image.includes("@sha256:")) ||
      /:latest$/u.test(raw.image))
    fail("the Docker image needs an explicit version tag (not latest) or a sha256 digest");
  if (!Array.isArray(raw.phases) || raw.phases.length < 1 || raw.phases.length > MAX_PROJECT_PHASES)
    fail(`between 1 and ${MAX_PROJECT_PHASES} test phases are required`);
  const names = new Set();
  const phases = raw.phases.map(p => {
    if (!plain(p, ["name", "command", "failure_report"]) || typeof p.name !== "string" ||
        !PHASE_NAME.test(p.name) || RESERVED_PHASES.has(p.name) || names.has(p.name))
      fail("each phase needs a unique lowercase name (letters, digits, _)");
    names.add(p.name);
    if (typeof p.command !== "string" || !p.command.trim() || p.command.length > 4000 ||
        /[\x00]/u.test(p.command))
      fail(`phase ${p.name} needs a shell command (at most 4000 characters)`);
    if (p.failure_report !== undefined && !FAILURE_REPORTS.has(p.failure_report))
      fail(`phase ${p.name}: failure_report may only be "vitest" or "junit"`);
    return Object.freeze({name: p.name, command: p.command,
      ...(p.failure_report ? {failure_report: p.failure_report} : {})});
  });
  return Object.freeze({
    version: PROJECT_PROFILE_VERSION,
    image: raw.image,
    phases: Object.freeze(phases),
    test_sources: validateTestSources(raw.test_sources)
  });
}

/**
 * Test-source rule of a profile. Version 1 ({roots, suffixes}) is unchanged.
 * Version 2 ({version: 2, roots, conventions}) uses structured naming
 * conventions from a closed vocabulary (see gitea-permission-containment).
 * Moving a profile to version 2 is an explicit Engineer edit: nothing here
 * converts one version into the other.
 */
function validateTestSources(raw) {
  if (raw && typeof raw === "object" && !Array.isArray(raw) && Object.hasOwn(raw, "version")) {
    if (!plain(raw, ["version", "roots", "conventions"]) || raw.version !== 2)
      fail("test_sources version 2 needs version, roots and conventions");
    let sources;
    try {
      sources = createTrustedProjectTestSourceProfile({version: 2, roots: raw.roots,
        conventions: raw.conventions});
    } catch (error) { fail("test sources: " + String(error.message).replace(/^Invalid trusted project-test profile: /u, "")); }
    return Object.freeze({version: 2, roots: Object.freeze([...sources.roots]),
      conventions: Object.freeze(sources.conventions.map(c => Object.freeze({...c})))});
  }
  if (!plain(raw, ["roots", "suffixes"])) fail("test_sources needs roots and suffixes");
  let sources;
  try { sources = createTrustedProjectTestSourceProfile({roots: raw.roots, suffixes: raw.suffixes}); }
  catch { fail("test folders must be relative project paths and suffixes like .test.ts or .spec.js"); }
  return Object.freeze({roots: Object.freeze([...sources.roots]), suffixes: Object.freeze([...sources.suffixes])});
}

const canonicalConvention = c => ({...(c.prefix !== undefined ? {prefix: c.prefix} : {}),
  ...(c.suffix !== undefined ? {suffix: c.suffix} : {}), extension: c.extension});
/** Canonical test_sources (fixed key order). Version 1 is byte-identical to
 * the historical encoding, so its profile digests do not change. */
function canonicalTestSources(t) {
  return t.version === 2
    ? {version: 2, roots: [...t.roots], conventions: t.conventions.map(canonicalConvention)}
    : {roots: [...t.roots], suffixes: [...t.suffixes]};
}

/** Canonical JSON (fixed key order) of a validated profile. */
export function canonicalProjectProfileJson(profile) {
  const p = validateProjectProfile(profile);
  return JSON.stringify({version: p.version, image: p.image,
    phases: p.phases.map(x => ({name: x.name, command: x.command,
      ...(x.failure_report ? {failure_report: x.failure_report} : {})})),
    test_sources: canonicalTestSources(p.test_sources)});
}

/** SHA-256 of the canonical profile: what the Engineer signs and the Runner reports. */
export function projectProfileDigest(profile) {
  return createHash("sha256").update(canonicalProjectProfileJson(profile)).digest("hex");
}

/** Trusted test-source rule (folders + naming) of a validated profile. */
export function testSourceProfileOf(profile) {
  const p = validateProjectProfile(profile);
  return createTrustedProjectTestSourceProfile(canonicalTestSources(p.test_sources));
}
