/**
 * Per-repository policy PARAMETERS chosen by the Engineer.
 *
 * The Engineer edits data, never Rego source. Default for any repository:
 * its default branch is protected, agents work only on a fresh branch with
 * a fixed prefix, sensitive paths are off-limits and agents never merge.
 * These parameters are later published to OPA as a data document; the
 * Rego rules that consume them are a separate, reviewed artifact.
 */
import {validateProjectProfile, testSourceProfileOf} from "../../packages/plan-contracts/src/project-profile.mjs";
import {describeTestSourceProfile, isProjectTestSource, testSourceConventions, conventionPattern}
  from "../../packages/plan-contracts/src/gitea-permission-containment.mjs";

const BRANCH = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$/u;
const PREFIX = /^[a-z0-9][a-z0-9._-]{0,30}\/$/u;
/** Label of the Runner contract shared by agents, OPA and Gateway. The
 * actual commands are in the Engineer's project profile (bound by digest). */
export const RUNNER_CONTRACT_LABEL = "poc-default";
export const POLICY_VERSION = 2;
/** Starting point for every repository: a plain npm project. The Engineer
 * reviews and adapts it before Planning (it is part of what they sign). */
export const NPM_PROJECT_PROFILE_TEMPLATE = validateProjectProfile({
  version: 1,
  image: "node:22.15.0-bookworm",
  phases: [{name: "dependency_install", command: "npm ci"},
    {name: "tests", command: "npm test"}],
  test_sources: {roots: ["test", "tests"], suffixes: [".test.js", ".test.ts", ".spec.js", ".spec.ts"]}
});
const plainProfile = profile => JSON.parse(JSON.stringify(profile));
export function defaultProjectProfile() {
  return plainProfile(NPM_PROJECT_PROFILE_TEMPLATE);
}

export const DEFAULT_FORBIDDEN_PATHS = Object.freeze([".github/", "security/"]);

/** Where a repository may declare its own test profile, next to its CI
 * configuration. ".github/" is forbidden to agents by the default policy:
 * like a CI pipeline, the profile changes only through a reviewed merge. */
export const REPOSITORY_TEST_PROFILE_PATH = ".github/test-profile.json";

/**
 * Default policy of a repository without a saved one: the test profile the
 * repository declares at its pinned commit when present and valid,
 * otherwise the npm template. The Engineer still reviews it, and its
 * digest enters what the Engineer signs.
 * @param readFile async (path) => text | undefined, at the pinned commit
 */
export async function repositoryDefaultPolicy(repository, readFile) {
  const policy = defaultPolicy(repository);
  let text;
  try { text = await readFile(REPOSITORY_TEST_PROFILE_PATH); } catch { text = undefined; }
  if (text === undefined) return {policy, source: "default"};
  try {
    policy.project_profile = plainProfile(validateProjectProfile(JSON.parse(text)));
    return {policy, source: "repository"};
  } catch {
    return {policy, source: "default (repository test profile not valid)"};
  }
}
export const SUPPORTED_WORK_BRANCH_PREFIX = "feature/";

export function defaultPolicy(repository) {
  return {
    version: POLICY_VERSION,
    repository: {owner: repository.owner, name: repository.name},
    base_branch: repository.default_branch,
    protected_branches: [repository.default_branch],
    work_branch_prefix: SUPPORTED_WORK_BRANCH_PREFIX,
    forbidden_path_prefixes: [...DEFAULT_FORBIDDEN_PATHS],
    project_profile: defaultProjectProfile(),
    allow_pull_request: true,
    agents_may_merge: false
  };
}

function safeBranch(value) {
  return typeof value === "string" && BRANCH.test(value) && !value.includes("..") &&
    !value.includes("//") && !value.endsWith("/") && !value.endsWith(".lock");
}

function safePathPrefix(value) {
  if (typeof value !== "string" || !value || value.length > 200) return false;
  if (value.startsWith("/") || value.includes("\\") || value.includes("%")) return false;
  return value.split("/").every((segment, i, all) =>
    (segment === "" && i === all.length - 1) ||
    (segment !== "" && segment !== "." && segment !== ".."));
}

/** Strict validation: unknown fields and weakening of fixed rules are refused. */
export function validatePolicy(raw, repository) {
  // Version 1 had only a profile label: migrate it to the default project
  // profile, which the Engineer then reviews.
  if (raw && typeof raw === "object" && raw.version === 1 && raw.runner_profile === RUNNER_CONTRACT_LABEL) {
    const {runner_profile: _label, ...rest} = raw;
    raw = {...rest, version: POLICY_VERSION, project_profile: defaultProjectProfile()};
  }
  const allowed = ["version", "repository", "base_branch", "protected_branches",
    "work_branch_prefix", "forbidden_path_prefixes", "project_profile",
    "allow_pull_request", "agents_may_merge"];
  if (!raw || typeof raw !== "object" || Array.isArray(raw) ||
      Object.keys(raw).some(k => !allowed.includes(k)))
    throw Error("Policy contains unknown fields");
  if (raw.version !== POLICY_VERSION) throw Error("Unsupported policy version");
  if (raw.repository?.owner !== repository.owner || raw.repository?.name !== repository.name)
    throw Error("Policy belongs to another repository");
  if (raw.base_branch !== repository.default_branch)
    throw Error("Base branch must be the repository default branch");
  if (!Array.isArray(raw.protected_branches) || raw.protected_branches.length > 16 ||
      !raw.protected_branches.every(safeBranch) ||
      !raw.protected_branches.includes(repository.default_branch) ||
      new Set(raw.protected_branches).size !== raw.protected_branches.length)
    throw Error("Protected branches must be valid and include the default branch");
  if (typeof raw.work_branch_prefix !== "string" || !PREFIX.test(raw.work_branch_prefix) ||
      raw.protected_branches.some(b => b.startsWith(raw.work_branch_prefix)))
    throw Error("Work branch prefix must look like 'agent/' and not match a protected branch");
  // The canonical authority-only Planner/Gateway still derive work branches
  // as "feature/<id>": refuse a prefix that Planning would reject later.
  if (raw.work_branch_prefix !== SUPPORTED_WORK_BRANCH_PREFIX)
    throw Error(`For now the work branch prefix must be "${SUPPORTED_WORK_BRANCH_PREFIX}"`);
  if (!Array.isArray(raw.forbidden_path_prefixes) || raw.forbidden_path_prefixes.length > 32 ||
      !raw.forbidden_path_prefixes.every(safePathPrefix))
    throw Error("Forbidden paths must be relative repository paths");
  let projectProfile;
  try { projectProfile = validateProjectProfile(raw.project_profile); }
  catch (error) { throw Error(error.message.replace("Invalid project profile", "Invalid test profile")); }
  if (typeof raw.allow_pull_request !== "boolean") throw Error("allow_pull_request must be boolean");
  if (raw.agents_may_merge !== false) throw Error("Agents can never merge");
  return {
    version: POLICY_VERSION,
    repository: {owner: repository.owner, name: repository.name},
    base_branch: raw.base_branch,
    protected_branches: [...raw.protected_branches],
    work_branch_prefix: raw.work_branch_prefix,
    forbidden_path_prefixes: [...raw.forbidden_path_prefixes],
    project_profile: plainProfile(projectProfile),
    allow_pull_request: raw.allow_pull_request,
    agents_may_merge: false
  };
}

/** Canonical repository URI used by the Gateway and by OPA. */
export const GITEA_AUTHORITY = "gitea.local";
export function repositoryUri(owner, name) {
  return `gitea://${GITEA_AUTHORITY}/${owner}/${name}`;
}

/** The OPA data document for one validated policy (no metadata). */
export function toOpaRepositoryConfig(policy) {
  return {
    base_branch: policy.base_branch,
    protected_branches: [...policy.protected_branches],
    work_branch_prefix: policy.work_branch_prefix,
    forbidden_path_prefixes: [...policy.forbidden_path_prefixes],
    runner_profile: RUNNER_CONTRACT_LABEL,
    allow_pull_request: policy.allow_pull_request
  };
}

/**
 * Human-readable differences between two validated project profiles (what
 * the Engineer must look at before signing a changed profile).
 */
export function profileChanges(previous, current) {
  const out = [];
  if (previous.image !== current.image) out.push(`Docker image: ${previous.image} → ${current.image}`);
  const before = new Map(previous.phases.map(p => [p.name, p])), after = new Map(current.phases.map(p => [p.name, p]));
  for (const [name, phase] of after) {
    const old = before.get(name);
    if (!old) out.push(`Phase added: ${name} — ${phase.command}`);
    else if (old.command !== phase.command || (old.failure_report ?? null) !== (phase.failure_report ?? null))
      out.push(`Phase changed: ${name} — ${old.command} → ${phase.command}`);
  }
  for (const name of before.keys()) if (!after.has(name)) out.push(`Phase removed: ${name}`);
  const order = p => p.phases.map(x => x.name).filter(n => before.has(n) && after.has(n)).join(",");
  if (order(previous) !== order(current)) out.push("Phase order changed");
  const list = v => v.join(", ");
  const versionOf = p => p.test_sources.version === 2 ? 2 : 1;
  if (versionOf(previous) === 1 && versionOf(current) === 1) {
    if (list(previous.test_sources.roots) !== list(current.test_sources.roots))
      out.push(`Test folders: ${list(previous.test_sources.roots)} → ${list(current.test_sources.roots)}`);
    if (list(previous.test_sources.suffixes) !== list(current.test_sources.suffixes))
      out.push(`Test file suffixes: ${list(previous.test_sources.suffixes)} → ${list(current.test_sources.suffixes)}`);
    return out;
  }
  // A move to (or from) structured naming conventions is always reported.
  if (versionOf(previous) !== versionOf(current))
    out.push(`Test-source profile version: ${versionOf(previous)} → ${versionOf(current)} (naming conventions)`);
  const old = describeTestSourceProfile(testSourceProfileOf(previous));
  const now = describeTestSourceProfile(testSourceProfileOf(current));
  if (old.roots !== now.roots) out.push(`Test folders: ${old.roots} → ${now.roots}`);
  // Compare naming through the lossless version-1 mapping (".test.ts" is *.test.ts).
  const names = p => testSourceConventions(testSourceProfileOf(p)).map(conventionPattern).join(", ");
  if (names(previous) !== names(current)) out.push(`Test file names: ${names(previous)} → ${names(current)}`);
  return out;
}

/** Most paths a test-source preview lists (the counts are always exact). */
export const TEST_SOURCE_PREVIEW_LIMIT = 200;
/**
 * Which files of a repository snapshot a test-source configuration would
 * let the Test role write. Validation is the trusted one (the same
 * constructor every enforcement point uses); the result is advisory and
 * never changes a policy. A filename match does not prove that a file holds
 * meaningful tests.
 * @param testSources the candidate `test_sources` of a project profile
 * @param files repository file paths at one commit
 */
export function previewTestSources(testSources, files) {
  let rule;
  try {
    rule = testSourceProfileOf({version: 1, image: "debian:12.8", phases: [{name: "tests", command: "true"}],
      test_sources: testSources});
  } catch (error) {
    return {valid: false, error: error.message.replace("Invalid project profile: ", "")};
  }
  const description = describeTestSourceProfile(rule);
  const inRoot = path => rule.roots.some(root => root === "." || path.startsWith(root + "/"));
  const matched = [], unmatched = [];
  for (const path of files) {
    if (isProjectTestSource(path, rule)) matched.push(path);
    else if (inRoot(path) && !rule.roots.includes(".")) unmatched.push(path);
  }
  const missingRoots = rule.roots.filter(root => root !== "." && !files.some(f => f.startsWith(root + "/")));
  return {valid: true, version: testSources?.version === 2 ? 2 : 1, roots: description.roots, naming: description.naming,
    matched_count: matched.length, matched: matched.slice(0, TEST_SOURCE_PREVIEW_LIMIT),
    other_files_in_roots_count: unmatched.length, other_files_in_roots: unmatched.slice(0, TEST_SOURCE_PREVIEW_LIMIT),
    missing_roots: missingRoots};
}
