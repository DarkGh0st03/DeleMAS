/**
 * Optional initial repository: imported at most ONCE per installation.
 *
 * setup.mjs records INITIAL_REPOSITORY_URL (and the optional pinned SHA) in
 * /config/local.env when the installation is created. This step runs on every
 * start of gitea-bootstrap, but acts only once; the outcome is kept in the
 * marker /config/initial-repository.json:
 *
 *  - marker present             -> nothing (no import, no repository change);
 *  - no marker, /config/gitea.env present (an installation whose Gitea
 *    bootstrap already completed, i.e. created before this marker existed)
 *                               -> marker written WITHOUT importing: a
 *    repository the Engineer deleted is never recreated;
 *  - no marker, fresh installation, no initial repository -> marker only;
 *  - no marker, fresh installation, initial repository configured
 *                               -> one import attempt.
 *
 * The import is optional: if the source cannot be cloned, or the pinned
 * baseline does not match, the repository created by the attempt is removed
 * (never left unprotected), the failure is recorded and startup continues;
 * repositories can be imported from the console. Failures that concern the
 * protection of a repository that is kept (branch protection, Gateway and
 * Runner collaborators) are NOT optional: they stop the bootstrap, so the
 * console does not start with an unprotected repository, and the next start
 * retries (no marker has been written).
 */
import {existsSync, readFileSync, renameSync, writeFileSync, chmodSync} from "node:fs";
import {join} from "node:path";

export const MARKER_FILE = "initial-repository.json";

/** What this start must do, from the persistent state only. */
export function initialRepositoryAction({markerPresent, bootstrapCompletedBefore, configured}) {
  if (markerPresent) return "already_recorded";
  if (bootstrapCompletedBefore) return "record_existing_installation";
  return configured ? "import" : "record_not_configured";
}

export function readMarker(configDir) {
  const path = join(configDir, MARKER_FILE);
  if (!existsSync(path)) return undefined;
  try { return JSON.parse(readFileSync(path, "utf8")); }
  catch { return {state: "unreadable"}; }
}

function writeMarker(configDir, record) {
  const path = join(configDir, MARKER_FILE);
  const temporary = path + ".tmp";
  writeFileSync(temporary, JSON.stringify(record, null, 2) + "\n", {mode: 0o600});
  chmodSync(temporary, 0o600);
  renameSync(temporary, path);
}

/** Thrown for failures that must stop the bootstrap (protection not applied). */
export class InitialRepositoryProtectionError extends Error {}

/**
 * Run the one-time step. `call(method, path, {body, ok})` is the Gitea API
 * client of gitea-bootstrap.mjs (returns {status, json}, throws otherwise).
 */
export async function ensureInitialRepositoryOnce({cfg, configDir, call,
  sleep = ms => new Promise(r => setTimeout(r, ms)), log = console.log, now = () => new Date(),
  waitAttempts = 90}) {
  const configured = !!(cfg.GITEA_REPOSITORY && cfg.GITEA_SOURCE_REPO);
  const action = initialRepositoryAction({
    markerPresent: existsSync(join(configDir, MARKER_FILE)),
    bootstrapCompletedBefore: existsSync(join(configDir, "gitea.env")),
    configured
  });
  const base = {version: 1, ...(configured ? {repository: cfg.GITEA_REPOSITORY} : {})};
  const record = (state, extra = {}) => {
    const entry = {...base, state, ...extra, recorded_at: now().toISOString()};
    writeMarker(configDir, entry);
    return entry;
  };

  if (action === "already_recorded") {
    log(`Initial repository: handled once at installation (${readMarker(configDir)?.state}); not repeated.`);
    return {action, state: readMarker(configDir)?.state};
  }
  if (action === "record_existing_installation") {
    log("Initial repository: existing installation, recorded without importing " +
      "(repositories are managed from the console; deleted ones are not recreated).");
    return {action, ...record("existing_installation")};
  }
  if (action === "record_not_configured") {
    log("No initial repository: import repositories from the console.");
    return {action, ...record("not_configured")};
  }

  // Fresh installation with an initial repository: one attempt.
  const repoPath = `/repos/${cfg.GITEA_ORG}/${cfg.GITEA_REPOSITORY}`;
  const exists = async () => (await call("GET", repoPath, {ok: [200, 404]})).status === 200;
  let created = false;
  const giveUp = async reason => {
    if (created) {
      // Never leave an unprotected copy behind; if removal fails, stop.
      try { await call("DELETE", repoPath, {ok: [204, 404]}); }
      catch (error) {
        throw new InitialRepositoryProtectionError(
          `Initial repository import failed (${reason}) and the partial copy could not be removed: ${error.message}`);
      }
    }
    log(`WARNING: initial repository not imported (${reason}). The console starts normally; ` +
      "import repositories from the console.");
    return {action, ...record("import_failed", {reason: String(reason).slice(0, 300)})};
  };

  if (!(await exists())) {
    log("Importing the initial repository", cfg.GITEA_SOURCE_REPO);
    try {
      await call("POST", "/repos/migrate", {ok: [201], body: {
        clone_addr: cfg.GITEA_SOURCE_REPO, repo_owner: cfg.GITEA_ORG, repo_name: cfg.GITEA_REPOSITORY,
        service: "git", mirror: false, private: true, issues: false, labels: false, milestones: false,
        pull_requests: false, releases: false, wiki: false, lfs: false}});
      created = true;
    } catch (error) {
      // A failed or timed-out migration may still have created the repository.
      created = await exists().catch(() => true);
      return giveUp(`clone failed: ${error.message}`);
    }
  }
  // else: created by an earlier attempt of this same installation whose
  // bootstrap stopped before completing (the console never ran): secure it.

  const detail = (await call("GET", repoPath)).json ?? {};
  const branch = detail.default_branch || "main";
  let headSha;
  for (let i = 0; i < waitAttempts && !headSha; i++) {
    headSha = (await call("GET", `${repoPath}/branches/${encodeURIComponent(branch)}`, {ok: [200, 404]})).json?.commit?.id;
    if (!headSha) await sleep(2000);
  }
  if (!headSha) return giveUp(`branch ${branch} not available after the import`);

  // The default branch must be the pinned baseline or descend from it.
  if (cfg.GITEA_BASELINE_SHA && headSha !== cfg.GITEA_BASELINE_SHA) {
    let found = false;
    for (let page = 1; page <= 100 && !found; page++) {
      const history = (await call("GET", `${repoPath}/commits?sha=${encodeURIComponent(branch)}&limit=50` +
        `&page=${page}&stat=false&verification=false&files=false`)).json ?? [];
      found = history.some(c => c.sha === cfg.GITEA_BASELINE_SHA);
      if (history.length < 50) break;
    }
    if (!found) {
      if (created) return giveUp(`${branch} (${headSha}) does not descend from the pinned baseline`);
      log(`WARNING: ${branch} (${headSha}) does not descend from the pinned baseline; repository kept.`);
    }
  }

  // Same protection as a console import; a failure here stops the bootstrap.
  try {
    if ((await call("GET", `${repoPath}/branch_protections/${encodeURIComponent(branch)}`, {ok: [200, 404]})).status === 404)
      await call("POST", `${repoPath}/branch_protections`, {ok: [201], body: {
        branch_name: branch, enable_push: false, enable_force_push: false, required_approvals: 1,
        block_admin_merge_override: true, dismiss_stale_approvals: true, block_on_outdated_branch: true}});
    await call("PUT", `${repoPath}/collaborators/${cfg.GITEA_GATEWAY_USER}`, {ok: [204], body: {permission: "write"}});
    await call("PUT", `${repoPath}/collaborators/${cfg.GITEA_RUNNER_USER}`, {ok: [204], body: {permission: "read"}});
  } catch (error) {
    throw new InitialRepositoryProtectionError(`Initial repository protection not applied: ${error.message}`);
  }
  log(`Initial repository imported and protected (${branch} at ${headSha}); it will not be imported again.`);
  return {action, ...record("imported", {branch, head: headSha,
    ...(cfg.GITEA_BASELINE_SHA ? {baseline_sha: cfg.GITEA_BASELINE_SHA} : {})})};
}
