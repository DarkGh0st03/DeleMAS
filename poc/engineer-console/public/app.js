// DeleMAS — Engineer console front-end.
// All dynamic text is inserted with textContent (never innerHTML), so
// repository data, model output and errors cannot inject markup or scripts.
"use strict";

const $ = (id) => document.getElementById(id);
const el = (tag, className, text) => {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
};

let me = {username: null, gemini: false, models: null};
let selectedRepo = null;          // {repository, policy, policy_source}
let currentSession = null;        // id shown in the session view
let sessionData = null;
let pollTimer = null;
let homeTimer = null;
const reviewOffered = new Set();  // sessions whose approval pop-up was already shown
let feedKeys = [];                // feed entries already rendered for currentSession

async function api(method, path, body) {
  const response = await fetch(path, {
    method, credentials: "same-origin",
    headers: {"x-console-request": "1", ...(body ? {"content-type": "application/json"} : {})},
    ...(body ? {body: JSON.stringify(body)} : {})
  });
  const data = await response.json().catch(() => ({}));
  if (response.status === 401 && path !== "/api/login") showLogin();
  if (!response.ok) throw new Error(data.error || ("HTTP " + response.status));
  return data;
}
// ---------------------------------------------------------------------
// Presentation of server text. Some strings the server writes (health
// details, errors, scripted-session logs) are still in Italian or carry
// internal names. They are mapped to English HERE, at render time only:
// logs, audit records and API responses are never changed, unknown text is
// shown as it is, and the raw value stays available in a title attribute.
// ---------------------------------------------------------------------
const SERVER_TEXT = [
  [/^caricato$/u, "loaded"],
  [/^GitHub ha risposto HTTP (\d+)/u, "GitHub responded with HTTP $1"],
  [/campi sconosciuti/u, "unknown fields"],
  [/enabled deve essere true o false/u, "enabled must be true or false"],
  [/^ERRORE\b/u, "ERROR"],
  [/^Crea il branch di lavoro approvato a partire da main$/u, "Create the approved work branch from main"],
  [/^Crea la Draft PR sul commit testato; non fare mai merge$/u, "Create the Draft PR on the tested commit; never merge"],
  [/^Proposta SIMULATA: nessun modello di IA è stato usato\. I file sono scelti confrontando le parole del requisito con i percorsi della repository\.$/u,
    "SIMULATED proposal: no AI model was used. Files are chosen by matching the words of the requirement with the repository paths."],
  [/^La selezione per parole chiave può includere file superflui o ometterne di necessari: l'Engineer deve rivedere ogni permesso\.$/u,
    "Keyword selection can include unneeded files or miss needed ones: the Engineer must review every permission."],
  [/^I test falliscono ancora dopo (\d+) correzioni: budget di riparazione esaurito$/u, "Tests still fail after $1 repairs: repair budget exhausted"],
  [/^Test completato ma nessun PASS verificato sull'HEAD corrente nel contesto$/u, "Test completed, but no verified PASS on the current HEAD"],
  [/^Test PASS verificato dal Runner dopo la correzione$/u, "Test PASS verified by the Runner after the repair"],
  [/^I test non sono stati autorizzati: senza un esito PASS del Runner non si crea la Draft PR$/u,
    "Tests were not authorized: without a Runner PASS no Draft PR is created"],
  [/^Il Runner ha riportato un FAIL verificato: esecuzione simulata, nessuna correzione automatica$/u,
    "The Runner reported a verified FAIL: simulated execution, no automatic repair"],
  [/^Il Runner non ha restituito un esito di test verificabile: nessuna Draft PR$/u, "The Runner returned no verifiable test result: no Draft PR"],
  [/^Test PASS verificato dal Runner sul commit finale del branch$/u, "Test PASS verified by the Runner on the final commit of the branch"],
  // Task instructions of the scripted (simulated) agents, shown in the activity feed.
  [/^Crea (\S+)$/u, "Create $1"],
  [/^Leggi e aggiorna (.+) \(sessione (s-[0-9a-f]+)\)$/u, "Read and update $1 (session $2)"],
  [/^Leggi (.+), modificato da (\S+), per scrivere i test sul comportamento nuovo$/u, "Read $1, changed by $2, to write tests for the new behaviour"],
  [/^Leggi (.+) e aggiornalo solo se il requisito lo richiede \(sessione (s-[0-9a-f]+)\)$/u, "Read $1 and update it only if the requirement needs it (session $2)"],
  [/^Leggi (.+) e crea (\S+) con i test del comportamento nuovo$/u, "Read $1 and create $2 with the tests of the new behaviour"],
  [/^Leggi (.+) e aggiorna (\S+) con i test del comportamento nuovo$/u, "Read $1 and update $2 with the tests of the new behaviour"],
  [/^Applica in un'unica scrittura atomica \(write_files\): (.+) \(sessione (s-[0-9a-f]+)\)$/u, "Apply in one atomic write (write_files): $1 (session $2)"],
  [/^Esegui i test del progetto sul commit attuale del branch$/u, "Run the project tests on the current commit of the branch"],
  [/^Esegui di nuovo i test del progetto dopo la correzione$/u, "Run the project tests again after the repair"],
  [/^Correggi (.+) dopo il FAIL dei test \(riparazione (\d+)\)$/u, "Repair $1 after the test FAIL (repair $2)"],
  [/^Gateway started \(Rust verification \+ OPA \+ Gitea\)$/u, "Gateway started (delegation verification, OPA policy, Gitea)"],
  [/^Gateway started \(CapAgent verification \+ OPA \+ Gitea\)$/u, "Gateway started (CapAgent verification, OPA policy, Gitea)"]
];
const presentText = raw => {
  let text = String(raw ?? "");
  for (const [pattern, english] of SERVER_TEXT) text = text.replace(pattern, english);
  return text;
};
/** Element with the presented text; the raw server text in its title when they differ. */
const presented = (tag, className, raw) => {
  const node = el(tag, className, presentText(raw));
  if (node.textContent !== String(raw ?? "")) node.title = String(raw);
  return node;
};
// Gateway reason codes (apps/gateway/src/execute.ts) as words; unknown codes stay raw.
const GATEWAY_REASONS = {
  policy_denied: "Denied by the OPA policy",
  verified_policy_denied: "Delegation verified, denied by the OPA policy",
  policy_unavailable: "OPA policy unavailable: denied (fails closed)",
  verification_rejected: "Delegation verification rejected",
  verifier_unavailable: "Verifier unavailable: denied",
  expired_request: "Prepared request expired",
  task_binding: "Outside the agent\u2019s Task (Task binding)",
  tests_failed: "Tests run on the branch commit did not pass (verified Runner FAIL)",
  provider_unavailable: "Repository service unavailable",
  provider_conflict: "Conflict in the repository service",
  provider_not_found: "Not found in the repository service",
  provider_operation_unavailable: "Operation not available in the repository service",
  authority_only_execution_not_enabled: "Delegation verified, but the execution is not bound to an admitted Task: denied",
  verified_policy_allowed_write_set_item_staged: "Delegation verified, allowed by the policy, change staged",
  verified_policy_allowed_gitea_write_set_published: "Delegation verified, allowed by the policy, changes published to Gitea"
};
const gatewayReason = code => {
  if (!code) return "";
  if (GATEWAY_REASONS[code]) return GATEWAY_REASONS[code];
  const executed = /^verified_policy_allowed_([a-z0-9]+)_execution$/u.exec(code);
  if (executed) return "Delegation verified, allowed by the policy, executed on " + (executed[1] === "gitea" ? "Gitea" : executed[1]);
  return code;
};
// Outcome categories (experiment/outcome.mjs OUTCOME_CATEGORIES) as words.
const OUTCOMES = {completed_draft_pr: "Completed with a Draft PR", completed_without_draft_pr: "Completed without a Draft PR",
  in_progress: "In progress", planning_failure: "Planning failed", model_failure: "Model failure", provider_failure: "Provider failure",
  authorization_refusal: "Authorization refused", infrastructure_failure: "Infrastructure failure", budget_exhaustion: "Budget exhausted",
  credential_expiry: "Credential expired", recovery_exhaustion: "Recovery attempts exhausted", runner_failure: "Runner failure",
  user_rejected_proposal: "Proposal rejected by the Engineer", user_interruption: "Stopped by the Engineer",
  console_restart: "Console restarted", orchestrator_blocked: "Work declared blocked by the Orchestrator",
  readiness_rejected: "Readiness rejected", root_retirement_failure: "Root retirement failed", other: "Other"};

function message(id, text, kind) {
  const node = $(id);
  node.textContent = presentText(text || "");
  if (node.textContent !== (text || "")) node.title = text; else node.removeAttribute("title");
  node.className = "msg" + (kind ? " " + kind : "");
}
const lines = (text) => text.split("\n").map(s => s.trim()).filter(Boolean);
const time = (iso) => (iso || "").slice(11, 19);
const store = {
  get(key) { try { return localStorage.getItem(key); } catch { return null; } },
  set(key, value) { try { localStorage.setItem(key, value); } catch { /* private mode */ } }
};
// Preferences saved before the DeleMAS rename used the "sigillo." prefix.
const pref = (name) => store.get("delemas." + name) ?? store.get("sigillo." + name);

// =====================================================================
// Login
// =====================================================================
function showLogin() {
  clearTimeout(pollTimer); clearTimeout(homeTimer);
  $("login-view").hidden = false; $("app-view").hidden = true;
  for (const d of document.querySelectorAll("dialog[open]")) d.close();
}
async function showApp(username, gemini, models) {
  me = {username, gemini: !!gemini, models: models ?? null};
  renderModelSelect();
  $("login-view").hidden = true; $("app-view").hidden = false;
  $("whoami").textContent = username;
  $("avatar").textContent = (username || "?").slice(0, 1).toUpperCase();
  $("hello-name").textContent = username ? ", " + username : "";
  updateComposerAvailability();
  updateFrameworkAvailability();
  refreshEnvDot();
  await route();
}
$("login-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const form = new FormData(event.target);
  try {
    const data = await api("POST", "/api/login",
      {username: form.get("username"), password: form.get("password")});
    event.target.reset(); message("login-error", "");
    const who = await api("GET", "/api/me");
    await showApp(data.username, who.gemini_available, who.models);
  } catch (error) { message("login-error", error.message, "error"); }
});
$("logout").addEventListener("click", async () => {
  await api("POST", "/api/logout").catch(() => {});
  showLogin();
});

// =====================================================================
// Routing: #/ (home) and #/session/<id> (live session)
// =====================================================================
async function route() {
  if ($("app-view").hidden) return;
  clearTimeout(pollTimer); clearTimeout(homeTimer);
  const match = /^#\/session\/(s-[a-f0-9]{12})$/u.exec(location.hash);
  $("home-view").hidden = !!match;
  $("session-view").hidden = !match;
  if (match) {
    if (currentSession !== match[1]) { currentSession = match[1]; feedKeys = []; $("sv-feed").replaceChildren(); }
    await loadSession();
  } else {
    currentSession = null;
    await loadHome();
  }
  window.scrollTo({top: 0});
}
window.addEventListener("hashchange", route);
for (const dialog of document.querySelectorAll("dialog"))
  for (const button of dialog.querySelectorAll("[data-close]"))
    button.addEventListener("click", () => dialog.close());

// =====================================================================
// Settings: environment status
// =====================================================================
async function loadHealth() {
  const rows = $("env-rows"); rows.replaceChildren();
  try {
    const data = await api("GET", "/api/health");
    for (const check of data.checks) {
      const li = el("li", check.ok ? "ok" : "fail");
      li.appendChild(el("span", "c-ico"));
      const body = el("div");
      body.appendChild(el("div", "c-label", check.label + (check.ok ? "" : " · not ready")));
      body.appendChild(presented("div", "c-detail",
        check.ok ? check.detail : (check.detail ? check.detail + ": " : "") + (check.hint || "")));
      li.appendChild(body); rows.appendChild(li);
    }
    setEnvDot(data.checks.every(c => c.ok));
  } catch (error) {
    const li = el("li", "fail"); li.appendChild(el("span", "c-ico"));
    li.appendChild(el("div", "c-label", error.message)); rows.appendChild(li);
    setEnvDot(false);
  }
}
function setEnvDot(ok) { $("env-dot").className = "dot " + (ok ? "ok" : "fail"); }
async function refreshEnvDot() {
  try { const data = await api("GET", "/api/health"); setEnvDot(data.checks.every(c => c.ok)); }
  catch { setEnvDot(false); }
}
$("open-settings").addEventListener("click", () => { $("settings-dialog").showModal(); loadHealth(); });
$("env-refresh").addEventListener("click", loadHealth);

// =====================================================================
// Home: repositories, sessions, composer
// =====================================================================
async function loadHome() {
  await Promise.all([loadRepos(), loadSessionList(), loadGithubRepos()]);
  const remembered = pref("repo");
  if (!selectedRepo && remembered) await selectRepo(remembered, true);
  renderContext();
}

// ---- Staging: "Open app" (deployed main of each repository) ----
const appCells = new Map();      // repository name -> table cell
const stagingUrls = new Map();   // repository name -> live app URL
let stagingTimer = null;
const STAGE_TEXT = {building: "Building the new version…", starting: "Starting the new version…",
  waiting: "Waiting for the first deployment…", failed: "Deployment failed"};

function renderAppCell(td, repo, available) {
  td.replaceChildren();
  const st = repo.staging;
  if (!available || !st) { td.appendChild(el("span", "muted small", "—")); return; }
  if (!st.configured && st.detection?.interface === "none") {
    // Automatic detection found no graphical interface (library, CLI, API).
    const na = el("span", "app-meta na", "No user interface");
    na.title = st.detection.reason + " — you can still set it up from Configure.";
    td.appendChild(na); return;
  }
  if (!st.configured && st.detection?.interface === "web" && st.detection.proposal) {
    // Detected web interface: a proposal the Engineer confirms with one click.
    const b = el("button", "btn secondary small", "Publish app");
    b.type = "button"; b.title = "Detected: " + st.detection.reason + ". Publishes main at a local address.";
    b.addEventListener("click", async (event) => {
      event.stopPropagation(); b.disabled = true;
      try {
        const name = encodeURIComponent(repo.name);
        const data = await api("GET", "/api/repos/" + name + "/staging");
        if (!data.detection?.proposal) throw new Error("No proposal available");
        await api("PUT", "/api/repos/" + name + "/staging", {...data.detection.proposal, enabled: true});
        await loadRepos();
      } catch (error) { b.disabled = false; message("import-msg", error.message, "error"); }
    });
    td.appendChild(b);
    td.appendChild(el("span", "app-meta", "Web interface detected"));
    return;
  }
  if (!st.configured || !st.enabled) {
    const b = el("button", "btn ghost small", st.configured ? "Disabled" : "Set up app");
    b.type = "button"; b.title = "How to build and start this repository's app";
    b.addEventListener("click", async (event) => {
      event.stopPropagation(); await selectRepo(repo.name); openPolicy("staging");
    });
    td.appendChild(b); return;
  }
  const status = st.status;
  const live = status?.live_sha && status?.url;
  if (live) stagingUrls.set(repo.name, status.url); else stagingUrls.delete(repo.name);
  if (live) {
    const a = el("a", "btn secondary small open-app", "Open app ↗");
    a.href = status.url; a.target = "_blank"; a.rel = "noopener noreferrer";
    a.title = "main at " + status.live_sha.slice(0, 7) + " on " + status.url;
    a.addEventListener("click", (event) => event.stopPropagation());
    td.appendChild(a);
  }
  let note, kind = "muted";
  if (status && status.deployer_alive === false) { note = "staging service stopped"; kind = "deny"; }
  else if (!status) note = STAGE_TEXT.waiting;
  else if (status.state === "running" && live) note = "main @ " + status.live_sha.slice(0, 7);
  else if (status.state === "failed") { note = live ? "last deployment failed" : STAGE_TEXT.failed; kind = "deny"; }
  else { note = STAGE_TEXT[status.state] || status.state; kind = "busy"; }
  const meta = el("span", "app-meta " + kind, note);
  if (status?.message) meta.title = status.message + (status.log ? "\n\n" + status.log.slice(-1200) : "");
  td.appendChild(meta);
}

/** Every few seconds while the home is open: a merge shows up as a new
 * build and then as the new version, without reloading the page. */
async function refreshStaging() {
  clearTimeout(stagingTimer);
  if (!$("app-view").hidden && !$("home-view").hidden && appCells.size) {
    try {
      const data = await api("GET", "/api/repos");
      for (const repo of data.repositories) {
        const td = appCells.get(repo.name);
        if (td) renderAppCell(td, repo, data.staging_available);
      }
    } catch { /* shown at the next full reload */ }
  }
  stagingTimer = setTimeout(refreshStaging, 5000);
}

async function loadRepos() {
  const rows = $("repo-rows"); rows.replaceChildren(); appCells.clear();
  try {
    const data = await api("GET", "/api/repos");
    $("repo-org").replaceChildren("Gitea organization ", el("code", "", data.org));
    for (const repo of data.repositories) {
      const tr = el("tr");
      if (selectedRepo?.repository.name === repo.name) tr.classList.add("selected");
      const name = el("td");
      name.appendChild(el("span", "repo-owner", (repo.owner || data.org) + " / "));
      name.appendChild(el("span", "repo-name", repo.name));
      tr.appendChild(name);
      const branchLabel = el("span", "pill", repo.default_branch); branchLabel.title = repo.default_branch;
      const branch = el("td", "branch-cell"); branch.appendChild(branchLabel); tr.appendChild(branch);
      const policy = el("td");
      const button = el("button", "btn ghost small", "Configure");
      button.setAttribute("aria-label", "Configure the policy of " + repo.name);
      button.type = "button";
      button.addEventListener("click", async (event) => {
        event.stopPropagation();
        await selectRepo(repo.name); openPolicy();
      });
      policy.appendChild(button); tr.appendChild(policy);
      const app = el("td", "app-cell"); appCells.set(repo.name, app);
      renderAppCell(app, repo, data.staging_available); tr.appendChild(app);
      // A real button (keyboard reachable); it selects the row exactly as a click on the row does.
      const isSelected = selectedRepo?.repository.name === repo.name;
      const pickButton = el("button", "pill brand", isSelected ? "Selected" : "Select");
      pickButton.type = "button"; pickButton.dataset.repo = repo.name;
      pickButton.setAttribute("aria-pressed", String(isSelected));
      pickButton.setAttribute("aria-label", (isSelected ? "Selected: " : "Select ") + repo.name);
      pickButton.addEventListener("click", async (event) => {
        event.stopPropagation(); await selectRepo(repo.name);
        [...document.querySelectorAll("#repo-rows button.pill.brand")].find(b => b.dataset.repo === repo.name)?.focus();
      });
      const pick = el("td"); pick.appendChild(pickButton);
      tr.appendChild(pick);
      const del = el("td"), trash = el("button", "icon-del");
      trash.type = "button"; trash.title = "Delete " + repo.name + " from Gitea";
      trash.setAttribute("aria-label", trash.title);
      const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      const use = document.createElementNS("http://www.w3.org/2000/svg", "use"); use.setAttribute("href", "#i-trash");
      svg.appendChild(use); trash.appendChild(svg);
      trash.addEventListener("click", (event) => { event.stopPropagation(); deleteRepo(repo.name); });
      del.appendChild(trash); tr.appendChild(del);
      tr.addEventListener("click", () => selectRepo(repo.name));
      rows.appendChild(tr);
    }
    if (!data.repositories.length) {
      const tr = el("tr"); const td = el("td", "muted", "No repositories yet: import one from GitHub.");
      td.colSpan = 6; tr.appendChild(td); rows.appendChild(tr);
    }
    if (!stagingTimer) stagingTimer = setTimeout(refreshStaging, 5000);
  } catch (error) {
    const tr = el("tr"); const td = el("td", "deny", error.message); td.colSpan = 6;
    tr.appendChild(td); rows.appendChild(tr);
  }
}

async function selectRepo(name, quiet) {
  try {
    selectedRepo = await api("GET", "/api/repos/" + encodeURIComponent(name));
    store.set("delemas.repo", name);
    if (!quiet) await loadRepos();
    renderContext();
  } catch (error) { if (!quiet) message("import-msg", error.message, "error"); }
}

function renderContext() {
  const chip = $("ctx-repo"), label = chip.querySelector("span");
  if (selectedRepo) {
    const r = selectedRepo.repository;
    // Three parts: the name shortens first, then the branch; the commit is never cut.
    label.replaceChildren(el("span", "ctx-name", r.owner + "/" + r.name), el("span", "ctx-branch", r.default_branch),
      el("span", "ctx-sha", r.head_sha ? "@ " + r.head_sha.slice(0, 8) : ""));
    chip.classList.add("active");
    chip.title = r.owner + "/" + r.name + " " + r.default_branch + (r.head_sha ? " @ " + r.head_sha.slice(0, 8) : "");
    $("ctx-policy").querySelector("span").textContent =
      (selectedRepo.policy_source === "saved" ? "Saved policy" : selectedRepo.policy_source === "repository" ? "Default policy with the repository test profile" : "Default policy") + " · configure";
  } else {
    label.textContent = "Select a repository";
    chip.classList.remove("active"); chip.removeAttribute("title");
    $("ctx-policy").querySelector("span").textContent = "Configure policy";
  }
  $("ctx-policy").disabled = !selectedRepo;
  updateSend();
}

async function deleteRepo(name) {
  if (!confirm("Delete " + name + " from Gitea? This removes the branches, pull requests and history of the local " +
    "copy (the GitHub repository is not touched). Past sessions remain in the archive.")) return;
  try {
    await api("DELETE", "/api/repos/" + encodeURIComponent(name));
    if (selectedRepo?.repository.name === name) { selectedRepo = null; store.set("delemas.repo", ""); store.set("sigillo.repo", ""); }
    message("import-msg", name + " deleted.", "ok");
    await Promise.all([loadRepos(), loadGithubRepos()]); renderContext();
  } catch (error) { message("import-msg", error.message, "error"); }
}

async function loadGithubRepos() {
  const select = $("github-repo"); select.replaceChildren();
  try {
    const [gh, local] = await Promise.all([api("GET", "/api/github/repos"),
      api("GET", "/api/repos").catch(() => ({repositories: []}))]);
    if (!gh.configured) {
      select.appendChild(new Option("Import disabled: set GITHUB_OWNER in the .env file", ""));
      select.disabled = true; $("import-btn").disabled = true; return;
    }
    if (gh.error) throw Error(gh.error);
    const imported = new Set(local.repositories.map(r => r.name));
    select.appendChild(new Option("Choose a GitHub repository of " + gh.owner, ""));
    for (const r of gh.repositories) {
      const option = new Option(r.name + (r.private ? " (private)" : "") +
        (imported.has(r.name) ? " — already imported" : ""), r.name);
      option.disabled = imported.has(r.name);
      select.appendChild(option);
    }
    select.disabled = false; $("import-btn").disabled = false;
  } catch (error) {
    const unavailable = new Option("GitHub unavailable: " + presentText(error.message), "");
    unavailable.title = error.message; select.appendChild(unavailable);
    select.disabled = true; $("import-btn").disabled = true;
  }
}

$("import-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const name = $("github-repo").value;
  if (!name) return;
  message("import-msg", "Importing " + name + " from GitHub into Gitea (this can take a minute)…");
  $("import-btn").disabled = true;
  try {
    const data = await api("POST", "/api/repos/import", {github_repo: name});
    message("import-msg", "Imported " + data.repository.owner + "/" + data.repository.name +
      ". The default branch is protected (no direct pushes).", "ok");
    await selectRepo(data.repository.name);
    await loadGithubRepos();
  } catch (error) { message("import-msg", error.message, "error"); $("import-btn").disabled = false; }
});

// ---------- sessions list ----------
const PHASES = {
  planning: "Planning",
  awaiting_review: "Awaiting your approval",
  approving: "Signing",
  executing: "Executing",
  completed: "Completed",
  stopping: "Revoking",
  stopped: "Stopped",
  failed: "Failed",
  interrupted: "Interrupted (console restarted)"
};
const BUSY = new Set(["planning", "approving", "executing", "stopping"]);
const phaseClass = (p) => p === "completed" ? "ok" : p === "failed" ? "fail" :
  p === "awaiting_review" ? "wait" : BUSY.has(p) ? "busy" : "";

async function loadSessionList() {
  const list = $("session-list"); list.replaceChildren();
  const data = await api("GET", "/api/sessions").catch(() => ({sessions: []}));
  for (const s of data.sessions.slice(0, 40)) {
    const li = el("li");
    li.appendChild(el("span", "s-dot " + phaseClass(s.phase)));
    // The title is a link to the session route: keyboard reachable, same destination as a click on the row.
    const title = el("a", "s-text", s.requirement); title.href = "#/session/" + s.id;
    li.appendChild(title);
    // Two lines: title and time; then state first, repository (shortened if needed), framework, model, PR.
    li.appendChild(el("time", "s-time", s.created_at.replace("T", " ").slice(5, 16)));
    const meta = el("span", "s-meta");
    meta.appendChild(el("span", "s-phase " + phaseClass(s.phase), PHASES[s.phase] || s.phase));
    const repoName = el("span", "s-repo", s.repository.name); repoName.title = s.repository.name;
    meta.appendChild(repoName);
    meta.appendChild(el("span", "s-fw", frameworkName(s)));
    const modelText = el("span", "s-model", s.model_config ? modelLabel(s.model_config) : s.mode === "scripted" ? "Simulated" : "Gemini");
    modelText.title = modelText.textContent; meta.appendChild(modelText);
    if (s.pull_request) meta.appendChild(el("span", "s-pr", "PR #" + s.pull_request.number));
    li.appendChild(meta);
    li.title = s.requirement;
    li.addEventListener("click", () => { location.hash = "#/session/" + s.id; });
    list.appendChild(li);
  }
  if (!data.sessions.length) list.appendChild(el("li", "empty", "No sessions yet: write a requirement to start the first one."));
  if (data.sessions.some(s => BUSY.has(s.phase)) && !$("home-view").hidden)
    homeTimer = setTimeout(loadSessionList, 4000);
}

// ---------- composer ----------
// Sessions use a real model (Gemini or Claude) chosen below. Sending the
// prompt is the Engineer's explicit start of a paid session, bounded by the
// per-session call and token limits. (The free simulated modes exist only for
// automated tests and the offline sandbox.)
const sessionMode = () => pref("devMode") || "live";
const isLive = mode => mode === "live" || mode === "gemini";
// Provider and model of the next session, from the server's trusted catalog
// (no keys: only whether each provider is configured). The server validates
// the choice and keeps it fixed for the whole session.
const PROVIDERS = {gemini: "Gemini", anthropic: "Claude"};
const REASONING_LABELS = {thinking_level: "thinking", effort: "effort"};
const reasoningLabel = (parameter, value) => {
  const name = REASONING_LABELS[parameter] || parameter;
  return name.charAt(0).toUpperCase() + name.slice(1) + ": " + String(value).toLowerCase();
};
// Display name from the session record (resolveModelSelection), never "provider + API id".
const modelLabel = c => c.model_display_name || ((PROVIDERS[c.provider] || c.provider) + " " + c.model);
function renderModelSelect() {
  const select = $("model-select"), catalog = me.models;
  select.replaceChildren();
  if (!catalog) { $("model-select-box").hidden = true; return; }
  $("model-select-box").hidden = false;
  const saved = pref("model");
  for (const provider of catalog.providers) {
    const group = document.createElement("optgroup");
    group.label = provider.display_name + (provider.available ? "" : " (key not configured)");
    for (const m of catalog.models.filter(x => x.provider === provider.id)) {
      const option = el("option", "", m.display_name);
      if (m.status !== "validated") option.title = "Validated offline only";
      option.value = m.provider + "/" + m.id;
      option.disabled = !provider.available;
      group.appendChild(option);
    }
    select.appendChild(group);
  }
  const options = [...select.options];
  const fallback = catalog.default.provider + "/" + catalog.default.model;
  const pick = options.find(o => o.value === saved && !o.disabled) ?? options.find(o => o.value === fallback && !o.disabled)
    ?? options.find(o => !o.disabled) ?? options.find(o => o.value === fallback);
  if (pick) select.value = pick.value;
  renderReasoningSelect();
}
const selectedModelEntry = () => {
  const [provider, id] = ($("model-select").value || "").split("/");
  return me.models?.models.find(m => m.provider === provider && m.id === id) ?? null;
};
const providerAvailable = provider => !!me.models?.providers.find(p => p.id === provider)?.available;
function renderReasoningSelect() {
  const select = $("reasoning-select"), m = selectedModelEntry();
  select.replaceChildren();
  if (!m) { select.disabled = true; return; }
  for (const value of m.reasoning.values) {
    const option = el("option", "", reasoningLabel(m.reasoning.parameter, value));
    if (value === m.reasoning.default) option.title = "Default";
    option.value = value; select.appendChild(option);
  }
  select.value = m.reasoning.default;
  select.title = "Reasoning setting of the provider (default: " + reasoningLabel(m.reasoning.parameter, m.reasoning.default).split(": ")[1] + ")";
  select.disabled = m.reasoning.values.length < 2;
}
$("model-select").addEventListener("change", () => {
  store.set("delemas.model", $("model-select").value); renderReasoningSelect(); updateComposerAvailability();
});
const selectedModel = () => {
  const m = selectedModelEntry();
  return m ? {provider: m.provider, model: m.id, reasoning: $("reasoning-select").value || m.reasoning.default} : null;
};
const modelName = s => {
  const c = s?.model_config;
  if (c) return modelLabel(c) + ", " + reasoningLabel(c.reasoning.parameter, c.reasoning.value).toLowerCase() +
    // Test installations: scripted answers through the model stack, no provider call.
    (s.scripted_provider ? " (scripted offline responses)" : "");
  return s?.mode === "scripted" ? "No model (simulated)" : "Gemini (earlier session)";
};
// Delegation framework of the next session (DeleMAS by default). The server
// validates it and keeps it fixed for the whole session.
const FRAMEWORKS = {delemas: "DeleMAS", capagent: "CapAgent"};
const selectedFramework = () =>
  document.querySelector('#framework-select input[name="framework"]:checked')?.value || "delemas";
const isCapAgent = s => s?.delegation_mechanism === "capagent";
const frameworkName = s => FRAMEWORKS[s?.delegation_mechanism ?? "delemas"] ?? String(s?.delegation_mechanism);
async function updateFrameworkAvailability() {
  const capagent = document.querySelector('#framework-select input[value="capagent"]');
  if (!capagent) return;
  try {
    const health = await api("GET", "/api/health");
    const check = health.checks.find(c => c.id === "capagent-mechanism");
    const ok = !!check?.ok;
    capagent.disabled = !ok;
    $("framework-capagent").title = ok ? "CapAgent capability chains (comparison baseline): " + check.detail
      : "CapAgent is not available: " + (check?.detail || "status unknown");
    if (!ok && capagent.checked) document.querySelector('#framework-select input[value="delemas"]').checked = true;
  } catch { /* keep the current state; the server validates the choice */ }
}
function composerReady() {
  if (!isLive(sessionMode())) return true;
  const m = selectedModelEntry();
  return !!m && providerAvailable(m.provider);
}
function updateComposerAvailability() {
  const hint = $("composer-hint");
  const m = selectedModelEntry();
  if (composerReady()) {
    hint.replaceChildren("Press ", el("kbd", "", "Ctrl"), " + ", el("kbd", "", "Enter"), " to start");
  } else if (!m) hint.textContent = "No model is available: set a provider key in the .env file";
  else {
    const p = me.models.providers.find(x => x.id === m.provider);
    hint.textContent = (PROVIDERS[m.provider] || m.provider) + " is not configured: set " + p.credential_env + " in the .env file";
  }
  updateSend();
}
function updateSend() {
  const text = $("prompt").value.trim();
  $("send").disabled = !selectedRepo || text.length < 10 || !composerReady();
}
// Auto-resize (presentation): the height includes the borders, so a field whose text fits never
// scrolls. The writing layout (shorter repository list, taller field) is driven by the CONTENT only,
// never by focus or blur, so nothing moves under the pointer when the field gains or loses focus.
function fitPrompt() {
  const t = $("prompt");
  t.style.height = "auto";
  t.style.height = Math.min(t.scrollHeight + t.offsetHeight - t.clientHeight, 640) + "px";
}
$("prompt").addEventListener("input", () => {
  const t = $("prompt"), grid = document.querySelector(".home-grid");
  fitPrompt();
  if (!t.value.trim()) grid.classList.remove("writing");
  else if (!grid.classList.contains("writing") && t.scrollHeight > t.clientHeight + 1) { grid.classList.add("writing"); fitPrompt(); }
  updateSend();
});
// A field left mid-scroll shows half lines: back to the start of the text when the Engineer leaves it.
$("prompt").addEventListener("blur", () => { $("prompt").scrollTop = 0; });
// Picking another repository gives the list its rows back; it grows downward, under the pointer that is in it.
document.querySelector(".repos-card").addEventListener("pointerdown", () => document.querySelector(".home-grid").classList.remove("writing"));
// Opening the experiment labels keeps their fields in view.
$("exp-labels").addEventListener("toggle", (event) => {
  if (event.target.open) event.target.querySelector(".exp-label-row").scrollIntoView({block: "nearest"});
});
$("prompt").addEventListener("keydown", (event) => {
  if (event.key === "Enter" && (event.ctrlKey || event.metaKey)) $("composer").requestSubmit();
});
$("ctx-policy").addEventListener("click", () => openPolicy());

$("composer").addEventListener("submit", async (event) => {
  event.preventDefault();
  if ($("send").disabled) return;
  $("send").disabled = true;
  message("composer-msg", "Starting Planning…");
  try {
    const {request} = await api("POST", "/api/requests",
      {repository: selectedRepo.repository.name, requirement: $("prompt").value});
    const mode = sessionMode();
    const {session} = await api("POST", "/api/requests/" + request.id + "/planning",
      {mode, delegation_mechanism: selectedFramework(), ...experimentLabels(),
       ...(isLive(mode) ? {cost_consent: true, model: selectedModel()} : {})});
    $("prompt").value = ""; message("composer-msg", "");
    location.hash = "#/session/" + session.id;
  } catch (error) { message("composer-msg", error.message, "error"); updateSend(); }
});

// =====================================================================
// Policy dialog (OPA rules + the project test profile used by the Runner)
// =====================================================================
function openPolicy(section) {
  if (!selectedRepo) return;
  loadStagingForm(section === "staging");
  const p = selectedRepo.policy, f = $("policy-form").elements, r = selectedRepo.repository;
  $("policy-repo").textContent = r.owner + "/" + r.name;
  $("policy-source").textContent = {default: "default", saved: "saved",
    repository: "default, with the repository test profile (.github/test-profile.json)",
    "default (repository test profile not valid)": "default (the repository test profile is not valid)"}[selectedRepo.policy_source] ??
    "default (the saved policy was no longer valid)";
  f.protected_branches.value = p.protected_branches.join("\n");
  f.forbidden_path_prefixes.value = p.forbidden_path_prefixes.join("\n");
  f.work_branch_prefix.value = p.work_branch_prefix + "<session>";
  f.allow_pull_request.checked = p.allow_pull_request;
  f.project_profile.value = JSON.stringify(p.project_profile, null, 2);
  tsInit();
  message("policy-msg", "");
  if (!$("policy-dialog").open) $("policy-dialog").showModal();
}
$("policy-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const f = event.target.elements, r = selectedRepo.repository, p = selectedRepo.policy;
  let profile;
  try { profile = JSON.parse(f.project_profile.value); }
  catch { message("policy-msg", "Test profile: invalid JSON.", "error"); return; }
  try {
    selectedRepo = await api("PUT", "/api/repos/" + encodeURIComponent(r.name) + "/policy", {
      version: 2, repository: {owner: r.owner, name: r.name}, base_branch: p.base_branch ?? r.default_branch,
      protected_branches: lines(f.protected_branches.value),
      work_branch_prefix: p.work_branch_prefix,
      forbidden_path_prefixes: lines(f.forbidden_path_prefixes.value),
      // Validated by the server (fixed schema, explicit image version).
      project_profile: profile,
      allow_pull_request: f.allow_pull_request.checked,
      agents_may_merge: false
    });
    openPolicy(); renderContext();
    if (selectedRepo.opa_published) message("policy-msg", "Policy saved and enforced by OPA.", "ok");
    else message("policy-msg", "Policy saved but NOT enforced: " +
      (selectedRepo.opa_error || "OPA unreachable") + ". Check Settings.", "error");
  } catch (error) { message("policy-msg", error.message, "error"); }
});
// ---------------------------------------------------------------------
// Test-source editor (part of the project profile). Closed vocabulary,
// mirrored from plan-contracts; the server validates every value again.
// ---------------------------------------------------------------------
const TS_EXTENSIONS = [".js", ".cjs", ".mjs", ".jsx", ".ts", ".tsx", ".py", ".java", ".kt", ".go", ".rs"];
const TS_PREFIXES = ["test_"];
const TS_SUFFIXES = [".test", ".spec", "_test", "_spec", "Test", "Tests", "IT"];
const TS_PRESETS = {
  js: {roots: ["test", "tests"], conventions: [{suffix: ".test", extension: ".js"}, {suffix: ".test", extension: ".ts"},
    {suffix: ".spec", extension: ".js"}, {suffix: ".spec", extension: ".ts"}]},
  python: {roots: ["tests"], conventions: [{prefix: "test_", extension: ".py"}, {suffix: "_test", extension: ".py"}]},
  java: {roots: ["src/test/java"], conventions: [{suffix: "Test", extension: ".java"}, {suffix: "Tests", extension: ".java"},
    {suffix: "IT", extension: ".java"}]},
  kotlin: {roots: ["src/test/kotlin"], conventions: [{suffix: "Test", extension: ".kt"}, {suffix: "Tests", extension: ".kt"}]},
  go: {roots: ["."], conventions: [{suffix: "_test", extension: ".go"}]},
  rust: {roots: ["tests"], conventions: [{extension: ".rs"}]}
};
const tsPattern = c => (c.prefix ?? "") + "*" + (c.suffix ?? "") + c.extension;
/** Conventions of a version-1 or version-2 test_sources (v1 suffixes map losslessly). */
function tsConventions(ts) {
  if (ts?.version === 2) return ts.conventions;
  return (ts?.suffixes ?? []).map(x => { const i = x.lastIndexOf("."); return {suffix: x.slice(0, i), extension: x.slice(i)}; });
}
function tsDescribe(ts) {
  const roots = (ts?.roots ?? []).map(r => r === "." ? "anywhere in the repository" : r).join(", ");
  return ts?.version === 2 ? roots + " (file names " + ts.conventions.map(tsPattern).join(", ") + ")"
    : roots + " (" + (ts?.suffixes ?? []).join(", ") + ")";
}
function tsOption(select, value, label) { const o = el("option", "", label ?? value); o.value = value; select.appendChild(o); }
function tsConventionRow(c = {extension: ".py"}) {
  const row = el("div", "ts-row");
  const kind = el("select"); kind.setAttribute("aria-label", "Affix type");
  tsOption(kind, "prefix", "prefix"); tsOption(kind, "suffix", "suffix"); tsOption(kind, "none", "no affix (dedicated folder)");
  const affix = el("select"); affix.setAttribute("aria-label", "Affix");
  const ext = el("select"); ext.setAttribute("aria-label", "Extension");
  for (const x of TS_EXTENSIONS) tsOption(ext, x);
  const fill = () => {
    affix.replaceChildren();
    for (const x of kind.value === "prefix" ? TS_PREFIXES : kind.value === "suffix" ? TS_SUFFIXES : []) tsOption(affix, x);
    affix.hidden = kind.value === "none";
    pattern.textContent = tsPattern(tsRowValue());
  };
  const pattern = el("code", "ts-pattern");
  const tsRowValue = () => ({...(kind.value === "prefix" ? {prefix: affix.value} : {}),
    ...(kind.value === "suffix" ? {suffix: affix.value} : {}), extension: ext.value});
  kind.value = c.prefix !== undefined ? "prefix" : c.suffix !== undefined ? "suffix" : "none";
  ext.value = TS_EXTENSIONS.includes(c.extension) ? c.extension : ".py";
  fill();
  if (c.prefix !== undefined) affix.value = c.prefix;
  if (c.suffix !== undefined) affix.value = TS_SUFFIXES.includes(c.suffix) ? c.suffix : TS_SUFFIXES[0];
  pattern.textContent = tsPattern(tsRowValue());
  kind.addEventListener("change", fill);
  for (const x of [affix, ext]) x.addEventListener("change", () => { pattern.textContent = tsPattern(tsRowValue()); });
  const remove = el("button", "btn ghost small", "Remove"); remove.type = "button";
  remove.addEventListener("click", () => row.remove());
  row.value = tsRowValue;
  for (const x of [kind, affix, ext, pattern, remove]) row.appendChild(x);
  return row;
}
function tsLoad(ts) {
  $("ts-roots").value = (ts?.roots ?? []).join("\n");
  const list = $("ts-conventions"); list.replaceChildren();
  for (const c of tsConventions(ts)) list.appendChild(tsConventionRow(c));
}
/** The version-2 test_sources currently in the editor. */
function tsEditorValue() {
  return {version: 2, roots: lines($("ts-roots").value),
    conventions: [...$("ts-conventions").children].map(row => row.value())};
}
function tsShowActive() {
  const saved = selectedRepo?.policy?.project_profile?.test_sources;
  let current;
  try { current = JSON.parse($("policy-form").elements.project_profile.value).test_sources; } catch { current = undefined; }
  const v = current?.version === 2 ? 2 : 1;
  $("ts-version").textContent = v === 2 ? "version 2 · naming conventions" : "version 1 · file suffixes";
  const unsaved = JSON.stringify(current) !== JSON.stringify(saved);
  $("ts-active").textContent = (unsaved ? "In the profile below (not saved yet): " : "Active: ") +
    "version " + v + " — " + tsDescribe(current) + (v === 1 ? ". Legacy JavaScript/TypeScript suffix profile; it keeps working unchanged." : ".");
}
function tsInit() {
  let ts;
  try { ts = JSON.parse($("policy-form").elements.project_profile.value).test_sources; } catch { ts = undefined; }
  tsLoad(ts); tsShowActive();
  message("ts-msg", ""); $("ts-preview-box").hidden = true;
}
for (const b of document.querySelectorAll("#ts-editor [data-preset]"))
  b.addEventListener("click", () => {
    tsLoad({version: 2, ...TS_PRESETS[b.dataset.preset]});
    message("ts-msg", "Preset loaded in the editor. Preview it, then use it in the test profile and save.", "");
  });
$("ts-add").addEventListener("click", () => $("ts-conventions").appendChild(tsConventionRow()));
$("ts-apply").addEventListener("click", () => {
  const f = $("policy-form").elements;
  let profile;
  try { profile = JSON.parse(f.project_profile.value); } catch { message("ts-msg", "Test profile: invalid JSON.", "error"); return; }
  profile.test_sources = tsEditorValue();
  f.project_profile.value = JSON.stringify(profile, null, 2);
  tsShowActive();
  message("ts-msg", "Test sources written into the test profile (version 2). Press \u201cSave and apply\u201d to save: " +
    "the next approval will show the test profile as changed.", "ok");
});
$("ts-preview").addEventListener("click", async () => {
  const box = $("ts-preview-box");
  message("ts-msg", "Checking the configuration against the repository…");
  try {
    const data = await api("POST", "/api/repos/" + encodeURIComponent(selectedRepo.repository.name) +
      "/test-sources/preview", {test_sources: tsEditorValue()});
    box.replaceChildren(); box.hidden = false;
    if (!data.valid) { box.hidden = true; message("ts-msg", "Not valid: " + data.error, "error"); return; }
    message("ts-msg", "");
    const head = el("p", "small");
    head.textContent = data.matched_count + " file" + (data.matched_count === 1 ? "" : "s") + " in " +
      (data.head_sha ? "the current main (" + data.head_sha.slice(0, 8) + ")" : "the repository") +
      " would be test sources: " + data.roots + " (" + data.naming + ").";
    box.appendChild(head);
    if (data.missing_roots.length)
      box.appendChild(el("p", "msg warn", "These test folders do not exist yet: " + data.missing_roots.join(", ") +
        ". The Test agent may create test files there."));
    const list = (title, items, count) => {
      const d = el("details", "plain"); d.appendChild(el("summary", "", title + " (" + count + ")"));
      const ul = el("ul", "sum-list"); for (const x of items) ul.appendChild(el("li", "res-path", x));
      if (count > items.length) ul.appendChild(el("li", "muted", "… and " + (count - items.length) + " more"));
      d.appendChild(ul); box.appendChild(d);
    };
    if (data.matched_count) list("Matching test sources", data.matched, data.matched_count);
    if (data.other_files_in_roots_count)
      list("Other files in the test folders (not test sources: the Test agent cannot write them)",
        data.other_files_in_roots, data.other_files_in_roots_count);
  } catch (error) { box.hidden = true; message("ts-msg", error.message, "error"); }
});
$("policy-form").elements.project_profile.addEventListener("input", () => { tsShowActive(); });

// Staging profile (same dialog, separate form: not part of the OPA policy)
async function loadStagingForm(focus) {
  const form = $("staging-form"), f = form.elements;
  message("staging-msg", ""); $("staging-state").textContent = "";
  try {
    const data = await api("GET", "/api/repos/" + encodeURIComponent(selectedRepo.repository.name) + "/staging");
    form.hidden = false;
    const d = data.detection;
    const p = data.profile || d?.proposal ||
      {enabled: false, image: "node:22.15.0-bookworm", build: "", start: "", port: 3000};
    f.enabled.checked = !!data.profile?.enabled; f.image.value = p.image; f.build.value = p.build;
    f.start.value = p.start; f.port.value = p.port;
    const st = data.status;
    const detected = data.profile ? "" : !d ? "Not configured." :
      d.interface === "web" ? "Automatically detected proposal (" + d.reason + "): check it, turn on the switch and save."
      : "No user interface: " + d.reason + "." + (d.proposal ? " Prefilled proposal, disabled." : "") +
        " You can still configure it manually.";
    $("staging-state").textContent = !st ? (data.profile ? "No deployment recorded yet." : detected) :
      (st.live_sha ? "Live: main @ " + st.live_sha.slice(0, 7) + " on " + st.url + ". " : "") +
      (st.message || "") + (st.state === "failed" ? " Fix the commands or press \u201cSave staging app\u201d to try again." : "");
    if (focus) form.scrollIntoView({block: "start"});
  } catch { form.hidden = true; }
}
$("staging-detect").addEventListener("click", async () => {
  try {
    await api("POST", "/api/repos/" + encodeURIComponent(selectedRepo.repository.name) + "/staging/detect");
    await loadStagingForm(false);
    message("staging-msg", "Repository analyzed again.", "ok");
    loadRepos();
  } catch (error) { message("staging-msg", error.message, "error"); }
});
$("staging-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const f = event.target.elements;
  try {
    await api("PUT", "/api/repos/" + encodeURIComponent(selectedRepo.repository.name) + "/staging", {
      version: 1, enabled: f.enabled.checked, image: f.image.value.trim(), build: f.build.value.trim(),
      start: f.start.value.trim(), port: Number(f.port.value)});
    await loadStagingForm(false);
    message("staging-msg", f.enabled.checked ? "Saved: the staging service publishes main within a few seconds " +
      "(the first build can take a few minutes)." : "Saved: staging app disabled.", "ok");
    loadRepos();
  } catch (error) { message("staging-msg", error.message, "error"); }
});
$("policy-reset").addEventListener("click", async () => {
  if (selectedRepo) await selectRepo(selectedRepo.repository.name, true);
  openPolicy(); message("policy-msg", "Values reloaded (not saved yet).");
});

// =====================================================================
// Session view: live activity, steps, approval pop-up, Draft PR
// =====================================================================
const MODES = {live: "Real model", gemini: "Real model",
  scripted: "Simulated (no AI)"};
const STEPS = ["Planning", "Approval", "Execution", "Tests", "Draft PR"];

/** "gitea://gitea.local/o/r/branches/feature%2Fx/files/a/b.ts" -> {branch, path} */
function describeResource(uri) {
  const m = /^gitea:\/\/[^/]+\/[^/]+\/[^/]+(?:\/branches\/([^/]+)(?:\/files\/(.+))?)?$/u.exec(uri || "");
  if (!m) return {branch: "", path: uri || ""};
  return {branch: m[1] ? decodeURIComponent(m[1]) : "",
    path: m[2] ? m[2].split("/").map(decodeURIComponent).join("/") : (m[1] ? "work branch" : "repository")};
}

async function loadSession() {
  clearTimeout(pollTimer);
  const id = currentSession;
  let s, preview;
  try { ({session: s, preview} = await api("GET", "/api/sessions/" + id)); }
  catch (error) {
    $("sv-requirement").textContent = "Session not available";
    $("sv-meta").textContent = error.message; return;
  }
  if (id !== currentSession) return;
  sessionData = s;
  renderHeader(s); renderSteps(s); renderBanner(s); renderFeed(s); renderStats(s); renderPr(s, preview);
  renderGemini(s); renderGateway(s); renderExperiment(s);
  if (s.phase === "awaiting_review" && !reviewOffered.has(s.id) && !$("review-dialog").open) {
    reviewOffered.add(s.id); openReview(s);
  }
  if (BUSY.has(s.phase) || s.phase === "awaiting_review")
    pollTimer = setTimeout(() => { if (currentSession === id && !$("session-view").hidden) loadSession(); }, 2000);
  // The Draft PR preview is built after the session ends: keep following it.
  else if (preview && ["waiting", "building", "starting"].includes(preview.state))
    pollTimer = setTimeout(() => { if (currentSession === id && !$("session-view").hidden) loadSession(); }, 5000);
}

function renderHeader(s) {
  const badge = $("sv-status");
  badge.textContent = PHASES[s.phase] || s.phase;
  badge.className = "badge " + phaseClass(s.phase);
  $("sv-requirement").textContent = s.requirement;
  renderRequirementToggle(s);
  const meta = $("sv-meta"); meta.replaceChildren();
  const field = (label, ...nodes) => {
    const f = el("span", "meta-field"); f.appendChild(el("span", "meta-label", label));
    for (const n of nodes) f.append(n); meta.appendChild(f);
  };
  field("Repository", s.repository.owner + "/" + s.repository.name + " @ ", el("code", "", s.base_sha.slice(0, 10)));
  field("Branch", el("code", "", s.work_branch));
  field("Framework", el("span", "pill framework", frameworkName(s)));
  field("Model", el("span", "pill model", modelName(s)));
  if (!isLive(s.mode)) field("Mode", MODES[s.mode] || s.mode);
  field("Session", el("code", "", s.id));
  $("sv-gateway-note").textContent = isCapAgent(s)
    ? "(CapAgent capability request verified, then the OPA policy)" : "(Verifiable Presentation verified, then the OPA policy)";
  $("sv-review").hidden = s.phase !== "awaiting_review";
  $("sv-authz").hidden = !hasApproval(s);
  $("sv-stop").hidden = s.phase !== "executing";
}

function reachedStep(s) {
  if (s.pull_request) return 4;
  if (s.log.some(l => /Tests started in the Runner|Test avviati nel Runner/u.test(l.text))) return 3;
  if (s.approval) return 2;
  if (s.proposal || s.phase === "awaiting_review") return 1;
  return 0;
}
function renderSteps(s) {
  const reached = reachedStep(s), list = $("sv-steps"); list.replaceChildren();
  const ended = !BUSY.has(s.phase) && s.phase !== "awaiting_review";
  STEPS.forEach((name, i) => {
    let state = i < reached ? "done" : i === reached ? "active" : "";
    if (i === reached && s.phase === "completed") state = "done";
    if (i === reached && ended && s.phase !== "completed") state = "failed";
    const li = el("li", "step " + state);
    li.appendChild(el("span", "step-dot", state === "done" ? "✓" : state === "failed" ? "!" : String(i + 1)));
    li.appendChild(el("span", "", name));
    list.appendChild(li);
  });
}

// A long requirement is clamped to three lines (CSS class); the toggle shows the whole text.
// Presentation only: the full text is always in the DOM.
let requirementOpenFor = null;
function renderRequirementToggle(s) {
  const h1 = $("sv-requirement"), toggle = $("sv-requirement-toggle");
  const open = requirementOpenFor === s.id;
  h1.classList.toggle("expanded", open);
  toggle.hidden = !open && h1.scrollHeight <= h1.clientHeight + 1;
  toggle.setAttribute("aria-expanded", String(open));
  toggle.textContent = open ? "Show less" : "Show full requirement";
}
$("sv-requirement-toggle").addEventListener("click", () => {
  requirementOpenFor = requirementOpenFor === currentSession ? null : currentSession;
  if (sessionData) renderRequirementToggle(sessionData);
});

function renderBanner(s) {
  const banner = $("sv-banner");
  let text = "", kind = "";
  if (s.phase === "failed") { text = presentText(s.error) || "Execution stopped."; kind = "fail"; }
  else if (s.phase === "completed") {
    text = s.pull_request ? "Completed: the Draft PR is ready for your review. The merge remains your decision."
      : "Completed without a Draft PR" + (s.result?.reason ? ": " + presentText(s.result.reason) : "."); kind = "ok";
  } else if (s.phase === "awaiting_review") { text = "The proposal is ready: approve or reject the requested permissions."; kind = "wait"; }
  else if (s.phase === "stopped") { text = "Session stopped: the Root has been revoked."; kind = "wait"; }
  else if (s.phase === "interrupted") { text = "The console was restarted during this session."; kind = "wait"; }
  banner.hidden = !text; banner.textContent = text; banner.className = "banner " + kind;
  // The raw server text stays available when it was presented in English.
  const raw = s.phase === "failed" ? s.error : s.phase === "completed" && !s.pull_request ? s.result?.reason : null;
  if (raw && presentText(raw) !== raw) banner.title = raw; else banner.removeAttribute("title");
}

// Session logs are written by the console backend; the Italian alternatives
// keep sessions recorded before the English localization readable.
function classifyLog(text) {
  if (/^Error|failed:|FAIL|Test failed|Compilation error|discarded|NO-GO|^Errore|non riuscito|Test fallito|Errore di compilazione|scartata/u.test(text)) return "fail";
  if (/PASS|Completed|Draft PR created|signature recorded|accepted|Completata|Draft PR creata|registrata su|accettati/u.test(text)) return "ok";
  if (/MAX_TOKENS|safety limit|limite di sicurezza/u.test(text)) return "warn";
  if (/Proposal ready|Starting execution|Tests started|Operational Root|Gemini agents|SIMULATED agents|Planner:|Proposta pronta|Avvio dell'esecuzione|Test avviati|Root operativa|Agenti con|Agenti senza/u.test(text)) return "milestone";
  return "";
}
function feedEvents(s) {
  let afterFail = false;
  const events = s.log.map((l, i) => {
    if (l.assignment) {
      const retry = afterFail; afterFail = false;
      return {key: "l" + i, at: l.at, kind: "assign" + (retry ? " retry" : ""), assignment: l.assignment,
        text: l.text.replace(/^Orchestrator → [^:]*: /u, ""), retry};
    }
    const kind = classifyLog(l.text);
    if (kind === "fail") afterFail = true;
    return {key: "l" + i, at: l.at, kind, text: l.text};
  });
  s.gateway_decisions.forEach((d, i) => {
    const r = describeResource(d.resource);
    const runnerFail = d.decision === "allow" && /tests_failed|provider_unavailable/u.test(d.reason || "");
    events.push({key: "g" + i, at: d.at, kind: d.decision !== "allow" ? "fail denied" : runnerFail ? "warn gw" : "gw",
      role: d.agent, op: d.tool, path: r.path,
      verdict: d.decision !== "allow" ? "denied by the Gateway" : runnerFail ? "executed: tests did not pass" : "allowed"});
  });
  return events.sort((a, b) => (a.at || "").localeCompare(b.at || ""));
}
function renderFeed(s) {
  const feed = $("sv-feed"), events = feedEvents(s);
  // Append only new entries (events are time-ordered and append-only).
  const known = new Set(feedKeys);
  let added = 0;
  if (events.slice(0, feedKeys.length).some((e, i) => e.key !== feedKeys[i])) { feed.replaceChildren(); feedKeys = []; known.clear(); }
  for (const e of events) {
    if (known.has(e.key)) continue;
    const li = el("li", e.kind);
    li.appendChild(el("span", "t", time(e.at)));
    li.appendChild(el("span", "ico"));
    const txt = el("span", "txt");
    if (e.assignment) {
      const who = el("span", "who", (e.retry ? "Orchestrator reassigns to " : "Orchestrator assigns a Task to "));
      txt.appendChild(who);
      txt.appendChild(el("span", "role " + e.assignment.agent, roleLabel(e.assignment.agent)));
      txt.appendChild(presented("span", "instr", e.text));
      if (e.assignment.operations) txt.appendChild(el("span", "ops", e.assignment.operations));
    } else if (e.op) {
      txt.appendChild(el("span", "role " + e.role, roleLabel(e.role)));
      txt.appendChild(el("span", "op", e.op));
      txt.appendChild(el("span", "path", e.path));
      txt.appendChild(el("span", "verdict " + (e.kind.includes("denied") ? "deny" : e.kind.includes("warn") ? "failed" : "allow"), e.verdict));
    } else { txt.textContent = presentText(e.text); if (txt.textContent !== e.text) txt.title = e.text; }
    li.appendChild(txt); feed.appendChild(li); feedKeys.push(e.key); added++;
  }
  // Follow the newest entry only when something was added and the Engineer
  // has not scrolled up to read earlier entries.
  if (added && $("sv-follow").checked) feed.scrollTop = feed.scrollHeight;
}
// Scrolling up to read stops following; scrolling back to the bottom resumes.
$("sv-feed").addEventListener("scroll", () => {
  const feed = $("sv-feed");
  $("sv-follow").checked = feed.scrollHeight - feed.scrollTop - feed.clientHeight < 24;
}, {passive: true});
$("sv-follow").addEventListener("change", () => {
  const feed = $("sv-feed");
  if ($("sv-follow").checked) feed.scrollTop = feed.scrollHeight;
});

/** Append-only table rendering: rows already shown are never rebuilt, so the
 * reader's scroll position and text selection survive the live refresh. */
function appendRows(tbody, items, buildRow) {
  if (tbody.dataset.session !== currentSession || items.length < tbody.rows.length) {
    tbody.replaceChildren(); tbody.dataset.session = currentSession;
  }
  for (let i = tbody.rows.length; i < items.length; i++) tbody.appendChild(buildRow(items[i]));
}

function stat(dl, label, value, cls, raw) {
  const box = el("div", /\bwide\b/u.test(cls || "") ? "wide" : "");
  const dd = el("dd", cls || "", value); if (raw && raw !== String(value)) dd.title = raw;
  box.appendChild(el("dt", "", label)); box.appendChild(dd); dl.appendChild(box);
}
function renderStats(s) {
  const dl = $("sv-stats"); dl.replaceChildren();
  const allowed = s.gateway_decisions.filter(d => d.decision === "allow").length;
  const denied = s.gateway_decisions.length - allowed;
  const calls = s.model_calls ?? [];
  const tokens = calls.reduce((n, c) => n + (c.total_tokens || 0), 0);
  const first = s.log[0]?.at, last = s.log.at(-1)?.at;
  const minutes = first && last ? Math.max(0, Math.round((Date.parse(last) - Date.parse(first)) / 60000)) : 0;
  stat(dl, "Allowed", allowed, "num decision allow");
  stat(dl, "Denied", denied, "num decision deny" + (denied ? " fail" : ""));
  stat(dl, "Framework", frameworkName(s), "wide");
  stat(dl, "Model", modelName(s), "wide");
  stat(dl, "Signed permissions", s.approval ? s.approval.permission_count + "/" + s.proposal.permissions.length : "—", "num signed");
  stat(dl, "Duration", minutes + " min", "num");
  if (calls.length) { stat(dl, "Model calls", calls.length, "num");
    stat(dl, s.scripted_provider ? "Tokens (synthetic)" : "Tokens", tokens.toLocaleString("en-US"), "num"); }
}
// Optional experiment labels (metadata only; the server validates them).
function experimentLabels() {
  const labels = {run_class: $("exp-run-class").value};
  if ($("exp-campaign").value.trim()) labels.campaign_id = $("exp-campaign").value.trim();
  if ($("exp-repetition").value !== "") labels.repetition = Number($("exp-repetition").value);
  if ($("exp-requirement").value.trim()) labels.requirement_id = $("exp-requirement").value.trim();
  return labels.run_class === "unspecified" && Object.keys(labels).length === 1 ? {} : {experiment: labels};
}
// Experimental measurements of a finished session (fetched once per session).
const expLoaded = new Map();
const TERMINAL = new Set(["completed", "failed", "stopped", "interrupted"]);
async function renderExperiment(s) {
  const card = $("sv-exp");
  if (!TERMINAL.has(s.phase)) { card.hidden = true; return; }
  if (!expLoaded.has(s.id + s.phase)) {
    try { expLoaded.set(s.id + s.phase, (await api("GET", "/api/sessions/" + s.id + "/experiment")).summary); }
    catch { card.hidden = true; return; }
  }
  const x = expLoaded.get(s.id + s.phase);
  card.hidden = false;
  const synth = x.responses !== "real";
  $("sv-exp-synthetic").hidden = !synth;
  $("sv-exp-synthetic").textContent = synth ? "Synthetic validation data: scripted model responses, not real usage." : "";
  const dl = $("sv-exp-stats"); dl.replaceChildren();
  const sec = v => v == null ? "—" : (v / 1000).toFixed(1) + " s";
  const num = v => v == null ? "—" : Number(v).toLocaleString("en-US");
  stat(dl, "Outcome", OUTCOMES[x.outcome.category] ?? x.outcome.category.replaceAll("_", " "), "wide", x.outcome.category);
  stat(dl, "Framework", x.mechanism === "capagent" ? "CapAgent" : "DeleMAS");
  const entry = me.models?.models.find(m => m.provider === x.provider && m.id === x.model_id);
  stat(dl, "Model", x.model_id ? (entry?.display_name ?? x.provider + " / " + x.model_id) : "none (scripted, no model stack)", "wide");
  stat(dl, "Run class", x.run_class);
  stat(dl, "Total", sec(x.durations.wall.total_ms));
  stat(dl, "Planning", sec(x.durations.wall.planning_ms));
  stat(dl, "Approval wait", sec(x.durations.wall.approval_wait_ms));
  stat(dl, "Execution", sec(x.durations.wall.execution_ms));
  stat(dl, "Model calls", num(x.model.logical_calls) + (x.model.retries ? " (" + x.model.retries + " retries)" : ""));
  stat(dl, "Tokens in/out", num(x.model.input_tokens.sum) + " / " + num(x.model.output_tokens.sum));
  stat(dl, "Est. cost", x.model.cost.estimated_cost_usd == null ? "unavailable"
    : "$" + x.model.cost.estimated_cost_usd.toFixed(4) + (x.model.cost.estimate_complete ? "" : " (partial)"));
  stat(dl, "Permissions", num(x.authorization.approved_permissions) + " approved / " + num(x.authorization.exercised_permissions_distinct) + " exercised");
  stat(dl, "Tasks", num(x.tasks.count) + (x.tasks.repair_tasks ? " (" + x.tasks.repair_tasks + " repair)" : ""));
  stat(dl, "Recovery runs", num(x.tasks.recovery_attempts));
  stat(dl, "Verification", x.authorization.verification_ms.median == null ? "—"
    : x.authorization.verification_ms.median + " ms median (" + x.authorization.verification_ms.count + ")");
  stat(dl, "Acceptance", (x.acceptance?.verdict ?? "not_assessed").replaceAll("_", " "));
  // In-process completeness is not dataset completeness: name what is still
  // missing (native verifier and Runner lines need offline ingestion).
  const cats = x.completeness.categories ?? {};
  const missing = Object.entries(cats).filter(([, c]) => ["missing", "not_collected", "pending"].includes(c.status))
    .map(([k, c]) => k.replace(/_/gu, " ") + (c.status === "pending" ? " (finalizing)" : ""));
  $("sv-exp-complete").textContent = !x.completeness.complete
    ? "Measurements incomplete" + (x.completeness.timing_events ? "" : " (fine-grained timing was not enabled)") + "."
    : missing.length ? "In-process measurements complete; not yet in this summary: " + missing.join(", ") +
        ". Use the offline export with container logs for the full dataset."
      : "Measurements complete (every required category available).";
  $("sv-exp-export").href = "/api/sessions/" + s.id + "/export";
}
$("sv-exp-verdict").addEventListener("change", async () => {
  const verdict = $("sv-exp-verdict").value;
  if (!verdict || !currentSession) return;
  try {
    await api("POST", "/api/sessions/" + currentSession + "/acceptance", {verdict, method: "engineer_review"});
    expLoaded.clear(); await loadSession();
  } catch (error) { alert(error.message); }
  $("sv-exp-verdict").value = "";
});

function renderPr(s, preview) {
  const card = $("sv-pr"); card.replaceChildren();
  card.hidden = !s.pull_request;
  if (!s.pull_request) return;
  const pr = s.pull_request;
  const h = el("h2"); const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  const use = document.createElementNS("http://www.w3.org/2000/svg", "use"); use.setAttribute("href", "#i-pr");
  svg.appendChild(use); h.appendChild(svg); h.append("Draft PR #" + pr.number); card.appendChild(h);
  card.appendChild(el("p", "", pr.title));
  const a = el("a", "pr-open", "Open in Gitea ↗");
  // Gitea is published on the local machine only.
  try { a.href = "http://127.0.0.1:3000" + new URL(pr.url).pathname; } catch { a.href = "#"; }
  a.target = "_blank"; a.rel = "noopener"; card.appendChild(a);
  // Preview of the PR head before the merge (built by the staging service).
  if (preview) {
    const box = el("p", "pr-preview " + preview.state);
    if (preview.state === "running" && preview.url) {
      const open = el("a", "btn-preview", "Preview the PR ↗");
      open.href = preview.url; open.target = "_blank"; open.rel = "noopener noreferrer";
      box.appendChild(open);
      box.append(" See the result before merging" +
        (preview.live_sha ? " (commit " + preview.live_sha.slice(0, 7) + ")." : "."));
    } else {
      box.textContent = {building: "Preparing the PR preview (build in progress)…",
        starting: "Starting the PR preview…", waiting: preview.message || "Waiting for the PR preview…",
        failed: "Preview failed: " + (preview.message || "error"),
        unavailable: preview.message || "Preview not available"}[preview.state] ?? "";
      if (preview.log) box.title = preview.log.slice(-1200);
    }
    card.appendChild(box);
  }
  // After the merge the staging service publishes the new main.
  const url = stagingUrls.get(s.repository.name);
  const note = el("p", "pr-next", "After the merge in Gitea the staging app updates itself within a few minutes. ");
  if (url) {
    const app = el("a", "", "Open app ↗"); app.href = url; app.target = "_blank"; app.rel = "noopener noreferrer";
    note.appendChild(app);
  }
  card.appendChild(note);
}
const ROLE_LABELS = {orchestrator: "Orchestrator", backend: "Backend", frontend: "Frontend", test: "Test",
  docs: "Documentation", data: "Data", devops: "DevOps"};
const roleLabel = (role) => ROLE_LABELS[role] || role;
const PHASE_LABELS = {"planning": "Orchestrator Planning", "adaptive-execution": "Orchestrator Execution",
  ...ROLE_LABELS};
function renderGemini(s) {
  const calls = s.model_calls ?? [];
  $("sv-gemini-box").hidden = !calls.length;
  $("sv-model-note").textContent = "(diagnostics only: no prompts, no keys)";
  appendRows($("sv-gemini"), calls, c => {
    const tr = el("tr");
    tr.appendChild(el("td", "", time(c.at))); tr.appendChild(el("td", "", PHASE_LABELS[c.phase] || c.phase));
    tr.appendChild(el("td", "", c.model || ""));
    tr.appendChild(el("td", c.ok ? "allow" : "deny", c.ok ? "ok" : (c.layer === "budget" ? "discarded (limit)" : "error")));
    tr.appendChild(el("td", "", (c.ms / 1000).toFixed(1) + " s"));
    tr.appendChild(el("td", "", c.total_tokens != null ? c.input_tokens + " + " + c.output_tokens + " = " + c.total_tokens : "—"));
    tr.appendChild(presented("td", "", c.finish || "")); tr.appendChild(el("td", "", (c.tools || []).join(", ")));
    tr.appendChild(presented("td", "", c.error || c.preview || ""));
    return tr;
  });
}
function renderGateway(s) {
  appendRows($("sv-gateway"), s.gateway_decisions, d => {
    const tr = el("tr"), r = describeResource(d.resource);
    tr.appendChild(el("td", "", time(d.at))); tr.appendChild(el("td", "", roleLabel(d.agent))); tr.appendChild(el("td", "op", d.tool));
    tr.appendChild(el("td", "", (r.branch ? r.branch + ": " : "") + r.path));
    tr.appendChild(el("td", d.decision === "allow" ? "allow" : "deny", d.decision === "allow" ? "allowed" : "denied"));
    // The reason as words, the detail as the server wrote it; the raw code in the tooltip.
    const reason = el("td", "reason", gatewayReason(d.reason) + (d.detail ? ": " + presentText(d.detail) : ""));
    if (d.reason) reason.title = d.reason + (d.detail ? ": " + d.detail : "");
    tr.appendChild(reason);
    return tr;
  });
}

$("sv-review").addEventListener("click", () => openReview(sessionData));
$("sv-authz").addEventListener("click", () => openReview(sessionData, {readOnly: true}));
$("sv-stop").addEventListener("click", async () => {
  if (!confirm("Stop the execution? The Root is revoked and the agents can no longer operate.")) return;
  try { await api("POST", "/api/sessions/" + currentSession + "/stop", {}); } catch (error) { alert(error.message); }
  await loadSession();
});

// =====================================================================
// Approval pop-up
// =====================================================================
const WORKFLOW_GRANTS = [
  ["create_branch", "without create_branch the execution cannot start (there is no work branch)"],
  ["run_tests", "without run_tests the tests will not run and the Draft PR cannot be created"],
  ["create_pull_request", "without create_pull_request no Draft PR will be created"]
];
/** Same bound as the server (sessions.mjs MAX_APPROVED_PERMISSIONS). */
const MAX_APPROVED_PERMISSIONS = 128;
// Hierarchical review state. Presentation only: the approval submits the
// selected proposal ids, and the server signs exactly those pairs.
// readOnly: view of a completed approval from the persisted session record;
// nothing in it can select, sign, reject or stop (navigation and filter only).
const review = {tree: null, selected: new Set(), visible: null, collapsed: new Set(), rows: new Map(),
  chips: new Map(), filterTimer: 0, readOnly: false};
const hasApproval = s => !!(s && s.proposal && s.approval && Array.isArray(s.approval.permission_ids));
function updateCount() {
  const t = review.tree;
  if (!t) return;
  const states = ReviewTree.states(t, review.selected, review.visible);
  for (const [id, row] of review.rows) {
    const st = states.get(id);
    row.box.checked = st.state === "checked";
    row.box.indeterminate = st.state === "indeterminate";
    row.box.disabled = review.readOnly || st.state === "empty";
    row.count.textContent = st.total ? st.selected + "/" + st.total : "";
    row.node.hidden = st.state === "empty";
    const open = review.visible ? true : !review.collapsed.has(id);
    if (row.toggle) {
      row.toggle.setAttribute("aria-expanded", String(open));
      row.node.setAttribute("aria-expanded", String(open));
    }
    if (row.children) row.children.hidden = !open;
  }
  for (const [id, chip] of review.chips) {
    chip.input.checked = review.selected.has(id);
    chip.input.disabled = review.readOnly;
    chip.label.classList.toggle("off", !chip.input.checked);
    chip.label.hidden = !!review.visible && !review.visible.has(id);
  }
  for (const row of document.querySelectorAll("#rv-tree .trow.scope"))
    row.hidden = [...row.querySelectorAll("label.op-chip")].every(l => l.hidden);
  const ids = ReviewTree.selectedIds(t, review.selected);
  if (review.readOnly) {
    message("rv-warnings", "");
    $("rv-count").textContent = ids.length + " of " + t.total + " proposed permissions approved" +
      (t.total > ids.length ? " (" + (t.total - ids.length) + " removed)" : "");
    $("rv-filter-note").textContent = review.visible
      ? "Showing " + (review.visible.size) + " of " + t.total + " permissions." : "";
    renderAuthoritySummary();
    return;
  }
  const granted = new Set(ids.map(id => t.permissions.get(id).operation));
  const warnings = WORKFLOW_GRANTS.filter(([op]) => !granted.has(op)).map(([, text]) => "Warning: " + text + ".");
  const overCap = ids.length > MAX_APPROVED_PERMISSIONS;
  if (overCap) warnings.unshift("At most " + MAX_APPROVED_PERMISSIONS + " permissions can be approved in one session " +
    "(the operational Root holds every approved permission). Deselect " + (ids.length - MAX_APPROVED_PERMISSIONS) + ".");
  message("rv-warnings", warnings.join(" "), warnings.length ? "warn" : "");
  $("rv-count").textContent = ids.length + " of " + t.total + " permissions selected" +
    (t.total > MAX_APPROVED_PERMISSIONS ? " (at most " + MAX_APPROVED_PERMISSIONS + ")" : "");
  const hiddenSelected = review.visible ? ids.filter(id => !review.visible.has(id)).length : 0;
  const shown = review.visible ? review.visible.size : t.total;
  $("rv-filter-note").textContent = review.visible
    ? "Showing " + shown + " of " + t.total + " permissions. Filtering only hides rows: " + hiddenSelected +
      " selected permission" + (hiddenSelected === 1 ? " stays" : "s stay") + " selected while hidden."
    : "";
  $("rv-approve").disabled = ids.length === 0 || overCap;
  renderAuthoritySummary();
}
/** The exact (operation, resource) pairs that will be signed. */
function renderAuthoritySummary() {
  const sum = ReviewTree.summary(review.tree, review.selected);
  $("rv-summary-title").textContent = (review.readOnly ? "Exact authority approved: " : "Exact authority you will sign: ") + sum.selected + " permission" +
    (sum.selected === 1 ? "" : "s") + (sum.removed ? " (" + sum.removed + " removed from the proposal)" : "") +
    (sum.directoryScoped ? " · " + sum.directoryScoped + " directory-scoped" : "");
  const box = $("rv-summary"); box.replaceChildren();
  if (!sum.selected) { box.appendChild(el("p", "muted small", "Nothing selected.")); return; }
  for (const group of sum.operations) {
    const head = el("p", "sum-head");
    head.appendChild(el("span", "op-badge " + group.operation, group.label));
    head.appendChild(document.createTextNode(" " + group.items.length));
    box.appendChild(head);
    const list = el("ul", "sum-list");
    for (const item of group.items) {
      const li = el("li", "res-path", item.label);
      if (item.scope === "directory") li.appendChild(el("span", "scope-tag", "directory scope, recursive"));
      li.title = item.resource;
      list.appendChild(li);
    }
    box.appendChild(list);
  }
}
function permissionChip(p) {
  const label = el("label", "op-chip op-badge " + p.operation), input = el("input");
  input.type = "checkbox"; input.value = p.id; input.dataset.operation = p.operation;
  input.setAttribute("aria-label", "Grant " + p.operation + " on " + p.label);
  input.addEventListener("change", () => {
    if (review.readOnly) { updateCount(); return; }
    review.selected = ReviewTree.setPermission(review.tree, p.id, input.checked, review.selected); updateCount();
  });
  label.title = p.operation + " — " + p.resource;
  label.appendChild(input); label.appendChild(document.createTextNode(ReviewTree.OPERATION_LABELS[p.operation] || p.operation));
  review.chips.set(p.id, {input, label});
  return label;
}
function treeNode(n, depth) {
  const t = review.tree;
  const wrap = el("div", "tnode " + n.kind); wrap.setAttribute("role", "treeitem");
  const row = el("div", "trow " + n.kind); row.style.setProperty("--depth", depth);
  const hasChildren = n.children.length > 0 || n.scopePermissions.length > 0;
  let toggle = null;
  if (hasChildren) {
    toggle = el("button", "tchev"); toggle.type = "button";
    toggle.setAttribute("aria-label", "Expand or collapse " + (n.path || n.label));
    toggle.addEventListener("click", () => {
      if (review.collapsed.has(n.id)) review.collapsed.delete(n.id); else review.collapsed.add(n.id);
      updateCount();
    });
    row.appendChild(toggle);
  } else row.appendChild(el("span", "tchev-spacer"));
  const box = el("input"); box.type = "checkbox"; box.className = "tbox";
  box.setAttribute("aria-label", "Select every proposed permission under " + (n.path || n.label));
  box.addEventListener("change", () => {
    if (review.readOnly) { updateCount(); return; }
    review.selected = ReviewTree.setNode(t, n.id, box.checked, review.selected, review.visible); updateCount();
  });
  row.appendChild(box);
  const name = n.kind === "dir" ? (n.id === "d:" ? "Files" : n.label + "/") : n.label;
  row.appendChild(el("span", "tlabel" + (n.kind === "group" ? "" : " res-path"), name));
  const ops = el("span", "tops");
  for (const id of n.permissions) ops.appendChild(permissionChip(t.permissions.get(id)));
  row.appendChild(ops);
  const count = el("span", "tcount"); row.appendChild(count);
  wrap.appendChild(row);
  let children = null;
  if (hasChildren) {
    children = el("div", "tchildren"); children.setAttribute("role", "group");
    if (n.scopePermissions.length) {
      const scope = el("div", "trow scope"); scope.style.setProperty("--depth", depth + 1);
      scope.appendChild(el("span", "tchev-spacer")); scope.appendChild(el("span", "tbox-spacer"));
      scope.appendChild(el("span", "tlabel res-path", n.id === "d:" ? "entire branch" : "entire " + n.label + "/"));
      scope.appendChild(el("span", "scope-tag", "directory scope, recursive (explicitly proposed)"));
      const scopeOps = el("span", "tops");
      for (const id of n.scopePermissions) scopeOps.appendChild(permissionChip(t.permissions.get(id)));
      scope.appendChild(scopeOps);
      children.appendChild(scope);
    }
    for (const c of n.children) children.appendChild(treeNode(c, depth + 1));
    wrap.appendChild(children);
  }
  review.rows.set(n.id, {node: wrap, box, count, toggle, children});
  return wrap;
}
function renderReviewTree(permissions, approvedIds) {
  const t = ReviewTree.build(permissions);
  review.tree = t; review.visible = null;
  review.selected = approvedIds ? new Set([...t.permissions.keys()].filter(id => approvedIds.has(id)))
    : new Set(t.permissions.keys());
  review.rows = new Map(); review.chips = new Map();
  // Large proposals open collapsed below the first directory level.
  review.collapsed = new Set(t.total > 60
    ? [...t.nodes.values()].filter(n => n.kind === "dir" && n.id !== "d:" && n.path.includes("/")).map(n => n.id) : []);
  $("rv-filter").value = ""; $("rv-kind").value = "all";
  const host = $("rv-tree"); host.replaceChildren();
  for (const n of t.root.children) host.appendChild(treeNode(n, 0));
}
function applyReviewFilter() {
  const query = $("rv-filter").value.trim(), kind = $("rv-kind").value;
  review.visible = query || kind !== "all" ? ReviewTree.filterIds(review.tree, {query, kind}) : null;
  updateCount();
}
function openReview(s, {readOnly = false} = {}) {
  if (readOnly ? !hasApproval(s) : (!s || s.phase !== "awaiting_review")) return;
  review.readOnly = readOnly;
  $("review-dialog").classList.toggle("readonly", readOnly);
  $("review-title").textContent = readOnly ? "Approved permissions" : "Approve these permissions?";
  for (const id of ["rv-all", "rv-none", "rv-hint", "rv-password-field", "rv-msg", "rv-foot"]) $(id).hidden = readOnly;
  $("rv-readonly-foot").hidden = !readOnly;
  $("rv-authz-facts").hidden = !readOnly;
  $("rv-repo").textContent = s.repository.owner + "/" + s.repository.name;
  $("rv-branch").textContent = s.work_branch;
  $("rv-framework").textContent = frameworkName(s);
  $("rv-model").textContent = modelName(s);
  const frameworkNote = isCapAgent(s)
    ? "CapAgent session: the approved permissions become CapAgent capabilities derived from the provider root (bearer capabilities, verified by recomputing the chain). The approval itself is the same Ed25519 signature as in DeleMAS sessions."
    : "";
  $("rv-framework-note").hidden = !frameworkNote; $("rv-framework-note").textContent = frameworkNote;
  const until = s.proposal.expires_at ? new Date(s.proposal.expires_at) : null;
  $("rv-expiry").textContent = until ? "Can be signed until " + until.toLocaleTimeString("en-GB", {hour: "2-digit", minute: "2-digit"}) + " (" +
    Math.max(0, Math.round((until - Date.now()) / 60000)) + " minutes left); after that, Planning must be repeated." : "";
  const note = s.mode === "scripted" ? (readOnly ? "SIMULATED proposal: no AI model was used."
    : "SIMULATED proposal: no AI model was used. Review every permission carefully.") : "";
  $("rv-simulated").hidden = !note; $("rv-simulated").textContent = note;
  if (readOnly) { $("rv-expiry").textContent = ""; $("rv-profile").hidden = true; renderApprovalFacts(s); }
  else renderProfileReview(s);
  for (const [id, items] of [["rv-assumptions", s.proposal.assumptions], ["rv-uncertainties", s.proposal.uncertainties]]) {
    const list = $(id); list.replaceChildren();
    for (const t of items.length ? items : ["(none)"]) list.appendChild(presented("li", "", t));
  }
  renderReviewTree(s.proposal.permissions, readOnly ? new Set(s.approval.permission_ids) : undefined);
  $("rv-password").value = ""; message("rv-msg", "");
  updateCount();
  $("review-dialog").showModal();
}
/** Facts of the recorded approval. Session status is the console's lifecycle
 * state, not a live check of the signed credential. */
function renderApprovalFacts(s) {
  const dl = $("rv-authz-facts"); dl.replaceChildren();
  const add = (term, value, title) => {
    dl.appendChild(el("dt", "", term));
    const dd = el("dd", "", value); if (title) dd.title = title; dl.appendChild(dd);
  };
  const at = Date.parse(s.approval.at);
  add("Approved", Number.isFinite(at) ? new Date(at).toLocaleString("en-GB") : String(s.approval.at ?? "—"));
  add("Signed permissions", String(s.approval.permission_count ?? s.approval.permission_ids.length));
  const digest = typeof s.approval.proposal_digest === "string" ? s.approval.proposal_digest : "";
  add("Proposal digest", digest ? digest.slice(0, 16) + "…" : "—", digest || undefined);
  add("Session status", (PHASES[s.phase] || s.phase) + " (console record; not a live check of the credential)");
}
/** The test profile the Engineer is about to sign, compared with the last
 * signed one: a new or changed profile is shown prominently. */
function renderProfileReview(s) {
  const box = $("rv-profile"), review = s.profile_review, profile = s.project_profile;
  box.hidden = !review || !profile;
  if (box.hidden) return;
  box.className = "profile-review " + review.status;
  $("rv-profile-title").textContent = {
    first: "First test profile for this repository: check how the tests will run before signing.",
    changed: "Warning: the test profile has CHANGED since you last signed it. Check the differences:",
    unchanged: "Test profile unchanged since the last approval (fingerprint " + s.project_profile_sha256.slice(0, 12) + ")."
  }[review.status] ?? "";
  const changes = $("rv-profile-changes"); changes.replaceChildren();
  for (const c of review.changes ?? []) changes.appendChild(el("li", "", c));
  const phases = $("rv-profile-phases"); phases.replaceChildren();
  for (const p of profile.phases) phases.appendChild(el("li", "", p.name + " — " + p.command));
  phases.appendChild(el("li", "muted", "Image " + profile.image + " · test files in " + tsDescribe(profile.test_sources) +
    (profile.test_sources.version === 2 ? " · test-source profile version 2" : "")));
}
function setAll(value) {
  if (review.readOnly) return;
  review.selected = ReviewTree.setNode(review.tree, "root", value, review.selected, review.visible); updateCount();
}
$("rv-all").addEventListener("click", () => setAll(true));
$("rv-none").addEventListener("click", () => setAll(false));
$("rv-expand").addEventListener("click", () => { review.collapsed.clear(); updateCount(); });
$("rv-collapse").addEventListener("click", () => {
  review.collapsed = new Set([...review.rows.keys()]); updateCount();
});
$("rv-filter").addEventListener("input", () => {
  clearTimeout(review.filterTimer); review.filterTimer = setTimeout(applyReviewFilter, 120);
});
$("rv-kind").addEventListener("change", applyReviewFilter);
$("rv-close").addEventListener("click", () => $("review-dialog").close());
$("rv-done").addEventListener("click", () => $("review-dialog").close());
$("rv-approve").addEventListener("click", async () => {
  if (review.readOnly) return;
  const ids = ReviewTree.selectedIds(review.tree, review.selected);
  const password = $("rv-password").value;
  if (!password) { message("rv-msg", "Enter your password to sign.", "error"); return; }
  $("rv-approve").disabled = true; message("rv-msg", "Signing and activating the operational Root…");
  try {
    await api("POST", "/api/sessions/" + currentSession + "/approve", {password, permission_ids: ids});
    $("review-dialog").close();
  } catch (error) { message("rv-msg", error.message, "error"); $("rv-approve").disabled = false; }
  $("rv-password").value = "";
  await loadSession();
});
$("rv-reject").addEventListener("click", async () => {
  if (review.readOnly) return;
  if (!confirm("Reject the proposal? The preliminary Root is revoked and the session ends.")) return;
  try {
    await api("POST", "/api/sessions/" + currentSession + "/stop", {});
    $("review-dialog").close();
  } catch (error) { message("rv-msg", error.message, "error"); }
  await loadSession();
});

// =====================================================================
// Bootstrap
// =====================================================================
(async () => {
  try {
    const who = await api("GET", "/api/me");
    if (who.username) await showApp(who.username, who.gemini_available, who.models); else showLogin();
  } catch { showLogin(); }
})();
