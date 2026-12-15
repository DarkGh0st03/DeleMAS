// Campaign 2: audit completeness and provider consistency (runs INSIDE the
// app container, which owns the audit trails; prints counts only, never
// audit content, receipts, keys or tokens).
//
//   docker compose exec -T app node --input-type=module - SESSION_ID... < deploy/experiment/campaign2/audit-check.mjs
//
// For every session, over the Planning and Execution audit trails
// (/state/sessions/<id>/{planning-audit,execution/audit}/gateway-audit.jsonl):
//   A1 seq strictly increasing in each trail;
//   A2 every allowed and executed decision has an earlier authorization_granted
//      for the same request (authorization recorded before the effect);
//   A3 every effect has its receipt (read, update, create, write-set item,
//      Runner PASS/FAIL; branch and pull request have none by design);
//   A4 every denied decision has no provider call and no receipt;
//   A5 every prepared request ends executed, rejected or unconsumed (counted);
//   A6 executed events equal the decisions projected in session.json;
//   P1 provider consistency against Gitea: every recorded commit, blob and
//      pull request exists, and the work branch carries exactly one commit
//      per executed write publication.
import {readFileSync, existsSync} from "node:fs";
import {createHash} from "node:crypto";

const ids = process.argv.slice(2).filter(a => /^s-[0-9a-f]{12}$/u.test(a));
const env = file => Object.fromEntries(readFileSync(file, "utf8").split("\n").filter(l => l.includes("="))
  .map(l => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));
const gitea = existsSync("/config/gitea.env") ? env("/config/gitea.env") : {};
const GITEA = process.env.GITEA_URL ?? "http://gitea:3000";
const token = gitea.GITEA_RUNNER_TOKEN ?? gitea.GITEA_GATEWAY_TOKEN;
async function giteaGet(path) {
  if (!token) return {status: 0};
  const r = await fetch(GITEA + "/api/v1" + path, {headers: {authorization: "token " + token}});
  return {status: r.status, json: r.ok ? await r.json().catch(() => null) : null};
}
const RECEIPTS = [["giteaReceipts", ".json"], ["giteaReceipts", ".mutation.json"], ["createReceipts", ".create.json"],
  ["writeSetReceipts", ".write-set-file.json"], ["runnerPassReceipts", ".runner.json"], ["runnerFailureReceipts", ".runner-fail.json"]];

for (const id of ids) {
  const base = `/state/sessions/${id}`;
  const out = {session: id, violations: [], counts: {}};
  const v = (rule, detail) => out.violations.push({rule, detail});
  let session = {};
  try { session = JSON.parse(readFileSync(`${base}/session.json`, "utf8")); } catch { v("A0", "no session.json"); }
  const receiptFor = requestId => {
    const h = createHash("sha256").update(id + "\n" + requestId).digest("hex");
    return RECEIPTS.filter(([dir, suf]) => existsSync(`${base}/execution/${dir}/${h}${suf}`)).map(([dir, suf]) => dir + suf);
  };
  const trails = [["planning", `${base}/planning-audit/gateway-audit.jsonl`], ["execution", `${base}/execution/audit/gateway-audit.jsonl`]];
  let executedTotal = 0;
  const commits = new Set(), blobs = new Set(), prs = new Set();
  let writePublications = 0;
  for (const [phase, file] of trails) {
    if (!existsSync(file)) { out.counts[phase] = null; continue; }
    const ev = readFileSync(file, "utf8").trim().split("\n").filter(Boolean).map(l => JSON.parse(l));
    const c = {events: ev.length, prepared: 0, granted: 0, executed: 0, allowed_executed: 0, allowed_staged: 0,
      denied: 0, rejected: 0, receipts_expected: 0, receipts_found: 0, unconsumed_prepared: 0};
    for (let i = 1; i < ev.length; i++) if (!(ev[i].seq > ev[i - 1].seq)) v("A1", `${phase} seq not increasing at ${i}`);
    const grantedAt = new Map(), endOf = new Map();
    // Write sets published by a final executed item (staged items of an
    // unpublished set must have no receipt: nothing was written).
    const published = new Set(ev.filter(e => e.event === "authorization_executed" && e.decision === "allow" &&
      e.execution_outcome === "executed" && e.write_batch_id).map(e => e.write_batch_id));
    c.staged_unpublished = 0;
    for (const e of ev) {
      if (e.event === "authorization_prepared") c.prepared++;
      if (e.event === "authorization_granted") { c.granted++; grantedAt.set(e.request_id, e.seq); }
      if (e.event === "authorization_rejected") { c.rejected++; if (e.request_id) endOf.set(e.request_id, "rejected"); }
      // A composite Planning read is projected as ONE decision in session.json.
      if (e.event === "composite_read_executed") { endOf.set(e.request_id, "composite"); c.composite = (c.composite ?? 0) + 1; }
      if (e.event !== "authorization_executed") continue;
      c.executed++; endOf.set(e.request_id, "executed");
      if (e.decision === "allow" && e.execution_outcome === "executed") {
        c.allowed_executed++;
        if (!(grantedAt.get(e.request_id) < e.seq)) v("A2", `${phase} ${e.tool} executed without earlier grant`);
        if (e.provider_commit_sha) commits.add(e.provider_commit_sha);
        if (e.provider_blob_sha) blobs.add(e.provider_blob_sha);
        if (e.provider_pull_request_number) prs.add(e.provider_pull_request_number);
        if (["update_file", "create_file"].includes(e.tool)) writePublications++;
        if (phase === "execution" && ["read_file", "update_file", "create_file", "run_tests"].includes(e.tool)) {
          c.receipts_expected++;
          if (receiptFor(e.request_id).length) c.receipts_found++; else v("A3", `${phase} ${e.tool} without receipt`);
        }
      } else if (e.decision === "allow") {
        c.allowed_staged++;
        // Write-set items staged before publication: one receipt per item.
        if (phase === "execution" && e.write_batch_id && published.has(e.write_batch_id)) {
          c.receipts_expected++;
          if (receiptFor(e.request_id).length) c.receipts_found++; else v("A3", `${phase} published write-set item without receipt`);
        } else if (phase === "execution" && e.write_batch_id) {
          c.staged_unpublished++;
          if (receiptFor(e.request_id).length) v("A4", `${phase} unpublished write-set item with receipt`);
        }
      } else {
        c.denied++;
        if (e.provider_result && e.provider_result !== "not_called") v("A4", `${phase} deny with provider_result ${e.provider_result}`);
        if (phase === "execution" && receiptFor(e.request_id).length) v("A4", `${phase} deny with receipt`);
      }
    }
    for (const e of ev) if (e.event === "authorization_prepared" && !endOf.has(e.request_id)) c.unconsumed_prepared++;
    executedTotal += c.executed + (c.composite ?? 0);
    out.counts[phase] = c;
  }
  const projected = (session.gateway_decisions ?? []).length;
  out.counts.projected_decisions = projected;
  if (projected !== executedTotal) v("A6", `executed ${executedTotal} != projected ${projected}`);
  // Provider consistency (Gitea).
  const repo = session.repository ? `${session.repository.owner}/${session.repository.name}` : undefined;
  const p = {commits: commits.size, commits_found: 0, blobs: blobs.size, blobs_found: 0, prs: prs.size, prs_found: 0,
    branch_commits: null, write_publications: writePublications};
  if (repo && token) {
    for (const sha of commits) if ((await giteaGet(`/repos/${repo}/git/commits/${sha}`)).status === 200) p.commits_found++;
    for (const sha of blobs) if ((await giteaGet(`/repos/${repo}/git/blobs/${sha}`)).status === 200) p.blobs_found++;
    for (const n of prs) {
      const r = await giteaGet(`/repos/${repo}/pulls/${n}`);
      if (r.status === 200 && r.json?.head?.ref === session.work_branch) p.prs_found++;
    }
    if (session.base_sha && session.work_branch) {
      const r = await giteaGet(`/repos/${repo}/compare/${session.base_sha}...${encodeURIComponent(session.work_branch)}`);
      p.branch_commits = r.status === 200 ? (r.json?.total_commits ?? r.json?.commits?.length ?? null) : null;
    }
    if (p.commits_found !== p.commits) v("P1", "recorded commit missing in Gitea");
    if (p.blobs_found !== p.blobs) v("P1", "recorded blob missing in Gitea");
    if (p.prs_found !== p.prs) v("P1", "recorded pull request missing or on another branch");
    if (p.branch_commits !== null && p.branch_commits !== writePublications) v("P1", `branch commits ${p.branch_commits} != write publications ${writePublications}`);
  } else v("P0", "provider check skipped (no repository or token)");
  out.counts.provider = p;
  out.complete = out.violations.length === 0;
  console.log(JSON.stringify(out));
}
