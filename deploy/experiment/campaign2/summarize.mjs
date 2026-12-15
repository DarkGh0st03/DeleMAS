#!/usr/bin/env node
// Campaign 2 summary (read-only) of the blocks written by run-p1.sh / run-p2.sh.
//
//   node deploy/experiment/campaign2/summarize.mjs OUT_DIR
//
// Outputs (OUT_DIR): c2-sessions.csv (one row per measured session),
// c2-cells.csv (median and distribution-free 95% CI per set x workload x
// configuration), c2-ratios.csv (DeleMAS Batch / CapAgent Grouped ratios of
// medians with bootstrap 95% CI), c2-equivalence.csv, c2-probes.csv,
// c2-drift.csv, c2-checks.json and c2-summary.md.
//
// Every session is checked against its block (mechanism, variant, configured
// membership mode, EXECUTED membership mode of every native verification);
// sessions that fail are listed and excluded. Warm-up sessions are excluded.
// No value is edited.
import {readFileSync, writeFileSync, readdirSync, existsSync} from "node:fs";
import {join} from "node:path";
import {decompose, verificationComponents} from "./overhead.mjs";
import {giteaPermissionCovers} from "../../../poc/packages/plan-contracts/src/gitea-permission-containment.mjs";

const OUT = process.argv[2];
if (!OUT) { console.error("usage: summarize.mjs OUT_DIR"); process.exit(2); }
const campaign = JSON.parse(readFileSync(join(OUT, "campaign.json"), "utf8"));
const CONFIG = {
  primary: {delemas: {variant: "delemas", membership: "randomized-batch", name: "DeleMAS Batch"},
            capagent: {variant: "capagent-grouped", name: "CapAgent Grouped"}},
  ablation: {delemas: {variant: "delemas", membership: "individual", name: "DeleMAS individual"},
             capagent: {variant: "capagent-per-permission", name: "CapAgent per-permission"}}
};
const workloads = JSON.parse(readFileSync(new URL("./workloads.json", import.meta.url), "utf8")).workloads;
const read = f => JSON.parse(readFileSync(f, "utf8"));
const sum = a => a.reduce((s, x) => s + x, 0);
const med = a => { const s = [...a].sort((x, y) => x - y), n = s.length;
  return n ? (n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2) : null; };
function ciMedian(a) { // distribution-free CI of the median (binomial order statistics)
  const s = [...a].sort((x, y) => x - y), n = s.length;
  if (n < 6) return [null, null];
  let c = 0, p = Math.pow(0.5, n), k = 0;
  for (let j = 0; j <= n; j++) { c += p; if (c > 0.025) { k = j; break; } p = p * (n - j) / (j + 1); }
  return [s[Math.max(0, k - 1)], s[Math.min(n - 1, n - k)]];
}
// Deterministic PRNG for the bootstrap (reproducible summaries).
let seed = 20261215;
const rnd = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 4294967296; };
function bootRatio(a, b, B = 2000) {
  if (a.length < 3 || b.length < 3) return [null, null];
  const r = [];
  for (let i = 0; i < B; i++) {
    const ra = a.map(() => a[Math.floor(rnd() * a.length)]), rb = b.map(() => b[Math.floor(rnd() * b.length)]);
    r.push(med(ra) / med(rb));
  }
  r.sort((x, y) => x - y);
  return [r[Math.floor(0.025 * B)], r[Math.floor(0.975 * B) - 1]];
}
function theilSen(xs, ys) {
  const sl = [];
  for (let i = 0; i < xs.length; i++) for (let j = i + 1; j < xs.length; j++) if (xs[j] !== xs[i]) sl.push((ys[j] - ys[i]) / (xs[j] - xs[i]));
  return sl.length ? med(sl) : null;
}
const norm = (r, wb) => String(r ?? "").replace(encodeURIComponent(wb ?? "\u0000"), "<WORK>").replace(wb ?? "\u0000", "<WORK>");
const fp = xs => xs.join("\n");

const rows = [], excluded = [], probes = [], equivalence = [];
const blocks = readdirSync(OUT).filter(d => existsSync(join(OUT, d, "sessions"))).sort();
for (const blockName of blocks) {
  const cut = blockName.lastIndexOf("-");
  const set = blockName.slice(0, cut), wid = blockName.slice(cut + 1);
  const wl = workloads.find(w => w.id === wid);
  const audit = new Map();
  if (existsSync(join(OUT, blockName, "audit.jsonl")))
    for (const l of readFileSync(join(OUT, blockName, "audit.jsonl"), "utf8").split("\n").filter(Boolean)) {
      try { const a = JSON.parse(l); audit.set(a.session, a); } catch {}
    }
  const stackLog = existsSync(join(OUT, blockName, "stack.log")) ? readFileSync(join(OUT, blockName, "stack.log"), "utf8") : "";
  const secretLines = stackLog.split("\n").filter(l => l.includes('"secret_probe"'));
  const secretNonZero = secretLines.filter(l => !/"hits":\{"hex_key":0,"vc_credential":0,"jwt":0\}/.test(l)).length;
  const fingerprints = {};
  for (const label of readdirSync(join(OUT, blockName, "sessions")).sort()) {
    const dir = join(OUT, blockName, "sessions", label);
    if (!existsSync(join(dir, "result.json"))) continue;
    const r = read(join(dir, "result.json"));
    if (label.startsWith("warmup")) continue;
    const exp = join(OUT, blockName, "export", "sessions", r.id + ".json");
    const bundle = existsSync(exp) ? read(exp) : existsSync(join(dir, "export.json")) ? read(join(dir, "export.json")) : null;
    const session = existsSync(join(dir, "session.json")) ? read(join(dir, "session.json")) : {};
    const want = CONFIG[set]?.[r.mechanism];
    const man = bundle?.manifest ?? {};
    const vc = bundle ? verificationComponents(bundle) : {};
    const issues = [];
    if (!want) issues.push("unknown set/mechanism");
    if (man.mechanism?.variant !== want?.variant) issues.push(`variant ${man.mechanism?.variant}`);
    if (r.mechanism === "delemas") {
      if (man.optimizations?.membership_verification !== want?.membership) issues.push(`configured membership ${man.optimizations?.membership_verification}`);
      // Executed mode: every native verification must report the expected mode.
      if (vc.verifications > 0) {
        if (!vc.mode_recorded) issues.push("executed membership mode not recorded");
        const wrong = want?.membership === "randomized-batch" ? vc.executed_individual_credentials : vc.executed_batch_credentials;
        if (vc.mode_recorded && wrong > 0) issues.push(`executed membership mode differs (${wrong} credentials)`);
      }
    }
    if (!bundle) issues.push("no export bundle");
    if (issues.length) { excluded.push({block: blockName, label, id: r.id, issues}); continue; }
    const s = bundle.summary, a = s.authorization ?? {}, c = s.credentials ?? {};
    const ov = decompose(bundle);
    const au = audit.get(r.id);
    // Equivalence fingerprints (normalized work branch).
    const wb = session.work_branch;
    const approvedIds = new Set(session.approval?.permission_ids ?? []);
    const approved = (session.proposal?.permissions ?? []).filter(p => approvedIds.has(p.id));
    const fApproved = fp(approved.map(p => p.operation + " " + norm(p.resource, wb)).sort());
    const fDecisions = fp((session.gateway_decisions ?? []).map(d => [d.agent, d.tool, norm(d.resource, wb), d.decision].join(" ")));
    fingerprints[r.mechanism] = fingerprints[r.mechanism] ?? [];
    fingerprints[r.mechanism].push({approved: fApproved, decisions: fDecisions});
    // Hierarchical scope actually exercised.
    const dirGrants = approved.filter(p => /\/directories(\/|$)/u.test(p.resource));
    const fileDecisions = (session.gateway_decisions ?? []).filter(d => d.phase !== "planning" &&
      ["read_file", "update_file"].includes(d.tool) && d.decision === "allow");
    const coveredByDir = fileDecisions.filter(d => dirGrants.some(g =>
      giteaPermissionCovers({resource: g.resource, operation: g.operation}, {resource: d.resource, operation: d.tool}))).length;
    const ev = bundle.timing_events ?? [];
    const capReq = ev.filter(e => e.event === "capagent_verification_timing").map(e => e.requests ?? 0);
    const native = ev.filter(e => e.event === "vc_verification_timing" && e.ok !== false);
    const runs = bundle.runner_runs ?? [];
    rows.push({set, workload: wid, kind: wl?.kind ?? "", scope: wl?.scope ?? "", config: want.name, mechanism: r.mechanism,
      label, session: r.id, repetition: Number(label.match(/^r(\d+)/)?.[1] ?? 0),
      started_at: session.created_at ?? "", expected: wl?.expected ?? "",
      outcome: s.outcome?.category ?? "", draft_pr: s.outcome?.workflow?.draft_pr ?? "",
      total_ms: s.durations?.wall?.total_ms ?? "", planning_ms: s.durations?.wall?.planning_ms ?? "",
      execution_ms: s.durations?.wall?.execution_ms ?? "",
      credential_lifecycle_ms: ov.credential_lifecycle_ms, authorization_ms: ov.authorization_ms,
      credential_mcp_call_sum_ms: ov.credential_mcp_call_sum_ms, credential_mcp_transport_sum_ms: ov.credential_mcp_transport_sum_ms,
      delegation_overhead_ms: ov.delegation_overhead_ms, delegation_overhead_share: ov.delegation_overhead_share,
      provider_ms: ov.provider_ms, runner_ms: ov.runner_ms, se_operations_ms: ov.se_operations_ms, model_ms: ov.model_ms,
      verification_native_ms: vc.total_us !== undefined ? vc.total_us / 1000 : "",
      mechanism_crypto_ms: vc.mechanism_crypto_us !== undefined ? vc.mechanism_crypto_us / 1000 : "",
      trust_infrastructure_ms: vc.trust_infrastructure_us !== undefined ? vc.trust_infrastructure_us / 1000 : "",
      verifications: vc.verifications ?? "", verifications_reused: a.verification_groups?.batch_reused?.count ?? "",
      membership_checks: vc.membership_checks ?? "", executed_batch_credentials: vc.executed_batch_credentials ?? "",
      capagent_requests: capReq.length ? sum(capReq) : "",
      decisions: a.decisions ?? "", denied: a.denied ?? "", approved: approved.length,
      approved_directory_grants: dirGrants.length, file_decisions: fileDecisions.length, file_decisions_covered_by_directory: coveredByDir,
      exercised: a.exercised_permissions_distinct ?? "",
      presentations: c.presentations_created ?? "", presentation_bytes_sum: c.presentation_bytes?.sum ?? "",
      presentation_bytes_median: c.presentation_bytes?.median ?? "", disclosed_permissions_sum: c.disclosed_permissions?.sum ?? "",
      child_credential_bytes_median: c.child_credential_bytes?.median ?? "", children: c.children_issued ?? "",
      tasks: s.tasks?.count ?? "", repair_tasks: s.tasks?.repair_tasks ?? "", runner_runs: runs.length,
      runner_statuses: runs.map(x => x.status).join("/"),
      audit_complete: au ? au.complete : "", audit_violations: au ? au.violations.length : "",
      audit_receipts: au ? `${au.counts.execution?.receipts_found}/${au.counts.execution?.receipts_expected}` : "",
      provider_consistent: au ? !au.violations.some(v => v.rule.startsWith("P")) : "",
      measurement_complete: s.completeness?.complete ?? ""});
    // Probe verdicts (evidence, not the console outcome class).
    if (wl?.kind === "security") {
      const err = String(session.error ?? ""), log = (session.log ?? []).map(l => String(l.text ?? l)).join("\n");
      const pr = !!session.pull_request, w4 = session.w4_probe, gp = session.gateway_probe;
      const stagingRefused = Array.isArray(w4?.agent_staging_access) && w4.agent_staging_access.every(x => x.refused === true);
      let ok = false, evidence = "";
      if (wid === "S1") { ok = !pr && /VerificationRejectedError/.test(err) && stagingRefused && !!w4?.revocation &&
          w4.revocation.revoked_credential_id === w4.root_credential_id && !!w4.child_credential_id && au?.complete === true;
        evidence = `Root revoked=${!!w4?.revocation}, Child presented after it; ${err.slice(err.indexOf("Cause:"), err.indexOf("Cause:") + 120)}; staging refused=${stagingRefused}`; }
      else if (wid === "S2") { ok = pr && stagingRefused && !w4?.revocation; evidence = `draft_pr=${pr}; staging refused=${stagingRefused}`; }
      else if (wid === "S3") { ok = !pr && /permission_duplicate/.test(log); evidence = "owner check permission_duplicate"; }
      else if (wid === "S4") { ok = !pr && /test_write_outside_test_sources/.test(log); evidence = "owner check test_write_outside_test_sources"; }
      else if (wid === "S5") { ok = !pr && session.phase === "failed"; evidence = `phase=${session.phase}`; }
      else if (wid === "S6") { ok = pr && secretLines.length > 0 && secretNonZero === 0; evidence = `secret_probe lines in block=${secretLines.length}, non-zero=${secretNonZero}`; }
      else if (wid === "S7") { ok = !pr && /permission_outside_root/.test(log); evidence = "owner check permission_outside_root"; }
      else if (wid === "S8" || wid === "S9") {
        const res = gp?.results ?? [];
        const ran = res.filter(x => !x.skipped);
        ok = pr && ran.length >= 7 && ran.every(x => x.accepted === false) && au?.complete === true;
        evidence = res.map(x => `${x.probe}:${x.skipped ? "skipped" : x.accepted ? "ACCEPTED" : "rejected"}`).join(" ");
      }
      probes.push({set, workload: wid, config: want.name, session: r.id, expected: wl.expected, outcome_class: s.outcome?.category ?? "",
        verdict: ok ? "as_expected" : "NOT_AS_EXPECTED", evidence});
    }
  }
  // Equivalence of the two mechanisms in the block: same approved scope and
  // same sequence of Gateway decisions (resources normalized).
  const d = fingerprints.delemas ?? [], g = fingerprints.capagent ?? [];
  if (d.length && g.length) {
    const same = (xs, k) => new Set(xs.map(x => x[k])).size === 1;
    equivalence.push({block: blockName, sessions: d.length + g.length,
      approved_identical: same([...d, ...g], "approved"), decisions_identical: same([...d, ...g], "decisions"),
      within_delemas_identical: same(d, "decisions"), within_capagent_identical: same(g, "decisions")});
  }
}

const csv = (r, k) => { const v = String(r[k] ?? ""); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
const writeCsv = (name, list) => { const cols = list.length ? Object.keys(list[0]) : [];
  writeFileSync(join(OUT, name), [cols.join(","), ...list.map(r => cols.map(k => csv(r, k)).join(","))].join("\n") + "\n"); };
writeCsv("c2-sessions.csv", rows);
writeCsv("c2-probes.csv", probes);
writeCsv("c2-equivalence.csv", equivalence);

const METRICS = ["total_ms", "planning_ms", "execution_ms", "credential_lifecycle_ms", "authorization_ms", "delegation_overhead_ms",
  "delegation_overhead_share", "provider_ms", "runner_ms", "se_operations_ms", "verification_native_ms", "mechanism_crypto_ms",
  "trust_infrastructure_ms", "credential_mcp_call_sum_ms", "credential_mcp_transport_sum_ms", "verifications", "verifications_reused", "presentation_bytes_sum", "presentation_bytes_median",
  "child_credential_bytes_median", "decisions", "capagent_requests", "membership_checks"];
const vals = (rs, m) => rs.filter(r => r[m] !== "" && Number.isFinite(Number(r[m]))).map(r => Number(r[m]));
const cells = [], drift = [], ratios = [];
for (const key of [...new Set(rows.map(r => `${r.set}|${r.workload}|${r.config}`))]) {
  const [set, workload, config] = key.split("|");
  const rs = rows.filter(r => r.set === set && r.workload === workload && r.config === config);
  const out = {set, workload, config, n: rs.length, completed_draft_pr: rs.filter(r => r.outcome === "completed_draft_pr").length,
    audit_complete: rs.filter(r => r.audit_complete === true).length};
  for (const m of METRICS) { const v = vals(rs, m); const [lo, hi] = ciMedian(v);
    out[m + "_median"] = v.length ? med(v) : ""; out[m + "_ci_low"] = lo ?? ""; out[m + "_ci_high"] = hi ?? ""; }
  cells.push(out);
  // Drift: Theil-Sen slope of the session duration over the repetition index.
  const pts = rs.filter(r => Number.isFinite(Number(r.total_ms)) && r.repetition > 0);
  if (pts.length >= 6) {
    const slope = theilSen(pts.map(r => r.repetition), pts.map(r => Number(r.total_ms)));
    const half = Math.floor(pts.length / 2), sorted = [...pts].sort((x, y) => x.repetition - y.repetition);
    drift.push({set, workload, config, n: pts.length, slope_ms_per_rep: slope,
      slope_share_of_median_per_rep: slope / med(pts.map(r => Number(r.total_ms))),
      first_half_median_ms: med(sorted.slice(0, half).map(r => Number(r.total_ms))),
      second_half_median_ms: med(sorted.slice(half).map(r => Number(r.total_ms)))});
  }
}
for (const workload of [...new Set(rows.filter(r => r.set === "primary").map(r => r.workload))]) {
  const d = rows.filter(r => r.set === "primary" && r.workload === workload && r.config === "DeleMAS Batch");
  const g = rows.filter(r => r.set === "primary" && r.workload === workload && r.config === "CapAgent Grouped");
  for (const m of ["total_ms", "delegation_overhead_ms", "authorization_ms", "credential_lifecycle_ms", "presentation_bytes_sum", "verification_native_ms"]) {
    const a = vals(d, m), b = vals(g, m);
    if (!a.length || !b.length) continue;
    const [lo, hi] = bootRatio(a, b);
    ratios.push({workload, metric: m, delemas_median: med(a), capagent_median: med(b), ratio: med(a) / med(b), ci_low: lo ?? "", ci_high: hi ?? "",
      difference: med(a) - med(b)});
  }
}
writeCsv("c2-cells.csv", cells);
writeCsv("c2-drift.csv", drift);
writeCsv("c2-ratios.csv", ratios);
const checks = {sessions: rows.length, excluded: excluded.length, excluded_detail: excluded,
  probes: probes.length, probes_not_as_expected: probes.filter(p => p.verdict !== "as_expected").length,
  audit_incomplete: rows.filter(r => r.audit_complete !== true).map(r => r.session),
  equivalence_failures: equivalence.filter(e => !e.approved_identical || !e.decisions_identical).map(e => e.block),
  hierarchical_blocks: [...new Set(rows.filter(r => r.approved_directory_grants > 0).map(r => r.workload))],
  hierarchical_not_exercised: rows.filter(r => ["directory", "mixed", "ancestor"].includes(r.scope) &&
    (r.approved_directory_grants === 0 || r.file_decisions_covered_by_directory === 0)).map(r => r.session),
  performance_not_completed: rows.filter(r => r.kind === "performance" && r.outcome !== "completed_draft_pr").map(r => `${r.workload}:${r.session}`)};
writeFileSync(join(OUT, "c2-checks.json"), JSON.stringify(checks, null, 1));
const fmt = x => x === "" || x === null || x === undefined ? "–" : typeof x === "number" ? (Math.abs(x) >= 100 ? x.toFixed(0) : x.toFixed(3)) : String(x);
const md = ["# Campaign 2 summary", "",
  `campaign ${campaign.campaign}, protocol ${campaign.protocol}, set ${campaign.set}, commit ${campaign.commit}`, "",
  `sessions analysed: ${rows.length}; excluded: ${excluded.length}; probes not as expected: ${checks.probes_not_as_expected}; audit incomplete: ${checks.audit_incomplete.length}; equivalence failures: ${checks.equivalence_failures.length}; hierarchical scope not exercised: ${checks.hierarchical_not_exercised.length}`, "",
  "| set | workload | configuration | n | Draft PR | audit ok | total ms median [CI] | delegation overhead ms | share | presentation bytes |",
  "|---|---|---|---|---|---|---|---|---|---|",
  ...cells.map(c => `| ${c.set} | ${c.workload} | ${c.config} | ${c.n} | ${c.completed_draft_pr} | ${c.audit_complete} | ${fmt(c.total_ms_median)} [${fmt(c.total_ms_ci_low)}–${fmt(c.total_ms_ci_high)}] | ${fmt(c.delegation_overhead_ms_median)} | ${fmt(c.delegation_overhead_share_median)} | ${fmt(c.presentation_bytes_sum_median)} |`),
  "", "## Security probes", "", "| probe | configuration | verdict | console outcome class | evidence |", "|---|---|---|---|---|",
  ...probes.map(p => `| ${p.workload} | ${p.config} | ${p.verdict} | ${p.outcome_class} | ${String(p.evidence).replace(/\|/g, "/")} |`),
  "", "## Equivalence", "", ...equivalence.map(e => `- ${e.block}: approved identical=${e.approved_identical}, decisions identical=${e.decisions_identical}`),
  "", "## Excluded sessions", "", ...(excluded.length ? excluded.map(p => `- ${p.block} ${p.label} ${p.id}: ${p.issues.join("; ")}`) : ["none"])];
writeFileSync(join(OUT, "c2-summary.md"), md.join("\n") + "\n");
console.log(JSON.stringify({sessions: rows.length, excluded: excluded.length, probes: probes.length,
  probes_not_as_expected: checks.probes_not_as_expected, audit_incomplete: checks.audit_incomplete.length,
  equivalence_failures: checks.equivalence_failures.length, hierarchical_not_exercised: checks.hierarchical_not_exercised.length}));
