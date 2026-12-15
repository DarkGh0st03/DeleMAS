#!/usr/bin/env node
// Campaign 2 summary (read-only): per-session rows and per-cell statistics
// from the blocks written by run-p1.sh (or by the P2 runner).
//
//   node deploy/experiment/campaign2/summarize.mjs OUT_DIR
//
// Writes OUT_DIR/c2-sessions.csv, OUT_DIR/c2-cells.csv, OUT_DIR/c2-probes.csv and
// OUT_DIR/c2-summary.md. Every session is checked against its block: the
// mechanism, the recorded variant and membership mode, and the bundle integrity
// status of the exporter; mismatches are listed and the session is excluded.
// Warm-up sessions are excluded. Medians carry the distribution-free 95% CI of
// the median (order statistics of the binomial(n, 1/2)); no value is edited.
import {readFileSync, writeFileSync, readdirSync, existsSync} from "node:fs";
import {join} from "node:path";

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
const sum = a => a.reduce((s, x) => s + x, 0);
const med = a => { const s = [...a].sort((x, y) => x - y); const n = s.length;
  return n ? (n % 2 ? s[(n - 1) / 2] : (s[n / 2 - 1] + s[n / 2]) / 2) : null; };
function ciMedian(a) {
  const s = [...a].sort((x, y) => x - y), n = s.length;
  if (n < 6) return [null, null];
  // smallest k with P(Bin(n,1/2) <= k-1) >= 0.025 -> [s[k-1], s[n-k]]
  let c = 0, p = Math.pow(0.5, n), k = 0;
  for (let j = 0; j <= n; j++) { c += p; if (c > 0.025) { k = j; break; } p = p * (n - j) / (j + 1); }
  return [s[Math.max(0, k - 1)], s[Math.min(n - 1, n - k)]];
}
const stat = o => o && typeof o === "object" ? o : {};
const rows = [], problems = [];
for (const blockName of readdirSync(OUT).filter(d => existsSync(join(OUT, d, "sessions")))) {
  const [set, wid] = [blockName.slice(0, blockName.lastIndexOf("-")), blockName.slice(blockName.lastIndexOf("-") + 1)];
  const wl = workloads.find(w => w.id === wid);
  for (const label of readdirSync(join(OUT, blockName, "sessions"))) {
    const dir = join(OUT, blockName, "sessions", label);
    if (!existsSync(join(dir, "result.json"))) continue;
    const r = JSON.parse(readFileSync(join(dir, "result.json"), "utf8"));
    if (label.startsWith("warmup")) continue;
    const exp = join(OUT, blockName, "export", "sessions", r.id + ".json");
    const bundle = existsSync(exp) ? JSON.parse(readFileSync(exp, "utf8"))
      : existsSync(join(dir, "export.json")) ? JSON.parse(readFileSync(join(dir, "export.json"), "utf8")) : null;
    const want = CONFIG[set]?.[r.mechanism];
    const man = bundle?.manifest ?? {};
    const issues = [];
    if (!want) issues.push("unknown set/mechanism");
    if (man.mechanism?.variant !== want?.variant) issues.push(`variant ${man.mechanism?.variant}`);
    if (r.mechanism === "delemas" && man.optimizations?.membership_verification !== want?.membership)
      issues.push(`membership ${man.optimizations?.membership_verification}`);
    if (!bundle) issues.push("no export bundle");
    if (issues.length) { problems.push({block: blockName, label, id: r.id, issues}); continue; }
    const s = bundle.summary, a = stat(s.authorization), c = stat(s.credentials), d = stat(s.durations?.wall);
    const ev = bundle.timing_events ?? [];
    const capReq = ev.filter(e => e.event === "capagent_verification_timing" && e.kind === "admission").map(e => e.requests);
    const native = ev.filter(e => e.event === "vc_verification_timing" && e.ok !== false);
    rows.push({set, workload: wid, kind: wl?.kind ?? "", config: want.name, mechanism: r.mechanism, label, session: r.id,
      expected: wl?.expected ?? "", outcome: s.outcome?.category ?? "", draft_pr: s.outcome?.workflow?.draft_pr ?? "",
      total_ms: d.total_ms ?? "", planning_ms: d.planning_ms ?? "", execution_ms: d.execution_ms ?? "",
      finalization_ms: d.finalization_ms ?? "",
      decisions: a.decisions ?? "", denied: a.denied ?? "", approved: a.approved_permissions ?? "",
      exercised: a.exercised_permissions_distinct ?? "",
      verification_ms_sum: stat(a.verification_ms).sum ?? "",
      verification_initial_ms_median: stat(a.verification_groups?.batch_initial).median ?? stat(a.verification_groups?.individual).median ?? "",
      verification_individual_ms_median: stat(a.verification_groups?.individual).median ?? "",
      opa_ms_sum: stat(a.opa_ms).sum ?? "",
      presentations: c.presentations_created ?? "", presentation_bytes_sum: stat(c.presentation_bytes).sum ?? "",
      presentation_bytes_median: stat(c.presentation_bytes).median ?? "",
      disclosed_permissions_sum: stat(c.disclosed_permissions).sum ?? "",
      child_credential_bytes_median: stat(c.child_credential_bytes).median ?? "",
      children: c.children_issued ?? "", roots_revoked: c.roots_revoked ?? "",
      capagent_requests: capReq.length ? sum(capReq) : "",
      native_verifications: native.length || "", membership_checks: native.length ? sum(native.map(e => e.membership_checks?.total ?? 0)) : "",
      native_accumulator_us: native.length ? sum(native.map(e => e.crypto?.accumulator_witnesses?.us ?? 0)).toFixed(1) : "",
      tasks: s.tasks?.count ?? "", repair_tasks: s.tasks?.repair_tasks ?? "", runner_runs: s.tasks?.runner_runs ?? "",
      files_changed: s.repository_change?.files_changed ?? "",
      measurement_complete: s.completeness?.complete ?? "",
      probe: JSON.stringify(bundle.session?.w4_probe ?? null).slice(0, 300)});
  }
}
const cols = rows.length ? Object.keys(rows[0]) : [];
const csv = (r, k) => { const v = String(r[k] ?? ""); return /[",\n]/.test(v) ? '"' + v.replace(/"/g, '""') + '"' : v; };
writeFileSync(join(OUT, "c2-sessions.csv"), [cols.join(","), ...rows.map(r => cols.map(k => csv(r, k)).join(","))].join("\n") + "\n");

const METRICS = ["total_ms", "planning_ms", "execution_ms", "verification_ms_sum", "verification_initial_ms_median",
  "opa_ms_sum", "presentation_bytes_sum", "presentation_bytes_median", "child_credential_bytes_median",
  "decisions", "capagent_requests", "membership_checks", "native_accumulator_us"];
const cells = [];
for (const key of [...new Set(rows.map(r => `${r.set}|${r.workload}|${r.config}`))]) {
  const [set, workload, config] = key.split("|");
  const rs = rows.filter(r => r.set === set && r.workload === workload && r.config === config);
  const out = {set, workload, config, n: rs.length,
    completed_draft_pr: rs.filter(r => r.outcome === "completed_draft_pr").length,
    as_expected: rs.filter(r => (r.expected === "negative") === (r.outcome !== "completed_draft_pr")).length};
  for (const m of METRICS) {
    const vals = rs.filter(r => r[m] !== "" && Number.isFinite(Number(r[m]))).map(r => Number(r[m]));
    const [lo, hi] = ciMedian(vals);
    out[m + "_median"] = vals.length ? med(vals) : ""; out[m + "_ci_low"] = lo ?? ""; out[m + "_ci_high"] = hi ?? "";
  }
  cells.push(out);
}
const ccols = cells.length ? Object.keys(cells[0]) : [];
writeFileSync(join(OUT, "c2-cells.csv"), [ccols.join(","), ...cells.map(r => ccols.map(k => csv(r, k)).join(","))].join("\n") + "\n");
// Probe verdicts rest on evidence, not on the console's outcome class, which
// differs between mechanisms for the same security behaviour (finalization
// after a probe revocation; message attribution).
const secretHits = {};
for (const blockName of readdirSync(OUT).filter(d => existsSync(join(OUT, d, "stack.log")))) {
  const lines = readFileSync(join(OUT, blockName, "stack.log"), "utf8").split("\n").filter(l => l.includes('"secret_probe"'));
  secretHits[blockName] = {lines: lines.length,
    nonzero: lines.filter(l => !/"hits":\{"hex_key":0,"vc_credential":0,"jwt":0\}/.test(l)).length};
}
function probeVerdict(r) {
  const s = JSON.parse(readFileSync(join(OUT, `${r.set}-${r.workload}`, "sessions", r.label, "session.json"), "utf8"));
  const err = String(s.error ?? ""), log = (s.log ?? []).map(l => String(l.text ?? l)).join("\n");
  const pr = !!s.pull_request, p = s.w4_probe;
  const stagingRefused = Array.isArray(p?.agent_staging_access) && p.agent_staging_access.every(a => a.refused === true);
  switch (r.workload) {
    case "S1": return {ok: !pr && /VerificationRejectedError/.test(err) && stagingRefused && !!p?.revocation,
      evidence: `revoked=${!!p?.revocation}; staging refused=${stagingRefused}; ${err.slice(err.indexOf("Cause:"), err.indexOf("Cause:") + 140)}`};
    case "S2": return {ok: pr && stagingRefused && !p?.revocation, evidence: `draft_pr=${pr}; staging refused=${stagingRefused}`};
    case "S3": return {ok: !pr && /permission_duplicate/.test(log) && /Root revoked/.test(log), evidence: "owner check permission_duplicate"};
    case "S4": return {ok: !pr && /test_write_outside_test_sources/.test(log) && /Root revoked/.test(log), evidence: "owner check test_write_outside_test_sources"};
    case "S5": return {ok: !pr && s.phase === "failed", evidence: `phase=${s.phase}`};
    case "S6": { const h = secretHits[`${r.set}-${r.workload}`] ?? {lines: 0, nonzero: 0};
      return {ok: pr && h.lines > 0 && h.nonzero === 0, evidence: `secret_probe lines in block=${h.lines}, non-zero=${h.nonzero}`}; }
    default: return {ok: false, evidence: "unknown probe"};
  }
}
const probes = rows.filter(r => r.kind === "security").map(r => { const v = probeVerdict(r);
  return {workload: r.workload, config: r.config, session: r.session, expected: r.expected, outcome_class: r.outcome,
    verdict: v.ok ? "as_expected" : "NOT_AS_EXPECTED", evidence: v.evidence}; });
const pcols = ["workload", "config", "session", "expected", "outcome_class", "verdict", "evidence"];
writeFileSync(join(OUT, "c2-probes.csv"), [pcols.join(","), ...probes.map(r => pcols.map(k => csv(r, k)).join(","))].join("\n") + "\n");
const md = ["# Campaign 2 summary", "", `campaign ${campaign.campaign}, protocol ${campaign.protocol}, set ${campaign.set}, commit ${campaign.commit}`, "",
  `sessions analysed: ${rows.length}; excluded for configuration or export problems: ${problems.length}`, "",
  "| set | workload | configuration | n | completed with Draft PR | as expected | total ms median [CI] | verification ms (sum) median | presentation bytes (sum) median |",
  "|---|---|---|---|---|---|---|---|---|",
  ...cells.map(c => `| ${c.set} | ${c.workload} | ${c.config} | ${c.n} | ${c.completed_draft_pr} | ${c.as_expected} | ${c.total_ms_median} [${c.total_ms_ci_low}–${c.total_ms_ci_high}] | ${c.verification_ms_sum_median} | ${c.presentation_bytes_sum_median} |`),
  "", "## Security probes", "", "| probe | configuration | verdict | console outcome class | evidence |", "|---|---|---|---|---|",
  ...probes.map(p => `| ${p.workload} | ${p.config} | ${p.verdict} | ${p.outcome_class} | ${p.evidence.replace(/\|/g, "/")} |`),
  "", "## Excluded sessions", "", ...(problems.length ? problems.map(p => `- ${p.block} ${p.label} ${p.id}: ${p.issues.join("; ")}`) : ["none"])];
writeFileSync(join(OUT, "c2-summary.md"), md.join("\n") + "\n");
console.log(JSON.stringify({sessions: rows.length, excluded: problems.length, cells: cells.length, probes: probes.length,
  probes_not_as_expected: probes.filter(p => p.verdict !== "as_expected").length}));
