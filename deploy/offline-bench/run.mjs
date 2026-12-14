#!/usr/bin/env node
/**
 * Unified entry point of the controlled offline campaign (L0, L1, in-process
 * L2 verifier). No model provider, network service or credential is used.
 *
 *   node --experimental-strip-types --disable-warning=ExperimentalWarning \
 *     deploy/offline-bench/run.mjs --campaigns E1,E2|all --out DIR
 *     [--reps 100] [--warmup 10] [--rounds 4] [--seed 20261215]
 *     [--configurations delemas,capagent-per-permission,capagent-grouped]
 *     [--label final|smoke|validation] [--smoke] [--rust-bin PATH] [--capagent-node PATH]
 *
 * --smoke sets reps 3, warmup 1, rounds 1 and label "smoke": the outputs are
 * validation data, never results. Rounds interleave the mechanisms (round r
 * runs DeleMAS first when r is even, CapAgent first otherwise) and shuffle the
 * point order with the recorded seed, to spread drift of the machine over all
 * configurations. E10 (deployed trust layer) is run separately with
 * deploy/offline-bench/run-infrastructure.sh.
 *
 * Output DIR/: manifest.json, spec.json, raw/ (per round, as written by the
 * two runners), samples/, observations.csv (long form, normalized),
 * unsupported.csv. Then: aggregate.mjs DIR, plot.py DIR.
 */
import {execFileSync, spawnSync} from "node:child_process";
import {existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync, renameSync} from "node:fs";
import {dirname, join, resolve} from "node:path";
import {fileURLToPath} from "node:url";
import os from "node:os";
import {createHash} from "node:crypto";
import {CAMPAIGNS, CONFIGURATIONS, SMOKE, DEFAULT} from "./campaigns.mjs";
import {buildWorkload, checkWorkload} from "./workload.mjs";
import {runCapAgent} from "./capagent-driver.mjs";
import {delemasEvidence, delemasCredential, capagentEvidence, capagentCredential} from "./bytes.mjs";
import {groupPermissions} from "../../poc/packages/capagent-mechanism/src/encoding.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = resolve(HERE, "../..");
const args = process.argv.slice(2);
const opt = (k, d) => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : d; };
const flag = k => args.includes(k);

const smoke = flag("--smoke");
const out = resolve(opt("--out", "") || "");
if (!opt("--out")) { console.error("usage: run.mjs --campaigns E1,E2|all --out DIR [options]"); process.exit(2); }
const campaigns = (opt("--campaigns", "all") === "all" ? Object.keys(CAMPAIGNS).filter(c => c !== "E10") : opt("--campaigns").split(","));
for (const c of campaigns) if (!CAMPAIGNS[c]) { console.error("unknown campaign " + c); process.exit(2); }
const reps = Number(opt("--reps", smoke ? SMOKE.reps : DEFAULT.reps));
const warmup = Number(opt("--warmup", smoke ? SMOKE.warmup : DEFAULT.warmup));
const rounds = Number(opt("--rounds", smoke ? 1 : 4));
const seed = Number(opt("--seed", 20261215));
const label = opt("--label", smoke ? "smoke" : "final");
const configurations = opt("--configurations", CONFIGURATIONS.join(",")).split(",");
for (const c of configurations) if (!CONFIGURATIONS.includes(c)) { console.error("unknown configuration " + c); process.exit(2); }
if (!(reps >= 1 && warmup >= 0 && rounds >= 1 && reps % rounds === 0)) { console.error("reps must be a positive multiple of rounds"); process.exit(2); }
const rustBin = opt("--rust-bin", join(process.env.CARGO_TARGET_DIR ?? join(REPO, "target"), "release/examples/offline_campaign"));
const capagentNode = opt("--capagent-node", join(REPO, "poc/packages/capagent-mechanism/native/capagent.node"));
if (existsSync(join(out, "observations.csv"))) { console.error("output directory already holds a campaign; choose a new --out"); process.exit(2); }
mkdirSync(join(out, "raw"), {recursive: true});

/* ---------------------------------------------------------------- points */
const points = [];
for (const c of campaigns) for (const p of CAMPAIGNS[c].points()) {
  const workload = buildWorkload(p.params);
  checkWorkload(workload);
  points.push({...p, workload, reps: reps / rounds, warmup,
    nativeChain: ["E3", "E5", "E9", "E11"].includes(c),
    configurations: p.configurations ?? configurations});
}

/* ----------------------------------------------------------- environment */
const sh = (cmd, a) => { try { return execFileSync(cmd, a, {encoding: "utf8", stdio: ["ignore", "pipe", "ignore"]}).trim(); } catch { return null; } };
const procVersion = existsSync("/proc/version") ? readFileSync("/proc/version", "utf8").trim() : null;
let binding = null;
try { const {createRequire} = await import("node:module"); binding = createRequire(import.meta.url)(capagentNode); } catch {}
const buildInfo = [join(dirname(capagentNode), "BUILD_INFO")].filter(existsSync).map(f => readFileSync(f, "utf8").trim().split("\n"))[0] ?? null;
const manifest = {
  schema: "delemas-offline-campaign/v1",
  label, note: label === "final" ? "measurement campaign" : "VALIDATION/SMOKE DATA: not experimental results",
  created_at: new Date().toISOString(), command: process.argv.slice(1).join(" "),
  campaigns, configurations, reps, warmup, rounds, seed,
  source: {commit: sh("git", ["-C", REPO, "rev-parse", "HEAD"]), dirty: (sh("git", ["-C", REPO, "status", "--porcelain"]) ?? "").length > 0,
    branch: sh("git", ["-C", REPO, "rev-parse", "--abbrev-ref", "HEAD"])},
  capagent: {binding: capagentNode, commit: binding?.capagentCommit ?? null, build_info: buildInfo},
  rust: {binary: rustBin, rustc: sh("rustc", ["-V"]), cargo: sh("cargo", ["-V"]), profile: "release", features: "default",
    rustflags: process.env.RUSTFLAGS ?? null,
    binary_sha256: existsSync(rustBin) ? createHash("sha256").update(readFileSync(rustBin)).digest("hex") : null},
  node: {version: process.version, openssl: process.versions.openssl, v8: process.versions.v8},
  gcc: sh("gcc", ["--version"])?.split("\n")[0] ?? null,
  machine: {cpu: os.cpus()[0]?.model ?? null, cpus: os.cpus().length, memory_bytes: os.totalmem(), platform: process.platform,
    release: os.release(), proc_version: procVersion, wsl: /microsoft/iu.test(procVersion ?? ""),
    loadavg_start: os.loadavg()},
  parameters: "see docs/OFFLINE_EVALUATION.md section 3"
};
writeFileSync(join(out, "spec.json"), JSON.stringify({points}, null, 1));

/* ---------------------------------------------------------------- rounds */
function shuffled(list, s) {
  const a = [...list];
  let x = BigInt(s) || 1n;
  for (let i = a.length - 1; i > 0; i--) {
    x ^= x << 13n; x &= (1n << 64n) - 1n; x ^= x >> 7n; x ^= x << 17n; x &= (1n << 64n) - 1n;
    const j = Number(x % BigInt(i + 1));
    [a[i], a[j]] = [a[j], a[i]];
  }
  return a;
}
const unsupported = [];
const isDelemas = c => c.startsWith("delemas");
const runDelemas = (roundDir, order) => {
  if (!configurations.some(isDelemas)) return;
  const spec = join(roundDir, "spec.json");
  writeFileSync(spec, JSON.stringify({points: order.filter(p => p.configurations.some(isDelemas)).map(p => ({
    id: p.id, campaign: p.campaign, levels: p.workload.levels, requested: p.workload.requested,
    warmup: p.warmup, reps: p.reps, configurations: p.configurations.filter(c => configurations.includes(c))}))}));
  const r = spawnSync(rustBin, ["--spec", spec, "--out", roundDir], {stdio: ["ignore", "inherit", "inherit"]});
  if (r.status !== 0) throw Error("DeleMAS runner failed (" + (r.error?.message ?? r.status) + "); build it with cargo build --release --example offline_campaign");
};
const runCap = async (roundDir, order) => {
  const confs = configurations.filter(c => c.startsWith("capagent"));
  if (!confs.length) return;
  unsupported.push(...await runCapAgent(order, {outDir: roundDir, configurations: confs, nativeAddon: capagentNode}));
};
manifest.rounds_detail = [];
for (let r = 0; r < rounds; r++) {
  const roundDir = join(out, "raw", `round-${r + 1}`);
  mkdirSync(roundDir, {recursive: true});
  const order = shuffled(points, seed + r);
  const first = r % 2 === 0 ? "delemas" : "capagent";
  const started = new Date().toISOString();
  if (first === "delemas") { runDelemas(roundDir, order); await runCap(roundDir, order); }
  else { await runCap(roundDir, order); runDelemas(roundDir, order); }
  manifest.rounds_detail.push({round: r + 1, first, started, ended: new Date().toISOString(), order: order.map(p => p.id),
    loadavg: os.loadavg()});
}
// one copy of the samples (round 1)
if (existsSync(join(out, "raw", "round-1", "samples"))) renameSync(join(out, "raw", "round-1", "samples"), join(out, "samples"));

/* ------------------------------------------------------------- normalize */
const csv = path => {
  if (!existsSync(path)) return [];
  const [head, ...lines] = readFileSync(path, "utf8").trim().split("\n");
  const cols = head.split(",");
  return lines.filter(Boolean).map(l => Object.fromEntries(l.split(",").map((v, i) => [cols[i], v])));
};
const byId = new Map(points.map(p => [p.id, p]));
const COLS = ["campaign", "point_id", "configuration", "mechanism", "variant", "level", "layer", "operation", "metric",
  "n", "k", "d", "a", "g", "r", "p", "h", "b", "chain", "round", "repetition", "value", "unit", "status", "kind", "note"];
const rows = [];
const derived = new Map(); // point|configuration -> {a, g}
const meanLen = list => list.length ? Math.round(list.reduce((s, x) => s + x.resource.length, 0) / list.length) : null;
function base(p, configuration) {
  const w = p.workload, d = w.levels.length - 1;
  const mech = isDelemas(configuration) ? "delemas" : "capagent";
  const dv = derived.get(p.id + "|" + configuration) ?? {};
  return {campaign: p.campaign, point_id: p.id, configuration, mechanism: mech,
    variant: configuration.replace(/^(delemas|capagent)-/u, ""),
    n: w.levels[d].length, k: w.requested.length, d, a: dv.a ?? "", g: dv.g ?? "",
    r: meanLen(w.requested), p: (p.params.leaf === "directory" ? "leaf-directory" : (p.params.p ?? "exact")) +
      (p.params.dirs ? `/${p.params.dirs}` : ""), h: p.params.g > 1 ? `g${p.params.g}` : (p.params.h ?? 0),
    b: isDelemas(configuration) ? "one-vp" : configuration.replace("capagent-", ""),
    chain: w.levels.map(l => l.length).join("-")};
}
// derived quantities from the samples: DeleMAS ancestor objects; CapAgent leaf capability groups
for (const p of points) {
  const vpPath = join(out, "samples", `${p.id}.vp.jws`);
  if (existsSync(vpPath)) for (const c of configurations.filter(isDelemas))
    derived.set(p.id + "|" + c, {a: delemasEvidence(readFileSync(vpPath, "utf8")).counts.ancestor_permission_objects});
  for (const c of ["capagent-per-permission", "capagent-grouped"])
    try { derived.set(p.id + "|" + c, {g: groupPermissions(p.workload.levels.at(-1)).length}); } catch {}
}
for (let r = 1; r <= rounds; r++) {
  const dir = join(out, "raw", `round-${r}`);
  for (const f of ["delemas-raw.csv", "capagent-raw.csv"]) for (const x of csv(join(dir, f))) {
    const p = byId.get(x.point_id);
    if (!p) continue;
    const rep = Number(x.rep);
    rows.push({...base(p, x.configuration), level: x.level, layer: x.layer, operation: x.operation, metric: x.metric,
      round: r, repetition: rep < 0 ? rep : (r - 1) * (reps / rounds) + rep, value: x.value, unit: x.unit,
      status: x.status, kind: "measured", note: x.note ?? ""});
  }
}
// byte breakdowns (derived, one per point and configuration, from the round-1 samples)
const partition = (p, configuration, object, res) => {
  for (const [cat, v] of Object.entries(res.categories))
    rows.push({...base(p, configuration), level: "L1", layer: "serialization", operation: `${object}:${cat}`, metric: "bytes",
      round: 1, repetition: 0, value: v, unit: "bytes", status: "ok", kind: "derived", note: "partition of the sample (sums to the total)"});
  for (const [cat, v] of Object.entries(res.raw ?? {}))
    rows.push({...base(p, configuration), level: "L0", layer: "serialization", operation: `${object}:${cat}`, metric: "bytes",
      round: 1, repetition: 0, value: v, unit: "bytes", status: "ok", kind: "derived", note: "raw binary size of encoded material (not part of the partition)"});
};
for (const p of points) {
  const s = f => join(out, "samples", f);
  // The evidence and credentials are the same objects in both DeleMAS modes.
  for (const c of configurations.filter(isDelemas)) {
    if (existsSync(s(`${p.id}.vp.jws`))) partition(p, c, "evidence", delemasEvidence(readFileSync(s(`${p.id}.vp.jws`), "utf8")));
    if (existsSync(s(`${p.id}.leaf.vc.json`))) partition(p, c, "credential", delemasCredential(readFileSync(s(`${p.id}.leaf.vc.json`), "utf8")));
  }
  for (const c of ["capagent-per-permission", "capagent-grouped"]) {
    if (existsSync(s(`${p.id}.${c}.evidence.json`))) partition(p, c, "evidence", capagentEvidence(readFileSync(s(`${p.id}.${c}.evidence.json`), "utf8")));
    if (existsSync(s(`${p.id}.${c}.leaf.credential.json`))) partition(p, c, "credential", capagentCredential(readFileSync(s(`${p.id}.${c}.leaf.credential.json`), "utf8")));
  }
}
for (const u of unsupported) {
  const p = byId.get(u.point_id);
  rows.push({...base(p, u.configuration), level: "L1", layer: u.layer, operation: "configuration", metric: "status",
    round: "", repetition: "", value: "", unit: "", status: "unsupported", kind: "unsupported", note: u.reason});
}
const esc = v => { const s = String(v ?? ""); return /[",\n]/u.test(s) ? `"${s.replace(/"/gu, '""')}"` : s; };
writeFileSync(join(out, "observations.csv"), [COLS.join(","), ...rows.map(r => COLS.map(c => esc(r[c])).join(","))].join("\n") + "\n");
const unsupportedRows = [...new Map(unsupported.map(u => [u.point_id + u.configuration + u.layer, u])).values()];
writeFileSync(join(out, "unsupported.csv"), "point_id,configuration,layer,reason\n" +
  unsupportedRows.map(u => [u.point_id, u.configuration, u.layer, esc(u.reason)].join(",")).join("\n") + "\n");
manifest.observations = rows.length;
manifest.failed_observations = rows.filter(r => r.status === "failed").length;
manifest.loadavg_end = os.loadavg();
manifest.ended_at = new Date().toISOString();
const files = ["observations.csv", "unsupported.csv", "spec.json"];
manifest.integrity = Object.fromEntries(files.map(f => [f, createHash("sha256").update(readFileSync(join(out, f))).digest("hex")]));
writeFileSync(join(out, "manifest.json"), JSON.stringify(manifest, null, 1));
console.log(`${rows.length} observations (${manifest.failed_observations} failed) in ${out}`);
