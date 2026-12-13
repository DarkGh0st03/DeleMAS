#!/usr/bin/env node
/**
 * Normalise the existing Level 0-2 benchmark outputs into one long CSV
 * (level, mechanism, operation, layer, workload dimensions, rep, value, unit).
 *
 *   node deploy/analysis/bench-normalize.mjs OUT.csv [--delemas DIR] [--capagent DIR] [--ksweep FILE]
 *
 * Inputs (unchanged programs; see docs/MEASUREMENT.md):
 *   --delemas  output directory of `cargo run --release --example multi_permission_benchmark`
 *              (issuance.csv, positive.csv; in-memory trust sources)
 *   --capagent output directory of `node poc/packages/capagent-mechanism/bench/level1.mjs` (raw.csv)
 *   --ksweep   CSV of `poc/apps/gateway/bench/capagent-operational-ksweep.ts`
 *
 * `layer` separates operations native to a mechanism (CapAgent C library,
 * DeleMAS Rust core) from integration-specific ones (adapters, Gateway
 * verifier wrappers). Operations without an equivalent in the other
 * mechanism are not paired here; comparisons are left to the analysis.
 */
import {readFileSync, writeFileSync} from "node:fs";
import {join} from "node:path";
import {toCsv} from "../../poc/engineer-console/src/experiment/export.mjs";

const args = process.argv.slice(2);
const out = args.shift();
const opt = k => { const i = args.indexOf(k); return i >= 0 ? args[i + 1] : null; };
const csv = path => {
  const [head, ...lines] = readFileSync(path, "utf8").trim().split("\n");
  const cols = head.split(",");
  return lines.filter(Boolean).map(l => Object.fromEntries(l.split(",").map((v, i) => [cols[i], v])));
};
const num = v => v === undefined || v === "" ? null : Number(v);
const rows = [];
if (opt("--delemas")) {
  const d = opt("--delemas");
  for (const r of csv(join(d, "issuance.csv"))) {
    rows.push({level: 1, mechanism: "delemas", operation: `issue_${r.kind}`, layer: "native (Rust core)",
      n: num(r.n), k: null, depth: r.kind === "child" ? 1 : 0, rep: num(r.rep), value: num(r.issue_us), unit: "us"});
    for (const c of ["randomization", "accumulation", "witness_generation", "parent_binding", "commitment_signing"])
      if (r[c + "_us"] !== undefined)
        rows.push({level: 0, mechanism: "delemas", operation: `issue_${r.kind}:${c}`, layer: "native (Rust core, nested)",
          n: num(r.n), k: null, depth: null, rep: num(r.rep), value: num(r[c + "_us"]), unit: "us"});
    // Since the ancestor-evidence deduplication (column absent in older outputs).
    if (r.ancestor_selection_us !== undefined && r.kind === "child")
      rows.push({level: 0, mechanism: "delemas", operation: "issue_child:ancestor_selection", layer: "native (Rust core, nested)",
        n: num(r.n), k: null, depth: null, rep: num(r.rep), value: num(r.ancestor_selection_us), unit: "us"});
    rows.push({level: 1, mechanism: "delemas", operation: `credential_bytes_${r.kind}`, layer: "native (Rust core)",
      n: num(r.n), k: null, depth: null, rep: num(r.rep), value: num(r.credential_bytes), unit: "bytes"});
  }
  for (const r of csv(join(d, "positive.csv"))) {
    const base = {mechanism: "delemas", n: num(r.n), k: num(r.k), depth: null, rep: num(r.rep)};
    rows.push({...base, level: 1, operation: `present:${r.config}:${r.mode}`, layer: "native (Rust core)", value: num(r.gen_us), unit: "us"});
    rows.push({...base, level: 2, operation: `verify:${r.config}:${r.mode}`, layer: "native verifier, in-memory trust sources",
      value: num(r.verify_us), unit: "us"});
    rows.push({...base, level: 1, operation: `vp_bytes:${r.config}:${r.mode}`, layer: "native (Rust core)", value: num(r.vp_bytes), unit: "bytes"});
    // DeleMAS-only (absent in older outputs and never emitted for CapAgent):
    // membership verifications actually performed, their breakdown, and the
    // ancestor coverage checks of the verifier.
    for (const [col, op, unit] of [["membership_checks", "membership_checks", "count"],
      ["metadata_checks", "membership_checks:metadata", "count"], ["leaf_permission_checks", "membership_checks:leaf_permission", "count"],
      ["ancestor_permission_checks", "membership_checks:ancestor_permission", "count"], ["c_coverage_us", "ancestor_coverage", "us"]])
      if (r[col] !== undefined)
        rows.push({...base, level: col === "c_coverage_us" ? 0 : 2, operation: `${op}:${r.config}:${r.mode}`,
          layer: col === "c_coverage_us" ? "native verifier (nested)" : "native verifier, in-memory trust sources",
          value: num(r[col]), unit});
  }
}
if (opt("--capagent")) {
  const NATIVE = new Set(["cap_verify_c", "deserialize_c"]);
  for (const r of csv(join(opt("--capagent"), "raw.csv")))
    rows.push({level: NATIVE.has(r.op) ? 0 : 1, mechanism: "capagent", operation: r.op,
      layer: NATIVE.has(r.op) ? "native (CapAgent C library)" : "integration adapter (encoding, wallet logic)",
      n: num(r.n), k: num(r.k), depth: num(r.depth), rep: num(r.iter),
      // credential_bytes rows carry the serialized size in `extra` (their `us` column is 0, not a timing).
      ...(r.op === "credential_bytes" ? {value: num(r.extra), unit: "bytes"} : {value: num(r.us), unit: "us"})});
}
if (opt("--ksweep")) {
  for (const r of csv(opt("--ksweep"))) {
    const {N, n, k, depth, rep, ...rest} = r;
    for (const [col, v] of Object.entries(rest))
      if (/_(us|ms)$/u.test(col))
        rows.push({level: 2, mechanism: "capagent", operation: col.replace(/_(us|ms)$/u, ""), layer: "Gateway verifier (integration)",
          n: num(N ?? n), k: num(k), depth: num(depth), rep: num(rep), value: num(v), unit: col.endsWith("_us") ? "us" : "ms"});
  }
}
writeFileSync(out, toCsv(rows));
console.log(JSON.stringify({rows: rows.length}));
