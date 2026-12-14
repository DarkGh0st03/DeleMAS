#!/usr/bin/env node
/**
 * E10 breakdown: median per component of one DeleMAS verification on the
 * deployed trust layer (positive.csv of multi_permission_benchmark_evm, both
 * resolver modes) and, when present, the in-memory baseline of the same
 * workload from the offline campaign (E10 points in observations.csv).
 *
 * Components (exclusive by construction of the benchmark's wrappers):
 *   did_resolution   DID Document resolutions (key provider)
 *   trust_registry   EVM registry reads (identity status, anchors, accumulator
 *                    and Status List anchors)
 *   public_artifacts accumulator material and Status List files
 *   cryptography     commitment + issuer signature + accumulator witnesses
 *   other            verify_us minus the above (parsing, policy, coverage,
 *                    holder JWS; never negative unless wrappers overlap)
 */
import {existsSync, readFileSync, writeFileSync} from "node:fs";
import {join} from "node:path";
const dir = process.argv[2];
const csv = p => { const [h, ...l] = readFileSync(p, "utf8").trim().split("\n"); const c = h.split(",");
  return l.map(x => Object.fromEntries(x.split(",").map((v, i) => [c[i], v]))); };
const median = a => { const s = [...a].sort((x, y) => x - y); const m = s.length >> 1; return s.length ? (s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2) : null; };
const rows = [["configuration", "k", "component", "median_ms", "samples"]];
for (const mode of ["process", "persistent", "persistent-batch"]) {
  const p = join(dir, "infrastructure", mode, "positive.csv");
  if (!existsSync(p)) continue;
  for (const k of ["1", "8"]) {
    const r = csv(p).filter(x => x.config === "child" && x.mode === "multi" && x.k === k && x.ok === "true");
    if (!r.length) continue;
    const col = (f) => r.map(f);
    const did = col(x => +x.did_ms), chain = col(x => +x.chain_ms), file = col(x => +x.file_ms);
    const crypto = col(x => (+x.c_commitment_us + +x.c_issuer_signature_us + +x.c_witnesses_us) / 1000);
    const total = col(x => +x.verify_us / 1000);
    const other = total.map((t, i) => t - did[i] - chain[i] - file[i] - crypto[i]);
    const conf = mode === "persistent-batch" ? "anvil, persistent DID resolver, child, randomized batch membership"
      : `anvil, ${mode} DID resolver, child`;
    for (const [c, v] of [["did_resolution", did], ["trust_registry", chain], ["public_artifacts", file], ["cryptography", crypto], ["other", other]])
      rows.push([conf, k, c, median(v).toFixed(3), r.length]);
    rows.push([conf, k, "total (verify)", median(total).toFixed(3), r.length]);
  }
}
const obs = join(dir, "observations.csv");
if (existsSync(obs)) {
  const o = csv(obs).filter(x => x.campaign === "E10" && x.operation === "verify" && x.layer === "native" && x.status === "ok");
  for (const conf of [...new Set(o.map(x => x.configuration))]) for (const k of ["1", "8"]) {
    const v = o.filter(x => x.k === k && x.configuration === conf).map(x => +x.value / 1000);
    if (v.length) rows.push([`in-memory trust sources (same checks), ${conf}`, k, "total (verify)", median(v).toFixed(3), v.length]);
  }
}
writeFileSync(join(dir, "infrastructure", "breakdown.csv"), rows.map(r => r.join(",")).join("\n") + "\n");
console.log(rows.map(r => r.join("\t")).join("\n"));
