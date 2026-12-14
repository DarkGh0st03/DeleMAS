#!/usr/bin/env node
/**
 * Summary of infra-sessions.sh: per configuration, the distributions of the
 * native verifier components (vc_verification_timing, DELEMAS_AUTH_TIMING=1),
 * the EVM transactions (evm_tx_timing) and the credential lifecycle
 * operations (credential_lifecycle_timing), read from the app log.
 * Cryptography is reported apart from infrastructure. Writes
 * OUT_DIR/infra-summary.csv and OUT_DIR/infra-raw.csv.
 */
import {readFileSync, writeFileSync, existsSync} from "node:fs";
import {join} from "node:path";
const dir = process.argv[2];
const CONFIGS = ["original", "d1", "d3", "d5", "combined"];
const q = (s, p) => s.length ? s[Math.min(s.length - 1, Math.max(0, Math.round(p * (s.length - 1))))] : null;
const raw = [["configuration", "event", "component", "value_ms"]];
const rows = [["configuration", "event", "component", "count", "median_ms", "p5_ms", "p95_ms", "min_ms", "max_ms"]];
for (const c of CONFIGS) {
  const p = join(dir, `${c}.app.log`);
  if (!existsSync(p)) continue;
  const groups = new Map();
  const add = (ev, comp, v) => { if (!Number.isFinite(v)) return; const k = ev + "|" + comp;
    if (!groups.has(k)) groups.set(k, []); groups.get(k).push(v); raw.push([c, ev, comp, v.toFixed(3)]); };
  for (const line of readFileSync(p, "utf8").split("\n")) {
    const i = line.indexOf("{");
    if (i < 0) continue;
    let e; try { e = JSON.parse(line.slice(i)); } catch { continue; }
    if (e.event === "vc_verification_timing" && e.ok !== false) {
      const k = `vc_verification_k${e.permissions > 1 ? ">1" : "1"}`;
      add(k, "total", e.total_us / 1000);
      add(k, "setup (config + readers)", e.setup_us / 1000);
      add(k, "did_resolution", (e.did_resolution?.us ?? NaN) / 1000);
      add(k, "trust_registry", (e.trust_registry?.us ?? NaN) / 1000);
      add(k, "status_anchor", (e.status_anchor?.us ?? NaN) / 1000);
      add(k, "accumulator_material + status_list_fetch",
        ((e.accumulator_material?.us ?? 0) + (e.status_list_fetch?.us ?? 0)) / 1000);
      const cr = e.crypto ?? {};
      add(k, "cryptography (commitment + signature + witnesses + coverage)",
        ["commitment_reconstruction", "issuer_signature", "accumulator_witnesses", "ancestor_coverage"]
          .reduce((s, x) => s + (cr[x]?.us ?? 0), 0) / 1000);
    } else if (e.event === "evm_tx_timing") {
      add(`evm_tx:${e.op}`, "receipt_wait", e.receipt_wait_ms);
      add(`evm_tx:${e.op}`, "total", e.total_ms);
      add(`evm_tx:${e.op}`, "build_sign_submit", e.build_sign_submit_ms);
      add(`evm_tx:${e.op}`, "poll_interval", e.poll_interval_ms);
    } else if (e.event === "credential_lifecycle_timing" && e.ok !== false && e.mechanism !== "capagent") {
      add(`lifecycle:${e.op}`, "total", e.ms);
    }
  }
  for (const [k, v] of groups) {
    const s = [...v].sort((a, b) => a - b); const [ev, comp] = k.split("|");
    rows.push([c, ev, comp, s.length, q(s, .5).toFixed(3), q(s, .05).toFixed(3), q(s, .95).toFixed(3), s[0].toFixed(3), s.at(-1).toFixed(3)]);
  }
}
const csv = r => r.map(x => /[,"]/u.test(String(x)) ? `"${String(x).replace(/"/gu, '""')}"` : x).join(",");
writeFileSync(join(dir, "infra-summary.csv"), rows.map(csv).join("\n") + "\n");
writeFileSync(join(dir, "infra-raw.csv"), raw.map(csv).join("\n") + "\n");
console.log(rows.map(r => r.join("\t")).join("\n"));
