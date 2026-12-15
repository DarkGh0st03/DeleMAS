// Campaign 2: decomposition of a session's wall-clock time without double
// counting (read-only analysis of one export bundle).
//
// Every timed record becomes an interval [end - duration, end] on the session
// clock (end = the record's `at`, or `received_at` when it has no `at`). For
// each category the UNION of its intervals is measured, so overlapping or
// nested operations (an MCP call that contains a wallet IPC round trip, two
// agents working at the same time) are counted once. The categories are not
// additive with each other by construction; the shares are "wall-clock time
// during which at least one operation of the category was in progress".
//
// Gateway decisions are split in two consecutive parts: authorization
// (verification, policy, binding: total_ms - provider_ms, first) and the
// provider operation (provider_ms, last), as in poc/apps/gateway/src/execute.ts.

const ts = x => (x ? Date.parse(x) : NaN);
const end = e => { const t = ts(e.at ?? e.received_at); return Number.isFinite(t) ? t : NaN; };

function union(intervals) {
  const xs = intervals.filter(([a, b]) => Number.isFinite(a) && Number.isFinite(b) && b > a).sort((p, q) => p[0] - q[0]);
  let total = 0, cur = null;
  for (const [a, b] of xs) {
    if (!cur || a > cur[1]) { if (cur) total += cur[1] - cur[0]; cur = [a, b]; }
    else cur[1] = Math.max(cur[1], b);
  }
  if (cur) total += cur[1] - cur[0];
  return total;
}
const iv = (e, ms) => { const b = end(e); return [b - ms, b]; };

/** Interval sets of one bundle, by category. */
export function intervals(bundle) {
  const ev = bundle.timing_events ?? [];
  const cred = [], auth = [], provider = [], runner = [], model = [], verifyNative = [];
  for (const e of ev) {
    if (e.event === "credential_lifecycle_timing" && Number.isFinite(e.ms)) cred.push(iv(e, e.ms));
    else if (e.event === "mcp_crypto_timing" && Number.isFinite(e.total_ms)) cred.push(iv(e, e.total_ms));
    else if (e.event === "native_crypto_ipc_timing" && Number.isFinite(e.round_trip_ms)) cred.push(iv(e, e.round_trip_ms));
    else if (e.event === "evm_tx_timing" && Number.isFinite(e.total_ms)) cred.push(iv(e, e.total_ms));
    else if (e.event === "adk_llm_timing" && Number.isFinite(e.duration_ms)) model.push(iv(e, e.duration_ms));
    else if (e.event === "vc_verification_timing" && Number.isFinite(e.total_us)) verifyNative.push(iv(e, e.total_us / 1000));
  }
  for (const d of bundle.authorization_decisions ?? []) {
    const total = Number(d.total_ms), prov = Number(d.provider_ms) || 0;
    if (!Number.isFinite(total)) continue;
    const b = end(d), a = b - total;
    auth.push([a, a + Math.max(0, total - prov)]);
    if (prov > 0) provider.push([b - prov, b]);
  }
  for (const r of bundle.runner_runs ?? []) if (Number.isFinite(r.duration_ms)) runner.push(iv(r, r.duration_ms));
  return {cred, auth, provider, runner, model, verifyNative};
}

/** Wall-clock decomposition (ms) and shares of the session total. */
export function decompose(bundle) {
  const total = Number(bundle.summary?.durations?.wall?.total_ms);
  const i = intervals(bundle);
  const out = {
    session_ms: total,
    credential_lifecycle_ms: union(i.cred),
    authorization_ms: union(i.auth),
    delegation_overhead_ms: union([...i.cred, ...i.auth]),
    provider_ms: union(i.provider),
    runner_ms: union(i.runner),
    model_ms: union(i.model),
    se_operations_ms: union([...i.provider, ...i.runner]),
    // Credential operations split by layer (sums): the call into the wallet
    // or issuer (mechanism work plus its IPC) versus the MCP transport of the
    // common architecture (process spawn, connect, tool listing, close).
    credential_mcp_call_sum_ms: (bundle.timing_events ?? []).filter(e => e.event === "mcp_crypto_timing")
      .reduce((t, e) => t + (Number(e.call_ms) || 0), 0),
    credential_mcp_transport_sum_ms: (bundle.timing_events ?? []).filter(e => e.event === "mcp_crypto_timing")
      .reduce((t, e) => t + (Number(e.spawn_connect_ms) || 0) + (Number(e.list_tools_ms) || 0) + (Number(e.close_ms) || 0), 0),
    // Sums (with overlap) kept for transparency: sum >= union.
    credential_lifecycle_sum_ms: i.cred.reduce((s, [a, b]) => s + (b - a), 0),
    authorization_sum_ms: i.auth.reduce((s, [a, b]) => s + (b - a), 0)
  };
  for (const k of ["credential_lifecycle_ms", "authorization_ms", "delegation_overhead_ms", "provider_ms", "runner_ms", "model_ms", "se_operations_ms"])
    out[k.replace(/_ms$/, "_share")] = Number.isFinite(total) && total > 0 ? out[k] / total : null;
  return out;
}

/** Time inside the native mechanism vs the trust infrastructure (verification only). */
export function verificationComponents(bundle) {
  const ev = bundle.timing_events ?? [];
  const nat = ev.filter(e => e.event === "vc_verification_timing" && e.ok !== false);
  const cap = ev.filter(e => e.event === "capagent_verification_timing");
  const s = (xs, f) => xs.reduce((t, x) => t + (Number(f(x)) || 0), 0);
  if (nat.length) {
    const crypto = s(nat, e => ["commitment_reconstruction", "issuer_signature", "accumulator_witnesses", "ancestor_coverage"]
      .reduce((t, k) => t + (e.crypto?.[k]?.us ?? 0), 0));
    const infra = s(nat, e => ["did_resolution", "trust_registry", "accumulator_material", "status_list_fetch", "status_anchor"]
      .reduce((t, k) => t + (e[k]?.us ?? 0), 0));
    return {verifications: nat.length, total_us: s(nat, e => e.total_us), mechanism_crypto_us: crypto,
      trust_infrastructure_us: infra, membership_checks: s(nat, e => e.membership_checks?.total),
      executed_individual_credentials: s(nat, e => e.membership_mode?.individual_credentials),
      executed_batch_credentials: s(nat, e => e.membership_mode?.batch_credentials),
      mode_recorded: nat.every(e => e.membership_mode !== undefined)};
  }
  if (cap.length)
    return {verifications: cap.length, total_us: s(cap, e => (e.parse_us ?? 0) + (e.verify_us ?? 0) + (e.replay_us ?? 0)),
      mechanism_crypto_us: s(cap, e => e.cap_verify_us), mechanism_deserialize_us: s(cap, e => e.deserialize_us),
      trust_infrastructure_us: 0, requests: s(cap, e => e.requests),
      admissions: cap.filter(e => e.kind === "admission").length, revalidations: cap.filter(e => e.kind === "revalidation").length};
  return {verifications: 0};
}
