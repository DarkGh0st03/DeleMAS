/**
 * Delegation mechanisms of the experimental comparison platform.
 *
 * Classification: COMMON INFRASTRUCTURE. The identifiers below are the ONLY
 * values a session can carry; the Engineer selects one before Planning and
 * the console keeps it immutable for the whole session. Nothing here selects
 * a mechanism for the process: every trusted component receives the
 * session's mechanism explicitly, and there is no fallback from one
 * mechanism to the other.
 *
 *   delemas   DeleMAS Delegation Credentials (default)
 *   capagent  CapAgent capability chains (Yan et al., ACM CCS 2026), original
 *             library at a pinned revision, integrated as a comparison baseline
 */
export const DEFAULT_DELEGATION_MECHANISM = "delemas";
export const DELEGATION_MECHANISMS = Object.freeze(["delemas", "capagent"]);

/** Display names (console, exports). */
export const DELEGATION_MECHANISM_LABELS = Object.freeze({delemas: "DeleMAS", capagent: "CapAgent"});

/** Exact validation: unknown, missing or non-string values are refused. */
export function assertDelegationMechanism(value) {
  if (typeof value !== "string" || !DELEGATION_MECHANISMS.includes(value))
    throw Error("Unknown delegation mechanism");
  return value;
}

/** Environment variable through which the trusted owner publishes the wallet
 * socket of ONE role for ONE mechanism (owner-private Unix sockets). */
export function walletSocketEnvKey(role, mechanism) {
  assertDelegationMechanism(mechanism);
  if (typeof role !== "string" || !/^[a-z][a-z0-9_-]{0,23}$/u.test(role)) throw Error("Invalid wallet role");
  const suffix = role.toUpperCase().replace(/-/gu, "_");
  return mechanism === "capagent" ? "DELEMAS_CAPAGENT_WALLET_SOCKET_" + suffix : "DELEMAS_WALLET_SOCKET_" + suffix;
}
