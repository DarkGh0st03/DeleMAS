/** Trusted Owner-only lifetime ceilings for the two-phase workflow.
 *
 * The provisional Delegation Credential is strictly read-only and is never
 * renewed automatically. Planning inference can last up to 15 minutes, but
 * the independently authenticated Engineer must still have time to review.
 * These are maxima, NOT a guarantee that an issuer grants that lifetime.
 */
export const MAX_PRELIMINARY_ROOT_SECONDS = 45 * 60;
/** Verified read observations (each at most 4096 characters of source) that
 * the Owner passes to the Orchestrator's Task decisions in one session. Bounds
 * the decision context (and cost). Specialists read the files an edit depends
 * on themselves, inside the edit Task (see readUpdateGrantShape). */
export const MAX_ADAPTIVE_SOURCE_OBSERVATIONS = 8;
