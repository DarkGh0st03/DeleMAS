/**
 * Internal staging refs of the Gateway's atomic writes. The Gateway commits
 * on a fresh staging ref and then moves the work branch to that commit with
 * a HEAD compare-and-swap. A staging ref is never a work branch, a Task
 * branch or a Runner target.
 *
 * The prefixes used by earlier releases stay reserved, so staging refs left
 * in an existing Gitea installation remain protected.
 */
export const UPDATE_STAGING_PREFIX="feature/delemas-staging-update-";
export const CREATE_STAGING_PREFIX="feature/delemas-staging-create-";
export const WRITE_SET_STAGING_PREFIX="feature/delemas-staging-write-set-";
const EARLIER_STAGING_PREFIXES=[
  "feature/r302-internal-","feature/r3832-create-","feature/w2-write-set-"
] as const;
export const RESERVED_STAGING_PREFIXES:readonly string[]=Object.freeze([
  UPDATE_STAGING_PREFIX,CREATE_STAGING_PREFIX,WRITE_SET_STAGING_PREFIX,
  ...EARLIER_STAGING_PREFIXES
]);
/** Exact name of a write-set staging ref created by this Gateway. */
export const WRITE_SET_STAGING_REF=/^feature\/delemas-staging-write-set-[a-f0-9]{28}$/u;

export function isReservedStagingBranch(branch:string):boolean{
  return RESERVED_STAGING_PREFIXES.some(prefix=>branch.startsWith(prefix));
}
