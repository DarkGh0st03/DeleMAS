/**
 * DeleMAS permissions -> CapAgent restrictions.
 *
 * Classification: INTEGRATION ADAPTER. It only chooses how DeleMAS
 * (resource, operation) pairs are expressed with CapAgent's ORIGINAL
 * restriction modes (lock, whitelist, prefix, Tab. 1 of the paper) and how the
 * Gateway builds the request parameters. It does not change CapAgent's
 * derivation, verification or restriction semantics.
 *
 * Restriction keys (name map stored as a `lock` on key 255 of every root C0,
 * as in the authors' name-map convention):
 *   op   (1)  lock       operation of every permission in this capability
 *   rid  (2)  whitelist  exact resources: their canonical resource URIs, verbatim
 *   res  (3)  prefix     directory scope: scope form of the resource (see scopeForm)
 *   rcid (4)  lock       DeleMAS id of the Root credential (set at depth 0)
 *   rsub (5)  lock       identity the Root was delegated to (Orchestrator)
 *   ccid (6)  lock       DeleMAS id of the Child credential (set at depth 1)
 *   csub (7)  lock       identity the Child was delegated to (specialist)
 * The ids and identities are bound with CapAgent's own `lock` mode, so a
 * presentation cannot claim another credential id or holder name than the
 * one fixed by its issuer. This is IDENTIFICATION, not holder authentication:
 * CapAgent capabilities are bearer tokens (paper §4.3).
 *
 * Precision: one capability per (operation, exact|directory) group, so the
 * operation x resource relation is never widened. Exact resources are listed
 * by their canonical URI (DeleMAS adaptation delemas-resource-size-v1 of the
 * library, see services/capagent-node/README.md): all the exact resources of
 * one operation fit one whitelist (at most 128 URIs of at most 1024 bytes),
 * so a group is never split. A canonical URI is used verbatim only if it
 * contains none of the separators of CapAgent's whitelists and parameters
 * (';' between whitelist tokens and parameters, ',' between parameter list
 * elements) and no whitespace; the platform's canonical Gitea URIs never do
 * (path segments [A-Za-z0-9_@.-], branch percent-encoded). Any other value
 * fails closed: no ambiguous or truncated representation is ever produced.
 *
 * The Gateway ALWAYS supplies every parameter (op, rid, res, rcid, rsub, ccid,
 * csub, aud, chal): the public artifact checks only parameters that are present
 * in the request, so a constructed, complete parameter map is required for the
 * restrictions to be evaluated. aud and chal are bound by the parameter hash.
 */
import {createHash} from "node:crypto";

export const NAME_MAP = "op=1;rid=2;res=3;rcid=4;rsub=5;ccid=6;csub=7";
export const KEY = Object.freeze({op: 1, rid: 2, res: 3, rcid: 4, rsub: 5, ccid: 6, csub: 7, names: 255});
/**
 * Dimensioning (adaptation delemas-resource-size-v1, mirrored by the binding's
 * `limits`, checked by loadCapAgentBinding): at most 128 permissions per
 * credential (DeleMAS MAX_REQUIRED_PERMISSIONS) and canonical resource URIs of
 * at most 1024 bytes (the platform's Gitea scope grammar,
 * gitea-permission-containment.mjs), so a whitelist or a request list of all
 * of them is at most 128 * 1024 + 127 bytes.
 */
export const MAX_PERMISSIONS = 128;
export const MAX_RESOURCE_BYTES = 1024;
export const LIMITS = Object.freeze({
  restrictValueMax: MAX_PERMISSIONS * MAX_RESOURCE_BYTES + (MAX_PERMISSIONS - 1),
  infoValuePool: 132 * 1024,
  paramValueMax: MAX_PERMISSIONS * MAX_RESOURCE_BYTES + (MAX_PERMISSIONS - 1)
});
export const ADAPTATION = "delemas-resource-size-v1";
/** Declared local patches of the library, in application order (services/capagent-node/patches). */
export const PATCHES = Object.freeze([ADAPTATION, "delemas-pool-init-v1"]);
/** Alg. 3 checks that the binding adds to cap_verify() when asked (see capagent_napi.c). */
export const CONFORMANCE_CHECKS = Object.freeze(["root-node", "leaf-validity"]);
const MAX_VALUE = 255;
const SCOPED_OPS = new Set(["read_file", "update_file", "create_file", "list_directory"]);
const VALUE = /^[A-Za-z0-9._~:/@%+-]+$/u; // no ';' or '=' (parameter/list separators)
// RFC 3986 characters accepted by DeleMAS ResourceUri, minus ';' and ',' (CapAgent separators).
const URI_VALUE = /^[A-Za-z0-9\-._~:/?#[\]@!$&'()*+=%]+$/u;

function fail(message) { throw new Error("CapAgent encoding: " + message); }

/**
 * Exact-resource value: the canonical URI itself (no hash, no truncation).
 * Fails closed if it could be confused with a separator of the whitelist
 * (';') or of a request list (','), contains whitespace, or exceeds the
 * dimensioned length.
 */
export function exactResourceValue(resource) {
  if (typeof resource !== "string" || !resource.startsWith("gitea://") ||
      Buffer.byteLength(resource, "utf8") > MAX_RESOURCE_BYTES || !URI_VALUE.test(resource))
    fail("invalid resource");
  return resource;
}

/**
 * Hierarchical reading of a canonical Gitea file or directory URI: `base`
 * identifies host, owner, repository and branch; `directory` holds the path
 * segments of the directory itself or of the directory that contains the file;
 * `form` is the scope form. null for every other resource (no hierarchy).
 */
function scopeOf(resource) {
  if (typeof resource !== "string" || !resource.startsWith("gitea://")) fail("invalid resource");
  const p = resource.slice(8).split("/");
  if (p.length < 6 || p[3] !== "branches" || (p[5] !== "directories" && p[5] !== "files")) return null;
  const path = p.slice(6), file = p[5] === "files";
  if (file && path.length === 0) return null;
  // Only canonical path segments: as in Core Rust, a percent-encoded separator,
  // a query or a fragment never gets a hierarchical form.
  if (path.some(s => !s || s === "." || s === ".." || /[%?#\\]/u.test(s) || !VALUE.test(s))) return null;
  const base = "gitea://" + p.slice(0, 5).join("/") + "/~/";
  const form = base + path.join("/") + (!file && path.length ? "/" : "");
  if (form.length > MAX_RESOURCE_BYTES || !VALUE.test(form)) return null;
  return {base, directory: file ? path.slice(0, -1) : path, form};
}

/**
 * `res` value of a resource without a hierarchical form. No prefix restriction
 * matches it (they are all "gitea://.../~/..." values), so it fails closed. It
 * is not empty: the artifact's parser drops empty values, and an absent
 * parameter is not checked.
 */
export const NO_SCOPE = "-";

/**
 * Scope form used by directory (prefix) grants: the branch prefix followed by
 * the path, with a trailing "/" for directories. For a canonical Gitea
 * file/directory URI it mirrors the containment of Core Rust
 * ResourceUri::contains_resource for the SAME operation: a directory grant
 * covers that directory and everything below it. (Only difference, stricter: a
 * FILE whose path equals the granted directory, which no Git tree can contain
 * next to that directory, is not covered.) Other resources have no scope form
 * (NO_SCOPE), which no prefix grant can match (fail closed).
 */
export function scopeForm(resource) {
  return scopeOf(resource)?.form ?? NO_SCOPE;
}

/**
 * Common directory of a grouped request: the scope form of the deepest
 * directory that contains every given resource, computed on whole path
 * segments. NO_SCOPE when a resource has no hierarchical form or the resources
 * are not all in the same repository and branch.
 *
 * Equivalence (docs/CAPAGENT_REQUEST_GRANULARITY.md): for every prefix P
 * issued by this adapter (the scope form of a directory, hence ending in "/"),
 *   P is a prefix of commonScope(X)  <=>  P is a prefix of scopeForm(x) for every x in X,
 * so CapAgent's original prefix rule, evaluated once on this value, decides as
 * it would on each resource. For any other prefix the implication from left to
 * right still holds: the grouped check can only refuse more. The value is used
 * for that predicate only; it grants nothing and never replaces the exact
 * resources, which are listed in `rid` and bound by the parameter hash.
 */
export function commonScope(resources) {
  if (!Array.isArray(resources) || resources.length < 1) fail("common scope");
  const scopes = resources.map(scopeOf);
  const first = scopes[0];
  if (scopes.some(s => s === null || s.base !== first.base)) return NO_SCOPE;
  let depth = first.directory.length;
  for (const {directory} of scopes) {
    let i = 0;
    while (i < depth && i < directory.length && directory[i] === first.directory[i]) i++;
    depth = i;
  }
  return first.base + first.directory.slice(0, depth).map(s => s + "/").join("");
}

function isDirectoryGrant(permission) {
  if (!SCOPED_OPS.has(permission.operation)) return false;
  const form = scopeForm(permission.resource);
  return permission.resource.slice(8).split("/")[5] === "directories" && form.endsWith("/");
}

function checkValue(v, label) {
  if (typeof v !== "string" || !v || v.length > MAX_VALUE || !VALUE.test(v)) fail("invalid " + label);
  return v;
}

function checkPermissions(permissions) {
  if (!Array.isArray(permissions) || permissions.length < 1 || permissions.length > MAX_PERMISSIONS) fail("permission list");
  const seen = new Set();
  for (const p of permissions) {
    if (!p || typeof p.resource !== "string" || typeof p.operation !== "string") fail("permission");
    checkValue(p.operation, "operation");
    exactResourceValue(p.resource);
    const id = p.operation + "\n" + p.resource;
    if (seen.has(id)) fail("duplicate permission");
    seen.add(id);
  }
}

/** Groups permissions into capability descriptors (no keys, no cryptography). */
export function groupPermissions(permissions) {
  checkPermissions(permissions);
  const exact = new Map(), dirs = [];
  for (const p of permissions) {
    if (isDirectoryGrant(p)) dirs.push({op: p.operation, kind: "prefix", prefix: scopeForm(p.resource), permissions: [p]});
    else {
      if (!exact.has(p.operation)) exact.set(p.operation, []);
      exact.get(p.operation).push(p);
    }
  }
  const groups = [];
  for (const [op, list] of exact) {
    const resources = list.map(p => exactResourceValue(p.resource));
    if (Buffer.byteLength(resources.join(";"), "utf8") > LIMITS.restrictValueMax)
      fail("exact resources exceed the CapAgent restriction limit");
    groups.push({op, kind: "exact", resources, permissions: list});
  }
  for (const d of dirs) {
    if (d.prefix.length > MAX_RESOURCE_BYTES) fail("directory scope exceeds the CapAgent restriction limit");
    groups.push(d);
  }
  return groups;
}

/** Whether a capability descriptor covers a permission (same op; exact resource or prefix). */
export function covers(group, permission) {
  if (group.op !== permission.operation) return false;
  if (group.kind === "exact") return group.resources.includes(exactResourceValue(permission.resource));
  const form = scopeForm(permission.resource);
  return form.startsWith(group.prefix);
}

/** Restrictions of a depth-0 capability (Root, derived from the provider's C0). */
export function rootRestrictions(group, {rootId, holder}) {
  return [
    {key: KEY.op, mode: "lock", value: checkValue(group.op, "operation")},
    group.kind === "exact"
      ? {key: KEY.rid, mode: "whitelist", value: group.resources.join(";")}
      : {key: KEY.res, mode: "prefix", value: group.prefix},
    {key: KEY.rcid, mode: "lock", value: checkValue(rootId, "root id")},
    {key: KEY.rsub, mode: "lock", value: checkValue(holder, "holder")}
  ];
}

/**
 * Restrictions of a depth-1 capability (Child) derived from a parent group.
 * exact under exact: rid whitelist subset (whitelist shrink, library-checked);
 * exact under prefix: the parent prefix stays in force and an rid whitelist is added;
 * prefix under prefix: a longer prefix (prefix shrink, library-checked).
 */
export function childRestrictions(parentGroup, childGroup, {childId, holder}) {
  if (childGroup.op !== parentGroup.op) fail("operation change");
  const r = [];
  if (childGroup.kind === "exact") r.push({key: KEY.rid, mode: "whitelist", value: childGroup.resources.join(";")});
  else if (parentGroup.kind === "prefix") r.push({key: KEY.res, mode: "prefix", value: childGroup.prefix});
  else fail("directory scope under an exact grant");
  r.push({key: KEY.ccid, mode: "lock", value: checkValue(childId, "child id")});
  r.push({key: KEY.csub, mode: "lock", value: checkValue(holder, "holder")});
  return r;
}

/**
 * Splits Child permissions over the parent bundle: every permission must be
 * covered by one parent capability, otherwise derivation is refused (no
 * widening is ever attempted). Returns [{parentIndex, group}].
 */
export function planChild(parentGroups, permissions) {
  checkPermissions(permissions);
  const byParent = new Map();
  for (const p of permissions) {
    const index = parentGroups.findIndex(g => covers(g, p));
    if (index < 0) fail("permission not covered by the parent credential");
    if (!byParent.has(index)) byParent.set(index, []);
    byParent.get(index).push(p);
  }
  const plan = [];
  for (const [parentIndex, list] of byParent) {
    for (const group of groupPermissions(list)) {
      if (group.kind === "prefix" && parentGroups[parentIndex].kind !== "prefix")
        fail("directory scope under an exact grant");
      plan.push({parentIndex, group});
    }
  }
  return plan;
}

/**
 * Request binding of one presentation: the audience and challenge digests that
 * every request of the presentation carries (bound by the parameter hash).
 * Computed once per presentation or verification.
 */
export function requestBinding(audience, challenge) {
  if (typeof audience !== "string" || !audience || typeof challenge !== "string" || !challenge) fail("binding");
  return Object.freeze({
    aud: createHash("sha256").update(audience).digest("base64url").slice(0, 22),
    chal: createHash("sha256").update(challenge).digest("base64url").slice(0, 43)
  });
}

const idValue = (x, label) => x === undefined || x === null ? "-" : checkValue(String(x), label);
function idParams(ids) {
  return ["rcid=" + idValue(ids.rootId, "root id"), "rsub=" + idValue(ids.rootHolder, "root holder"),
    "ccid=" + idValue(ids.childId, "child id"), "csub=" + idValue(ids.childHolder, "child holder")];
}

/** Parameter text of one request (Alg. 2) for one required permission. */
export function requestParams(permission, ids, audience, challenge) {
  return requestParamsBound(permission, ids, requestBinding(audience, challenge));
}

/** requestParams() with a precomputed requestBinding(). */
export function requestParamsBound(permission, ids, binding) {
  return [
    "op=" + idValue(permission.operation, "operation"),
    "rid=" + exactResourceValue(permission.resource),
    "res=" + scopeForm(permission.resource),
    ...idParams(ids),
    "aud=" + binding.aud,
    "chal=" + binding.chal
  ].join(";");
}

/* ------------------------------------------------ request granularity */

/**
 * Request granularity of the CapAgent integration (an ADAPTER choice, not a
 * CapAgent mechanism: the library and Alg. 2/3 are the same in both):
 *   grouped         (reference configuration, default) one request for all the
 *                   required permissions covered by the SAME capability, hence
 *                   with the same operation. The canonical resource URIs form
 *                   one comma-separated `rid` list (the artifact checks every
 *                   element against the whitelist, paper Tab. 1: p subset of
 *                   a); `res` is their common directory, one value as the
 *                   original prefix rule requires (see commonScope);
 *   per-permission  one request per required permission. Kept for differential
 *                   tests and to reproduce earlier measurements.
 * See docs/CAPAGENT_REQUEST_GRANULARITY.md.
 */
export const REQUEST_GRANULARITIES = Object.freeze(["grouped", "per-permission"]);
export const DEFAULT_REQUEST_GRANULARITY = "grouped";
/** Identifier of the grouped request encoding, recorded with measurements. */
export const GROUPED_ENCODING = "common-directory-v1";
/** Every permission of a capability (at most 128 URIs and 127 commas <= CAP_PARAM_VALUE_MAX_LEN). */
export const MAX_GROUPED_PERMISSIONS = MAX_PERMISSIONS;

/** Trusted configuration value -> granularity; anything else fails closed. */
export function parseRequestGranularity(value) {
  if (value === undefined || value === null || value === "") return DEFAULT_REQUEST_GRANULARITY;
  if (!REQUEST_GRANULARITIES.includes(value)) fail("unknown request granularity");
  return value;
}

/**
 * Parameter text of one grouped request: 2..128 permissions with the same
 * operation, resource URIs in the order given and their common directory. The
 * verifier rebuilds the same text, the common directory included, from the
 * permissions of the prepared operation; the presentation carries neither, and
 * the parameter hash binds both.
 */
export function groupedRequestParams(permissions, ids, binding) {
  if (!Array.isArray(permissions) || permissions.length < 2 || permissions.length > MAX_GROUPED_PERMISSIONS)
    fail("grouped request size");
  const op = permissions[0].operation;
  if (permissions.some(p => p.operation !== op)) fail("grouped request mixes operations");
  const resources = permissions.map(p => exactResourceValue(p.resource));
  if (new Set(resources).size !== resources.length) fail("duplicate resource in grouped request");
  const rid = resources.join(",");
  if (Buffer.byteLength(rid, "utf8") > LIMITS.paramValueMax) fail("grouped request exceeds the CapAgent parameter limit");
  return [
    "op=" + idValue(op, "operation"),
    "rid=" + rid,
    "res=" + commonScope(resources),
    ...idParams(ids),
    "aud=" + binding.aud,
    "chal=" + binding.chal
  ].join(";");
}
