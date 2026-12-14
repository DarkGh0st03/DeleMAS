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
 *   rid  (2)  whitelist  exact resources: 96-bit SHA-256 tokens of the canonical URI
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
 * operation x resource relation is never widened. A whitelist value is at most
 * 255 bytes (CAP_RESTRICT_VALUE_MAX_LEN), i.e. 15 tokens: larger groups are
 * split into several capabilities (a "bundle"). Values that do not fit the
 * library limits fail closed.
 *
 * The Gateway ALWAYS supplies every parameter (op, rid, res, rcid, rsub, ccid,
 * csub, aud, chal): the public artifact checks only parameters that are present
 * in the request, so a constructed, complete parameter map is required for the
 * restrictions to be evaluated. aud and chal are bound by the parameter hash.
 */
import {createHash} from "node:crypto";

export const NAME_MAP = "op=1;rid=2;res=3;rcid=4;rsub=5;ccid=6;csub=7";
export const KEY = Object.freeze({op: 1, rid: 2, res: 3, rcid: 4, rsub: 5, ccid: 6, csub: 7, names: 255});
export const TOKENS_PER_CAPABILITY = 15;
const MAX_VALUE = 255;
const MAX_PARAM = 256;
const SCOPED_OPS = new Set(["read_file", "update_file", "create_file", "list_directory"]);
const VALUE = /^[A-Za-z0-9._~:/@%+-]+$/u; // no ';' or '=' (parameter/list separators)

function fail(message) { throw new Error("CapAgent encoding: " + message); }

/** Exact-resource token: base64url(SHA-256(canonical URI)) truncated to 96 bits. */
export function resourceToken(resource) {
  if (typeof resource !== "string" || !resource.startsWith("gitea://") || resource.length > 2048)
    fail("invalid resource");
  return createHash("sha256").update(resource, "utf8").digest("base64url").slice(0, 16);
}

/**
 * Scope form used by directory (prefix) grants: the branch prefix followed by
 * the path, with a trailing "/" for directories. For a canonical Gitea
 * file/directory URI it mirrors the containment of Core Rust
 * ResourceUri::contains_resource for the SAME operation: a directory grant
 * covers that directory and everything below it. Other resources have no
 * scope form ("-"); a scope form longer than a CapAgent parameter maps to
 * "~" + token, which no prefix grant can match (fail closed).
 */
export function scopeForm(resource) {
  if (typeof resource !== "string" || !resource.startsWith("gitea://")) fail("invalid resource");
  const p = resource.slice(8).split("/");
  if (p.length < 6 || p[3] !== "branches" || (p[5] !== "directories" && p[5] !== "files")) return "-";
  const path = p.slice(6);
  if (p[5] === "files" && path.length === 0) return "-";
  if (path.some(s => !s || s === "." || s === ".." || !VALUE.test(s))) return "-";
  const base = "gitea://" + p.slice(0, 5).join("/") + "/~/";
  const form = base + path.join("/") + (p[5] === "directories" && path.length ? "/" : "");
  return form.length <= MAX_PARAM && VALUE.test(form) ? form : "~" + resourceToken(resource);
}

function isDirectoryGrant(permission) {
  if (!SCOPED_OPS.has(permission.operation)) return false;
  const form = scopeForm(permission.resource);
  return permission.resource.slice(8).split("/")[5] === "directories" && form.endsWith("/") &&
    !form.startsWith("~");
}

function checkValue(v, label) {
  if (typeof v !== "string" || !v || v.length > MAX_VALUE || !VALUE.test(v)) fail("invalid " + label);
  return v;
}

function checkPermissions(permissions) {
  if (!Array.isArray(permissions) || permissions.length < 1 || permissions.length > 128) fail("permission list");
  const seen = new Set();
  for (const p of permissions) {
    if (!p || typeof p.resource !== "string" || typeof p.operation !== "string") fail("permission");
    checkValue(p.operation, "operation");
    resourceToken(p.resource);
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
    for (let i = 0; i < list.length; i += TOKENS_PER_CAPABILITY) {
      const part = list.slice(i, i + TOKENS_PER_CAPABILITY);
      groups.push({op, kind: "exact", tokens: part.map(p => resourceToken(p.resource)), permissions: part});
    }
  }
  for (const d of dirs) {
    if (d.prefix.length > MAX_VALUE) fail("directory scope exceeds the CapAgent restriction limit");
    groups.push(d);
  }
  return groups;
}

/** Whether a capability descriptor covers a permission (same op; token or prefix). */
export function covers(group, permission) {
  if (group.op !== permission.operation) return false;
  if (group.kind === "exact") return group.tokens.includes(resourceToken(permission.resource));
  const form = scopeForm(permission.resource);
  return form.startsWith(group.prefix);
}

/** Restrictions of a depth-0 capability (Root, derived from the provider's C0). */
export function rootRestrictions(group, {rootId, holder}) {
  return [
    {key: KEY.op, mode: "lock", value: checkValue(group.op, "operation")},
    group.kind === "exact"
      ? {key: KEY.rid, mode: "whitelist", value: group.tokens.join(";")}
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
  if (childGroup.kind === "exact") r.push({key: KEY.rid, mode: "whitelist", value: childGroup.tokens.join(";")});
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
    "rid=" + resourceToken(permission.resource),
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
 *   per-permission  one request per required permission (reference
 *                   configuration of the comparison, unchanged);
 *   grouped         one request per group of exact permissions covered by the
 *                   SAME capability whose chain has no prefix restriction,
 *                   with the resource tokens as one comma-separated `rid`
 *                   list (the artifact checks every element against the
 *                   whitelist, paper Tab. 1: p subset of a); every other
 *                   permission keeps its own request.
 * Sensitivity variant: see docs/CAPAGENT_REQUEST_GRANULARITY.md.
 */
export const REQUEST_GRANULARITIES = Object.freeze(["per-permission", "grouped"]);
export const DEFAULT_REQUEST_GRANULARITY = "per-permission";
/** At most 15 tokens of 16 characters plus 14 commas = 254 <= 256 bytes (CAP_PARAM_VALUE_MAX_LEN). */
export const MAX_GROUPED_PERMISSIONS = TOKENS_PER_CAPABILITY;
/**
 * `res` value of a grouped request. It is never a valid scope form and no
 * prefix restriction can match it: if the request's chain carried a prefix
 * restriction, the library rejects the request (fail closed), because one
 * prefix check on a composite value would cover only its first element.
 * It is not empty: the artifact's parser drops empty values, and an absent
 * parameter is not checked.
 */
export const GROUPED_RES = "-";

/** Trusted configuration value -> granularity; anything else fails closed. */
export function parseRequestGranularity(value) {
  if (value === undefined || value === null || value === "") return DEFAULT_REQUEST_GRANULARITY;
  if (!REQUEST_GRANULARITIES.includes(value)) fail("unknown request granularity");
  return value;
}

/**
 * Parameter text of one grouped request: 2..15 exact permissions with the
 * same operation, tokens in the order given (the verifier rebuilds the same
 * text from the required permissions; the parameter hash binds it).
 */
export function groupedRequestParams(permissions, ids, binding) {
  if (!Array.isArray(permissions) || permissions.length < 2 || permissions.length > MAX_GROUPED_PERMISSIONS)
    fail("grouped request size");
  const op = permissions[0].operation;
  if (permissions.some(p => p.operation !== op)) fail("grouped request mixes operations");
  const tokens = permissions.map(p => resourceToken(p.resource));
  if (new Set(tokens).size !== tokens.length) fail("duplicate token in grouped request");
  return [
    "op=" + idValue(op, "operation"),
    "rid=" + tokens.join(","),
    "res=" + GROUPED_RES,
    ...idParams(ids),
    "aud=" + binding.aud,
    "chal=" + binding.chal
  ].join(";");
}
