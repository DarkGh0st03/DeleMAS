/**
 * CapAgent as a selectable delegation mechanism of the comparison platform.
 *
 * Component classification (see docs/CAPAGENT_VARIANT.md):
 *   ORIGINAL MECHANISM  generate / derive / request / verify of the authors'
 *                       library (services/capagent-node), with only the
 *                       declared patches delemas-resource-size-v1 (value sizes)
 *                       and delemas-pool-init-v1 (memory initialization of the
 *                       first); no change to derivation, verification or
 *                       restriction semantics.
 *   INTEGRATION ADAPTER everything in this file: where the provider root C0
 *                       lives, which capability covers which DeleMAS
 *                       permission (encoding.mjs), the credential envelope that
 *                       lets journals and admissions stay unchanged, and the
 *                       IPC operations that mirror the DeleMAS wallet wire.
 *
 * Model (paper §4): the resource provider (here: the Gateway) generates a root
 * capability C0 with a fresh symmetric key and hands it to the user (the
 * Engineer). The Engineer derives the DeleMAS "Root" (depth 0) for the
 * Orchestrator; the Orchestrator derives a "Child" (depth 1) for a specialist.
 * Verification recomputes the HKDF chain from C0 (Alg. 3); signatures of
 * derivations and requests are produced, as by the authors' clients, but are
 * not part of the access decision (paper §4.3).
 *
 * Root withdrawal (adapter, not a CapAgent protocol): when DeleMAS revokes a
 * Root, the provider stops accepting it by discarding its reference root C0
 * (keeping a tombstone). Verification then fails for every capability derived
 * from that C0, because Alg. 3 needs the reference root. The authors describe
 * no explicit revocation protocol (paper §3.2 lists revocation as a
 * requirement and §9 lists end-to-end revocation as future work); their
 * artifact's GrantRegistry.revoke() only deletes local files. This withdrawal
 * is therefore an operational decision of the provider, all or nothing for
 * that root, and it is not presented as a CapAgent property. Children cannot
 * be invalidated individually; they expire.
 *
 * Capabilities are BEARER secrets: whoever holds the JSON of a capability can
 * create requests. Nothing here adds holder authentication, status lists,
 * selective disclosure or revocation lists: they are not part of CapAgent.
 */
import {createRequire} from "node:module";
import {dirname, join} from "node:path";
import {fileURLToPath} from "node:url";
import {
  NAME_MAP, KEY, groupPermissions, rootRestrictions, childRestrictions, planChild, covers,
  requestBinding, requestParamsBound, groupedRequestParams, parseRequestGranularity, MAX_GROUPED_PERMISSIONS,
  LIMITS, PATCHES, CONFORMANCE_CHECKS
} from "./encoding.mjs";

export const BACKEND = "capagent";
const HERE = dirname(fileURLToPath(import.meta.url));
export const NATIVE_ADDON = join(HERE, "../native/capagent.node");

function fail(message) { throw new Error("CapAgent: " + message); }
const seconds = iso => {
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) fail("invalid timestamp");
  return Math.floor(t / 1000);
};
/**
 * CapAgent issuance instant in whole seconds (mechanism-specific). A caller
 * may pass `valid_from` (benchmarks and mechanism tests do); the DeleMAS owner
 * no longer sends it since the W3C alignment, and then the issuer takes its
 * own clock, floored to the second, as the owner did before when it pinned
 * `valid_from`. Expiry stays issuance second + validity_seconds (the library
 * clamps a Child to its parent).
 */
const issuanceSeconds = validFrom => validFrom === undefined ? Math.floor(Date.now() / 1000) : seconds(validFrom);
/** Canonical DeleMAS dateTimeStamp of a whole second (the owner contract
 * reads validFrom/validUntil of every issued envelope in this form). */
const canonicalInstant = s => new Date(s * 1000).toISOString().replace(/\.\d{3}Z$/u, ".000000000Z");
const spec = (restrictions, expiresAt, flags) => JSON.stringify({expires_at: expiresAt, flags, restrictions});
const DID = /^did:[A-Za-z0-9._:%-]{1,250}$/u;
const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;

const PATCH_RECORD = new RegExp("^" + PATCHES.map(id => id + " sha256:[0-9a-f]{64}").join("; ") + "$", "u");
/**
 * Loads the fixed binding (production) or an injected one (tests). The
 * binding must be built with exactly the declared patches and the limits this
 * adapter is dimensioned for, and must offer the conformance checks that the
 * Gateway requests: any other binding is refused (fail closed) instead of
 * failing, or omitting a check, at run time.
 */
export function loadCapAgentBinding(path = NATIVE_ADDON) {
  const require = createRequire(import.meta.url);
  const b = require(path);
  for (const fn of ["keyGenerate", "generate", "derive", "request", "verify", "inspect"])
    if (typeof b[fn] !== "function") fail("binding incomplete");
  if (!PATCH_RECORD.test(b.capagentPatch ?? "") || !b.limits ||
      Object.entries(LIMITS).some(([k, v]) => b.limits[k] !== v))
    fail("binding not built with the declared patches " + PATCHES.join(", "));
  if (!Array.isArray(b.conformanceChecks) || b.conformanceChecks.join() !== CONFORMANCE_CHECKS.join())
    fail("binding without the conformance checks " + CONFORMANCE_CHECKS.join(", "));
  return b;
}

/* ------------------------------------------------------------- provider */

/**
 * Resource-provider side of CapAgent, owned by the Gateway: holds the
 * provider signing key and one C0 per DeleMAS Root credential id.
 */
export class CapAgentProvider {
  #binding; #key; #roots = new Map(); #handles = new Map(); #revoked = new Set();
  constructor(binding) {
    this.#binding = binding;
    this.#key = binding.keyGenerate();
  }
  /** Returns a fresh C0 for a new Root id (handed to the Engineer, as in the paper). */
  issueRoot(rootId, expiresAt) {
    if (!ID.test(rootId) || !Number.isSafeInteger(expiresAt) || expiresAt <= 0) fail("invalid root request");
    if (this.#roots.has(rootId) || this.#revoked.has(rootId)) fail("root id already used");
    const c0 = this.#binding.generate(this.#key,
      spec([{key: KEY.names, mode: "lock", value: NAME_MAP}], expiresAt, ["derivable", "verifyable"]), "delemas-root");
    this.#roots.set(rootId, c0);
    return c0;
  }
  /** Reference root for verification, or undefined when unknown or revoked. */
  rootFor(rootId) { return this.#roots.get(rootId); }
  /**
   * The same reference root, parsed once into an immutable binding handle
   * (when the binding offers loadCapability), so a verification does not parse
   * C0 again for every request. Undefined exactly when rootFor() is.
   */
  rootHandleFor(rootId) {
    const c0 = this.#roots.get(rootId);
    if (c0 === undefined) return undefined;
    if (typeof this.#binding.loadCapability !== "function") return c0;
    let h = this.#handles.get(rootId);
    if (!h) { h = this.#binding.loadCapability(c0); this.#handles.set(rootId, h); }
    return h;
  }
  isWithdrawn(rootId) { return this.#revoked.has(rootId); }
  /** Provider-side withdrawal of a reference root (see the header): all or
   * nothing for everything derived from it. A root this provider never issued
   * (e.g. issued before a process restart, when all C0 were lost) is already
   * unverifiable; it is recorded as withdrawn. */
  withdrawRoot(rootId) {
    if (!ID.test(rootId ?? "")) fail("invalid root id");
    this.#roots.delete(rootId);
    this.#handles.delete(rootId);
    this.#revoked.add(rootId);
  }
}

/* ------------------------------------------------------------- envelope */

/**
 * DeleMAS-shaped credential envelope (so journals and admissions stay
 * unchanged). Only `capagent.capabilities[].cap` carries authority; the other
 * fields are descriptive metadata bound by the `lock` restrictions.
 */
function envelope({id, issuer, holder, validFrom, expiresAt, status, permissions, depth, rootId, rootHolder, parentId, capabilities, commit, adaptation}) {
  return {
    "@context": ["https://www.w3.org/ns/credentials/v2"],
    type: ["VerifiableCredential", "DelegationCredential"],
    id, issuer, validFrom: canonicalInstant(validFrom),
    validUntil: canonicalInstant(expiresAt),
    ...(status ? {credentialStatus: status} : {}),
    credentialSubject: {sub: holder, per: permissions.map(p => ({resource: p.resource, operation: p.operation}))},
    capagent: {
      mechanism: BACKEND, commit, adaptation, depth, root_credential_id: rootId, root_holder: rootHolder,
      ...(parentId ? {parent_credential_id: parentId} : {}),
      capabilities
    }
  };
}

function validEnvelope(c) {
  return c && typeof c === "object" && !Array.isArray(c) && ID.test(c.id) && c.capagent &&
    c.capagent.mechanism === BACKEND && (c.capagent.depth === 0 || c.capagent.depth === 1) &&
    Array.isArray(c.capagent.capabilities) && c.capagent.capabilities.length > 0 &&
    c.capagent.capabilities.every(x => x && typeof x.cap === "string" && typeof x.op === "string" &&
      (x.kind === "exact" ? Array.isArray(x.resources) : typeof x.prefix === "string")) &&
    c.credentialSubject && DID.test(c.credentialSubject.sub) && Array.isArray(c.credentialSubject.per);
}

/* ------------------------------------------------------------- Engineer */

/**
 * EngineerCredentialPort for CapAgent sessions (same interface as the
 * native DeleMAS port: issueScopedOrchestratorRoot / revokeRoot).
 */
export function createCapAgentEngineerPort({binding, provider, identities}) {
  const engineer = identities?.engineer, orchestrator = identities?.orchestrator;
  if (!DID.test(engineer ?? "") || !DID.test(orchestrator ?? "")) fail("Engineer/Orchestrator identities required");
  const key = binding.keyGenerate();
  return Object.freeze({
    async issueScopedOrchestratorRoot(input) {
      const snap = structuredClone(input);
      if (!snap || !ID.test(snap.credential_id) || !Number.isSafeInteger(snap.validity_seconds) ||
          snap.validity_seconds < 1) fail("invalid Root parameters");
      const issuedAt = issuanceSeconds(snap.valid_from);
      const expiresAt = issuedAt + snap.validity_seconds;
      const groups = groupPermissions(snap.permissions);
      const c0json = provider.issueRoot(snap.credential_id, expiresAt);
      // C0 is parsed once for all the groups of the bundle (same cap_t for the library).
      const c0 = typeof binding.loadCapability === "function" ? binding.loadCapability(c0json) : c0json;
      const capabilities = groups.map(g => ({
        op: g.op, kind: g.kind, ...(g.kind === "exact" ? {resources: g.resources} : {prefix: g.prefix}),
        cap: binding.derive(key, c0, spec(rootRestrictions(g, {rootId: snap.credential_id, holder: orchestrator}),
          expiresAt, ["derivable", "verifyable"]))
      }));
      return envelope({
        id: snap.credential_id, issuer: engineer, holder: orchestrator, validFrom: issuedAt, expiresAt,
        status: snap.credential_status, permissions: snap.permissions, depth: 0, rootId: snap.credential_id,
        rootHolder: orchestrator, capabilities, commit: binding.capagentCommit, adaptation: binding.capagentPatch
      });
    },
    async revokeRoot(credentialId) {
      if (!ID.test(credentialId ?? "")) fail("invalid Root id");
      provider.withdrawRoot(credentialId);
    }
  });
}

/* ------------------------------------------------------------- wallets */

/**
 * Wallet of one role (Orchestrator or specialist): its own request-signing key
 * and the credentials delegated to it. Same operations as the DeleMAS wallet
 * wire: store_credential, issue_child (Orchestrator), create_presentation.
 */
export class CapAgentWallet {
  #binding; #key; #role; #identities; #store = new Map(); #granularity; #handles = new Map();
  /**
   * `requestGranularity` (trusted configuration, default "grouped"): see
   * encoding.mjs. It changes only how many requests a presentation
   * carries, never which capability covers a permission.
   */
  constructor({binding, role, identities, requestGranularity}) {
    if (!/^[a-z][a-z0-9_-]{0,23}$/u.test(role ?? "") || !DID.test(identities?.[role] ?? "") ||
        !DID.test(identities?.orchestrator ?? "")) fail("invalid wallet identity");
    this.#binding = binding; this.#role = role; this.#identities = Object.freeze({...identities});
    this.#granularity = parseRequestGranularity(requestGranularity);
    this.#key = binding.keyGenerate();
  }
  get identity() { return this.#identities[this.#role]; }
  get requestGranularity() { return this.#granularity; }

  /** Parsed handle of a capability this wallet holds (parsed once; bounded cache). */
  #capability(json) {
    if (typeof this.#binding.loadCapability !== "function") return json;
    let h = this.#handles.get(json);
    if (!h) {
      if (this.#handles.size >= 512) this.#handles.clear();
      h = this.#binding.loadCapability(json);
      this.#handles.set(json, h);
    }
    return h;
  }

  storeCredential({credential}) {
    if (!validEnvelope(credential) || credential.credentialSubject.sub !== this.identity) fail("credential not delegated to this wallet");
    this.#store.set(credential.id, structuredClone(credential));
    return {credential_id: credential.id};
  }

  issueChild(body) {
    if (this.#role !== "orchestrator") fail("only the Orchestrator issues Child credentials");
    const parent = this.#store.get(body?.parent_credential_id);
    if (!parent || parent.capagent.depth !== 0) fail("unknown parent Root");
    const holder = this.#identities[body.delegatee];
    if (!DID.test(holder ?? "") || body.delegatee === "orchestrator" || !ID.test(body.credential_id ?? "") ||
        !Number.isSafeInteger(body.validity_seconds) || body.validity_seconds < 1) fail("invalid Child request");
    const issuedAt = issuanceSeconds(body.valid_from);
    const expiresAt = issuedAt + body.validity_seconds; // the library clamps to the parent
    const plan = planChild(parent.capagent.capabilities, body.permissions);
    const capabilities = plan.map(({parentIndex, group}) => {
      const parentCap = parent.capagent.capabilities[parentIndex];
      return {
        op: group.op, kind: group.kind, ...(group.kind === "exact" ? {resources: group.resources} : {prefix: group.prefix}),
        // Descriptive: whether the parent capability is exact or a prefix grant.
        parent_kind: parentCap.kind,
        cap: this.#binding.derive(this.#key, this.#capability(parentCap.cap),
          spec(childRestrictions(parentCap, group, {childId: body.credential_id, holder}), expiresAt, ["verifyable"]))
      };
    });
    return envelope({
      id: body.credential_id, issuer: this.identity, holder, validFrom: issuedAt, expiresAt,
      status: body.credential_status, permissions: body.permissions, depth: 1,
      rootId: parent.capagent.root_credential_id, rootHolder: parent.capagent.root_holder,
      parentId: parent.id, capabilities, commit: this.#binding.capagentCommit, adaptation: this.#binding.capagentPatch
    });
  }

  createPresentation(body) {
    let cred = this.#store.get(body?.credential_id);
    if (body?.credential !== undefined) {
      // The holder's own credential travels as DATA (as in DeleMAS); bearer semantics.
      if (!validEnvelope(body.credential) || body.credential.id !== body.credential_id ||
          body.credential.credentialSubject.sub !== this.identity) fail("credential not delegated to this wallet");
      cred = body.credential;
    }
    if (!cred) fail("unknown credential");
    const perms = body.disclosed_permissions;
    if (!Array.isArray(perms) || perms.length < 1 || perms.length > 128) fail("invalid disclosure");
    const depth = cred.capagent.depth;
    const ids = depth === 0
      ? {rootId: cred.id, rootHolder: this.identity}
      : {rootId: cred.capagent.root_credential_id, rootHolder: cred.capagent.root_holder, childId: cred.id, childHolder: this.identity};
    const caps = cred.capagent.capabilities;
    const binding = requestBinding(body.audience, body.challenge);
    const coverOf = perms.map(p => {
      const index = caps.findIndex(x => covers(x, p));
      if (index < 0) fail("permission not held");
      return index;
    });
    if (this.#granularity === "per-permission") {
      const requests = perms.map((p, i) =>
        this.#binding.request(this.#key, this.#capability(caps[coverOf[i]].cap), requestParamsBound(p, ids, binding)));
      const presentation = {
        mechanism: BACKEND, version: 1, credential_id: cred.id, root_credential_id: ids.rootId, depth, requests
      };
      return {signed_vp: JSON.stringify(presentation)};
    }
    // grouped: permissions covered by the same capability (hence with the same
    // operation) share one request, up to MAX_GROUPED_PERMISSIONS, i.e. all of
    // them within the DeleMAS bound; different capabilities stay separate.
    const groups = [], open = new Map();
    perms.forEach((p, i) => {
      const c = coverOf[i];
      let g = open.get(c);
      if (!g || g.covers.length >= MAX_GROUPED_PERMISSIONS) { g = {cap: c, covers: []}; open.set(c, g); groups.push(g); }
      g.covers.push(i);
    });
    const requests = groups.map(g => ({
      covers: g.covers,
      request: this.#binding.request(this.#key, this.#capability(caps[g.cap].cap), g.covers.length === 1
        ? requestParamsBound(perms[g.covers[0]], ids, binding)
        : groupedRequestParams(g.covers.map(i => perms[i]), ids, binding))
    }));
    const presentation = {
      mechanism: BACKEND, version: 2, granularity: "grouped", credential_id: cred.id,
      root_credential_id: ids.rootId, depth, requests
    };
    return {signed_vp: JSON.stringify(presentation)};
  }

  /** Dispatch of the DeleMAS wallet wire operations. */
  dispatch(operation, body) {
    switch (operation) {
      case "store_credential": return this.storeCredential(body);
      case "issue_child": return this.issueChild(body);
      case "create_presentation": return this.createPresentation(body);
      default: fail("operation not supported");
    }
  }
}
