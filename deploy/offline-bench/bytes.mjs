/**
 * Byte breakdown of serialized credentials and evidence (offline analysis).
 *
 * The categories partition the measured object EXACTLY (they sum to its
 * byte length): every serialized value is assigned to one category, and the
 * remainder is JSON structure (keys, quotes, brackets, separators) or
 * transport encoding (base64url of a JWS, hexadecimal of library buffers,
 * escaping of JSON strings embedded in JSON). Where a value is an encoding of
 * binary cryptographic material, its raw size is reported separately as
 * `raw_*` (derived, not part of the partition).
 */
const b = s => Buffer.byteLength(s, "utf8");
const j = v => b(JSON.stringify(v));
const add = (acc, k, v) => { acc[k] = (acc[k] ?? 0) + v; };

/** Raw length of a multibase/base64url string value (null if not decodable). */
function rawLen(s) {
  if (typeof s !== "string" || !s) return null;
  const body = s[0] === "u" ? s.slice(1) : s;
  if (!/^[A-Za-z0-9_-]+$/u.test(body)) return null;
  return Buffer.from(body, "base64url").length;
}

/** DeleMAS compact-JWS VP: partition + raw cryptographic sizes + ancestor counts. */
export function delemasEvidence(jws) {
  const [h, p, s] = jws.split(".");
  const json = Buffer.from(p, "base64url").toString("utf8");
  const vp = JSON.parse(json);
  const out = {total: b(jws)};
  const cat = {};
  add(cat, "jws_header_and_separators", b(h) + 2);
  add(cat, "holder_signature", b(s));
  add(cat, "base64url_expansion", b(p) - b(json));
  const raw = {raw_holder_signature: Buffer.from(s, "base64url").length};
  // VP-level fields
  for (const k of ["@context", "type"]) add(cat, "context_and_type", j(vp[k]));
  for (const k of ["holder", "audience", "challenge"]) add(cat, "request_binding_and_holder", j(vp[k]));
  const vc = vp.verifiableCredential[0];
  for (const k of ["@context", "type"]) add(cat, "context_and_type", j(vc[k]));
  for (const k of ["id", "issuer", "validFrom", "validUntil", "credentialStatus"]) if (k in vc) add(cat, "credential_metadata", j(vc[k]));
  const cs = vc.credentialSubject;
  const subject = (o, prefix) => {
    for (const [k, v] of Object.entries(o)) {
      if (k === "hierarchy") continue;
      if (k === "av") { add(cat, prefix + "accumulator", j(v)); add(raw, "raw_accumulators", rawLen(v) ?? 0); }
      else if (k === "ias") { add(cat, prefix + "issuer_signature", j(v)); add(raw, "raw_issuer_signatures", rawLen(v) ?? 0); }
      else if (k === "mw") { add(cat, prefix + "witnesses", j(v)); add(raw, "raw_witnesses", rawLen(v) ?? 0); }
      else if (k === "pw") { add(cat, prefix + "witnesses", j(v)); for (const w of v) add(raw, "raw_witnesses", rawLen(w) ?? 0); }
      else if (k === "per" || k === "pp") add(cat, prefix + "permissions", j(v));
      else add(cat, prefix + "subject_metadata", j(v));
    }
  };
  subject(cs, "leaf_");
  const hierarchy = cs.hierarchy ?? [];
  for (const e of hierarchy) subject(e, "ancestor_");
  const valueBytes = Object.values(cat).reduce((x, y) => x + y, 0) - cat.jws_header_and_separators - cat.holder_signature - cat.base64url_expansion;
  cat.json_structure = b(json) - valueBytes;
  out.categories = cat;
  out.raw = raw;
  out.counts = {
    hierarchy_levels: hierarchy.length,
    leaf_permissions: (cs.per ?? []).length,
    ancestor_permission_objects: hierarchy.reduce((x, e) => x + (e.pp ?? []).length, 0),
    witnesses: (cs.pw ?? []).length + (cs.mw ? 1 : 0) + hierarchy.reduce((x, e) => x + (e.pw ?? []).length + (e.mw ? 1 : 0), 0),
    resource_chars: (cs.per ?? []).reduce((x, q) => x + q.resource.length, 0)
  };
  return out;
}

/** DeleMAS credential JSON (serde): partition by the same categories. */
export function delemasCredential(text) {
  const vc = JSON.parse(text);
  const cat = {};
  for (const k of ["@context", "type"]) add(cat, "context_and_type", j(vc[k]));
  for (const k of ["id", "issuer", "validFrom", "validUntil", "credentialStatus"]) if (k in vc) add(cat, "credential_metadata", j(vc[k]));
  const cs = vc.credentialSubject;
  const subject = (o, prefix) => {
    for (const [k, v] of Object.entries(o)) {
      if (k === "hierarchy") continue;
      const c = k === "av" ? "accumulator" : k === "ias" ? "issuer_signature" : (k === "mw" || k === "pw") ? "witnesses"
        : (k === "per" || k === "pp") ? "permissions" : "subject_metadata";
      add(cat, prefix + c, j(v));
    }
  };
  subject(cs, "leaf_");
  for (const e of cs.hierarchy ?? []) subject(e, "ancestor_");
  cat.json_structure = b(text) - Object.values(cat).reduce((x, y) => x + y, 0);
  return {total: b(text), categories: cat};
}

/* ------------------------------------------------------------- CapAgent */

const MODE = {1: "lock", 2: "bitmap", 3: "prefix", 4: "whitelist", 5: "blacklist"};
const KEYCAT = {1: "operation", 2: "resource_tokens", 3: "resource_prefixes", 4: "identification_locks", 5: "identification_locks",
  6: "identification_locks", 7: "identification_locks", 255: "parameter_name_map"};

/** One library cap_info wire buffer (hex): signature(64) | expires(8) | flags(4) | n | (key mode len value)*. */
function capInfo(hex, cat, raw) {
  const buf = Buffer.from(hex, "hex");
  // the hex text counts twice its raw bytes; categories are attributed in TEXT bytes (x2)
  add(cat, "chain_signatures", 2 * 64);
  add(cat, "chain_expiry_flags_counts", 2 * (8 + 4 + 1));
  add(raw, "raw_chain_signatures", 64);
  let off = 77;
  const n = buf[76];
  for (let i = 0; i < n; i++) {
    const key = buf[off], len = buf[off + 2];
    add(cat, "restriction_headers", 2 * 3);
    add(cat, "restriction_" + (KEYCAT[key] ?? "other"), 2 * len);
    off += 3 + len;
  }
  if (off !== buf.length) add(cat, "chain_unparsed", 2 * (buf.length - off));
}

/** One library request JSON (cap_request_to_json): content bytes per category, the rest is JSON structure. */
function requestParts(text, cat, raw) {
  const r = JSON.parse(text);
  let attributed = 0;
  const text_ = v => typeof v === "string" ? v : String(v);
  for (const [k, v] of Object.entries(r)) {
    if (Array.isArray(v)) { for (const hex of v) { capInfo(hex, cat, raw); attributed += hex.length; } continue; }
    if (v && typeof v === "object") {
      for (const [kk, vv] of Object.entries(v)) {
        const c = kk === "signature" ? "request_signature" : kk === "uid" ? "request_uid"
          : kk === "params_hash" ? "request_params_hash" : "request_expiry";
        add(cat, c, text_(vv).length); attributed += text_(vv).length;
        if (kk === "signature") add(raw, "raw_request_signature", text_(vv).length / 2);
      }
      continue;
    }
    const c = k === "key" ? "request_key" : k === "parent_key_hash" ? "request_parent_key_hash" : "request_other";
    add(cat, c, text_(v).length); attributed += text_(v).length;
    if (k === "key") add(raw, "raw_request_key", text_(v).length / 2);
  }
  add(cat, "json_structure", b(text) - attributed);
}

/** CapAgent presentation envelope (version 1 or 2) with embedded request JSON strings. */
export function capagentEvidence(text) {
  const env = JSON.parse(text);
  const cat = {}, raw = {};
  const entries = env.version === 2 ? env.requests.map(r => r.request) : env.requests;
  let embedded = 0;
  for (const req of entries) { requestParts(req, cat, raw); embedded += b(req); }
  // escaping of the request JSON embedded as JSON strings + the adapter envelope
  const escaped = entries.reduce((x, r) => x + j(r), 0);
  add(cat, "json_string_escaping", escaped - embedded - 2 * entries.length);
  add(cat, "json_structure", 2 * entries.length);
  const envelopeOnly = b(text) - escaped;
  add(cat, "adapter_envelope", envelopeOnly);
  // hex expansion: half of every hex-encoded text byte (already inside the categories above)
  const hexText = Object.entries(cat).filter(([k]) => k.startsWith("chain_") || k.startsWith("restriction_") ||
    ["request_key", "request_parent_key_hash", "request_signature", "request_uid", "request_params_hash"].includes(k))
    .reduce((x, [, v]) => x + v, 0);
  // Hex encodes every binary byte as two characters: half of that text is encoding expansion.
  return {total: b(text), categories: cat, raw: {...raw, raw_hex_encoded_material: hexText / 2},
    derived: {hex_expansion_within_categories: hexText / 2}, counts: {requests: entries.length}};
}

/** CapAgent credential envelope (adapter) with library capability JSON. */
export function capagentCredential(text) {
  const c = JSON.parse(text);
  const cat = {};
  const caps = c.capagent.capabilities;
  let capText = 0;
  for (const x of caps) capText += j(x.cap);
  add(cat, "library_capabilities", capText);
  add(cat, "adapter_capability_descriptors", caps.reduce((s, x) => s + j({...x, cap: undefined}), 0));
  add(cat, "adapter_permission_list", j(c.credentialSubject.per));
  cat.adapter_envelope_other = b(text) - Object.values(cat).reduce((x, y) => x + y, 0);
  return {total: b(text), categories: cat, counts: {capabilities: caps.length}};
}
