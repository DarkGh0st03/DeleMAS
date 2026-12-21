/**
 * Controlled offline campaign, CapAgent side (levels L0 and L1, plus the
 * Gateway verifier in process). Original library through the Node-API
 * binding; the integration adapter of packages/capagent-mechanism.
 *
 * Layers (column `layer`):
 *   native         C time inside the binding: library operation plus the
 *                  library's own JSON parsing/serialization (lastTimings(),
 *                  deserialize_ns, cap_verify_ns)
 *   native-core    the library operation alone (cap_generate/derive/request/verify)
 *   binding        the Node-API calls as seen from JavaScript (marshalling included)
 *   adapter        Engineer port / wallet operations (encoding, envelope, handles)
 *   gateway-verifier  CapAgentVerifier.verifyMultiple: parameters, binding,
 *                  depth check, uid replay registry (no HTTP, no OPA)
 *   legacy-binding (E9) the pre-14/12/2026 verification path: root JSON parsed
 *                  per request and a second parse of each request (inspect)
 *   native-chain   depth campaigns: the same library operations on a chain of
 *                  d+2 nodes built with the adapter's restriction encoding but
 *                  WITHOUT the adapter's Root/Child identification locks (they
 *                  exist for depth 0 and 1 only); binding layer.
 */
import {writeFileSync, appendFileSync, existsSync, mkdirSync} from "node:fs";
import {join} from "node:path";
import {
  CapAgentProvider, CapAgentWallet, createCapAgentEngineerPort, loadCapAgentBinding
} from "../../poc/packages/capagent-mechanism/src/mechanism.mjs";
import {
  NAME_MAP, KEY, groupPermissions, planChild, covers, requestBinding, requestParamsBound,
  groupedRequestParams, requestParams, MAX_GROUPED_PERMISSIONS, exactResourceValue, scopeForm, GROUPED_RES
} from "../../poc/packages/capagent-mechanism/src/encoding.mjs";
import {CapAgentVerifier} from "../../poc/apps/gateway/src/capagent-verifier.ts";

const AUD = "cloud-access-gateway";
const HEADER = "point_id,configuration,level,layer,operation,metric,rep,value,unit,status,note\n";
const status = {type: "BitstringStatusListEntry", statusPurpose: "revocation", statusListIndex: "1", statusListCredential: "x"};
const ids = {engineer: "did:example:engineer", orchestrator: "did:example:orchestrator", backend: "did:example:backend"};
const nowUs = () => Number(process.hrtime.bigint()) / 1000;
const bytes = s => Buffer.byteLength(s, "utf8");
const clean = s => String(s ?? "").replace(/[,\n]/gu, ";").slice(0, 160);

class Out {
  constructor(path) {
    this.path = path;
    if (!existsSync(path)) writeFileSync(path, HEADER);
    this.buf = [];
  }
  row(point, configuration, level, layer, operation, metric, rep, value, unit, st = "ok", note = "") {
    const v = value === null || value === undefined ? "" : Number(value).toFixed(3);
    this.buf.push([point, configuration, level, layer, operation, metric, rep, v, unit, st, clean(note)].join(","));
    if (this.buf.length > 2000) this.flush();
  }
  flush() { if (this.buf.length) appendFileSync(this.path, this.buf.join("\n") + "\n"); this.buf = []; }
}

/** Sum of native timings over the calls of one operation (L0), via lastTimings(). */
function instrumented(binding) {
  const acc = {};
  const wrap = name => (...args) => {
    const r = binding[name](...args);
    const t = binding.lastTimings();
    const a = acc[name] ??= {calls: 0, parse: 0, core: 0, serialize: 0};
    a.calls++; a.parse += t.parse_ns / 1000; a.core += t.core_ns / 1000; a.serialize += t.serialize_ns / 1000;
    return r;
  };
  const b = Object.create(binding);
  for (const f of ["generate", "derive", "request", "verify", "loadCapability"]) b[f] = wrap(f);
  b.capagentCommit = binding.capagentCommit;
  return {b, acc, reset() { for (const k of Object.keys(acc)) delete acc[k]; }};
}

function emitNative(out, point, conf, rep, op, acc, names) {
  for (const n of names) {
    const a = acc[n];
    if (!a) continue;
    out.row(point, conf, "L0", "native-core", `${op}:${n}`, "time", rep, a.core, "us");
    out.row(point, conf, "L0", "native", `${op}:${n}`, "time", rep, a.core + a.parse + a.serialize, "us", "ok", "core + C JSON parse/serialize");
    out.row(point, conf, "L0", "native", `${op}:${n}:calls`, "count", rep, a.calls, "count");
  }
}

/* ----------------------------------------------- adapter path (d <= 1) */

async function adapterPoint(binding, point, granularity, out, samples) {
  const conf = "capagent-" + granularity;
  const {levels, requested} = point.workload;
  const d = levels.length - 1;
  const layers = point.layers === "all";
  const provider = new CapAgentProvider(binding);
  const engineer = createCapAgentEngineerPort({binding, provider, identities: ids});
  const orch = new CapAgentWallet({binding, role: "orchestrator", identities: ids, requestGranularity: granularity});
  const leafWallet = d === 0 ? orch : new CapAgentWallet({binding, role: "backend", identities: ids, requestGranularity: granularity});
  const presenter = d === 0 ? "orchestrator" : "backend";
  const verifierSamples = [];
  const verifier = new CapAgentVerifier(binding, provider, ids,
    {requestGranularity: granularity, timing: {record: s => verifierSamples.push(s)}});
  const ins = instrumented(binding);
  // L0 replicas use their own provider/port/wallet over the instrumented binding.
  const provider0 = new CapAgentProvider(ins.b);
  const engineer0 = createCapAgentEngineerPort({binding: ins.b, provider: provider0, identities: ids});
  const orch0 = new CapAgentWallet({binding: ins.b, role: "orchestrator", identities: ids, requestGranularity: granularity});
  const leaf0 = d === 0 ? orch0 : new CapAgentWallet({binding: ins.b, role: "backend", identities: ids, requestGranularity: granularity});
  for (let rep = -point.warmup; rep < point.reps; rep++) {
    const rootId = `root-${point.id}-${rep + 1000}`.replace(/[^A-Za-z0-9._:-]/gu, "-");
    let t = nowUs();
    const root = await engineer.issueScopedOrchestratorRoot({credential_id: rootId, validity_seconds: 3600,
      credential_status: status, permissions: levels[0]});
    const issueRoot = nowUs() - t;
    orch.storeCredential({credential: root});
    let cred = root, issueChild = null;
    if (d === 1) {
      t = nowUs();
      cred = orch.issueChild({parent_credential_id: rootId, credential_id: rootId + "-c", delegatee: "backend",
        validity_seconds: 1800, credential_status: status, permissions: levels[1]});
      issueChild = nowUs() - t;
    }
    const challenge = `ch-${point.id}-${rep}`;
    t = nowUs();
    const vp = leafWallet.createPresentation({credential_id: cred.id, credential: d ? cred : undefined,
      disclosed_permissions: requested, audience: AUD, challenge}).signed_vp;
    const present = nowUs() - t;
    // Gateway verifier (in process): parameters, binding, depth, replay registry.
    verifierSamples.length = 0;
    t = nowUs();
    let st = "ok", note = "";
    try {
      await verifier.verifyMultiple({presenter, audience: AUD, challenge, required_permissions: requested, signed_vp: vp});
    } catch (e) { st = "failed"; note = e?.message ?? e; }
    const gw = nowUs() - t;
    // Binding layer: the same requests, verified directly (parameters prebuilt).
    const pres = JSON.parse(vp);
    const pids = d === 0 ? {rootId, rootHolder: ids.orchestrator}
      : {rootId, rootHolder: ids.orchestrator, childId: cred.id, childHolder: ids.backend};
    const bound = requestBinding(AUD, challenge);
    const reqs = pres.version === 1 ? pres.requests.map((r, i) => ({request: r, covers: [i]})) : pres.requests;
    const params = reqs.map(r => r.covers.length === 1 ? requestParamsBound(requested[r.covers[0]], pids, bound)
      : groupedRequestParams(r.covers.map(i => requested[i]), pids, bound));
    const rootHandle = provider.rootHandleFor(rootId);
    let capC = 0, deser = 0, bst = "ok";
    t = nowUs();
    for (let i = 0; i < reqs.length; i++) {
      const v = binding.verify(rootHandle, reqs[i].request, params[i], true);
      capC += v.cap_verify_ns / 1000; deser += v.deserialize_ns / 1000;
      if (v.status !== 0) bst = "failed";
    }
    const bindingUs = nowUs() - t;
    let legacy = null;
    if (layers) {
      const c0 = provider.rootFor(rootId);
      t = nowUs();
      for (let i = 0; i < reqs.length; i++) {
        const p = reqs[i].covers.length === 1 ? requestParams(requested[reqs[i].covers[0]], pids, AUD, challenge) : params[i];
        binding.verify(c0, reqs[i].request, p, true);
        binding.inspect(reqs[i].request, true);
      }
      legacy = nowUs() - t;
    }
    // L0 replica (instrumented binding; not part of the L1 timings above).
    ins.reset();
    const r0 = await engineer0.issueScopedOrchestratorRoot({credential_id: rootId, validity_seconds: 3600,
      credential_status: status, permissions: levels[0]});
    const accRoot = structuredClone(ins.acc); ins.reset();
    orch0.storeCredential({credential: r0});
    let c0cred = r0, accChild = null;
    if (d === 1) {
      c0cred = orch0.issueChild({parent_credential_id: rootId, credential_id: rootId + "-c", delegatee: "backend",
        validity_seconds: 1800, credential_status: status, permissions: levels[1]});
      accChild = structuredClone(ins.acc); ins.reset();
    }
    leaf0.createPresentation({credential_id: c0cred.id, credential: d ? c0cred : undefined,
      disclosed_permissions: requested, audience: AUD, challenge: challenge + "-l0"});
    const accPresent = structuredClone(ins.acc);
    // One event-loop turn outside the timed sections: the handles that the
    // mechanism objects parsed in this repetition are freed by deferred
    // Node-API finalizers, which never run while the loop only awaits settled
    // promises (defect D-1).
    await new Promise(resolve => setImmediate(resolve));
    if (rep < 0) continue;
    if (rep === 0) {
      writeFileSync(join(samples, `${point.id}.${conf}.evidence.json`), vp);
      writeFileSync(join(samples, `${point.id}.${conf}.leaf.credential.json`), JSON.stringify(cred));
    }
    const capBytes = c => c.capagent.capabilities.reduce((s, x) => s + bytes(x.cap), 0);
    out.row(point.id, conf, "L1", "adapter", "issue_root", "time", rep, issueRoot, "us", "ok", "includes provider C0 generation");
    out.row(point.id, conf, "L1", "adapter", "credential_bytes_level_0", "bytes", rep, bytes(JSON.stringify(root)), "bytes", "ok", "adapter envelope");
    out.row(point.id, conf, "L1", "native", "capability_bytes_level_0", "bytes", rep, capBytes(root), "bytes", "ok", "library JSON of the capabilities");
    out.row(point.id, conf, "L1", "adapter", "capabilities_level_0", "count", rep, root.capagent.capabilities.length, "count");
    emitNative(out, point.id, conf, rep, "issue_root", accRoot, ["generate", "derive"]);
    if (d === 1) {
      out.row(point.id, conf, "L1", "adapter", "issue_level_1", "time", rep, issueChild, "us");
      out.row(point.id, conf, "L1", "adapter", "credential_bytes_level_1", "bytes", rep, bytes(JSON.stringify(cred)), "bytes", "ok", "adapter envelope");
      out.row(point.id, conf, "L1", "native", "capability_bytes_level_1", "bytes", rep, capBytes(cred), "bytes", "ok", "library JSON of the capabilities");
      out.row(point.id, conf, "L1", "adapter", "capabilities_level_1", "count", rep, cred.capagent.capabilities.length, "count");
      emitNative(out, point.id, conf, rep, "issue_level_1", accChild, ["derive", "loadCapability"]);
    }
    out.row(point.id, conf, "L1", "adapter", "present", "time", rep, present, "us");
    emitNative(out, point.id, conf, rep, "present", accPresent, ["request", "loadCapability"]);
    out.row(point.id, conf, "L1", "adapter", "evidence_bytes", "bytes", rep, bytes(vp), "bytes", "ok", "presentation envelope with library request JSON");
    out.row(point.id, conf, "L1", "native", "request_bytes", "bytes", rep,
      reqs.reduce((s, r) => s + bytes(r.request), 0), "bytes", "ok", "library JSON of the requests");
    out.row(point.id, conf, "L1", "adapter", "requests", "count", rep, reqs.length, "count", "ok", "native verification operations");
    out.row(point.id, conf, "L2", "gateway-verifier", "verify", "time", rep, gw, "us", st, note || "in process; no HTTP/OPA");
    const s = verifierSamples[0];
    if (s) for (const k of ["parse_us", "verify_us", "binding_us", "deserialize_us", "cap_verify_us", "replay_us"])
      out.row(point.id, conf, "L2", "gateway-verifier", `verify:${k.replace(/_us$/u, "")}`, "time", rep, s[k], "us", st, "verifier perimeter (nested)");
    out.row(point.id, conf, "L1", "binding", "verify", "time", rep, bindingUs, "us", bst);
    out.row(point.id, conf, "L0", "native-core", "verify:cap_verify", "time", rep, capC, "us", bst);
    out.row(point.id, conf, "L0", "native", "verify", "time", rep, capC + deser, "us", bst, "cap_verify + C deserialization of request and parameters");
    if (legacy !== null)
      out.row(point.id, conf, "L1", "legacy-binding", "verify", "time", rep, legacy, "us", "ok", "root JSON parsed per request + inspect (before 14/12/2026)");
  }
  out.flush();
}

/* ----------------------------------------------- native chain (any d) */

/** Frees a capability handle now when the binding supports it (defect D-1:
 * otherwise the native memory waits for a garbage collection, and handles
 * parsed later get fresh pages, which inflated loadCapability timings). */
const release = (binding, h) => { if (typeof binding.releaseCapability === "function" && h && typeof h === "object") binding.releaseCapability(h); };

const chainRestrictions = (group, parentGroup) => {
  if (!parentGroup) return [{key: KEY.op, mode: "lock", value: group.op},
    group.kind === "exact" ? {key: KEY.rid, mode: "whitelist", value: group.resources.join(";")} : {key: KEY.res, mode: "prefix", value: group.prefix}];
  if (group.kind === "exact") return [{key: KEY.rid, mode: "whitelist", value: group.resources.join(";")}];
  return [{key: KEY.res, mode: "prefix", value: group.prefix}];
};
/** Request parameters of the native chain: the adapter's op/rid/res and request binding, no id locks. */
const nativeParams = (perms, bound) => perms.length === 1
  ? `op=${perms[0].operation};rid=${exactResourceValue(perms[0].resource)};res=${scopeForm(perms[0].resource)};aud=${bound.aud};chal=${bound.chal}`
  : `op=${perms[0].operation};rid=${perms.map(p => exactResourceValue(p.resource)).join(",")};res=${GROUPED_RES};aud=${bound.aud};chal=${bound.chal}`;

function nativeChainPoint(binding, point, granularity, out) {
  const conf = "capagent-" + granularity;
  const {levels, requested} = point.workload;
  const d = levels.length - 1;
  const exp = () => Math.floor(Date.now() / 1000) + 3600;
  const spec = (r, flags) => JSON.stringify({expires_at: exp(), flags, restrictions: r});
  const keys = Array.from({length: d + 2}, () => binding.keyGenerate());
  for (let rep = -point.warmup; rep < point.reps; rep++) {
    let t = nowUs();
    const c0 = binding.generate(keys[0], spec([{key: KEY.names, mode: "lock", value: NAME_MAP}], ["derivable", "verifyable"]), "bench");
    const gen = nowUs() - t;
    const h0 = binding.loadCapability(c0);
    let bundle = null, kinds = [];
    const levelUs = [], levelBytes = [], levelCaps = [];
    let failed = null;
    for (let j = 0; j <= d && !failed; j++) {
      const flags = j < d ? ["derivable", "verifyable"] : ["verifyable"];
      const parents = []; // parent handles parsed for this level (released after timing; defect D-1)
      try {
        t = nowUs();
        if (j === 0) {
          const groups = groupPermissions(levels[0]);
          bundle = groups.map(g => ({...g, cap: binding.derive(keys[1], h0, spec(chainRestrictions(g, null), flags))}));
          kinds = groups.map(g => g.kind === "exact");
        } else {
          const plan = planChild(bundle, levels[j]);
          const next = plan.map(({parentIndex, group}) => {
            const parent = binding.loadCapability(bundle[parentIndex].cap);
            parents.push(parent);
            return {...group, exactChain: kinds[parentIndex] && group.kind === "exact",
              cap: binding.derive(keys[j + 1], parent, spec(chainRestrictions(group, bundle[parentIndex]), flags))};
          });
          kinds = next.map(x => x.exactChain);
          bundle = next;
        }
        levelUs.push(nowUs() - t);
        levelBytes.push(bundle.reduce((s, x) => s + bytes(x.cap), 0));
        levelCaps.push(bundle.length);
      } catch (e) { failed = e?.message ?? String(e); }
      finally { for (const h of parents) release(binding, h); }
    }
    if (failed) {
      release(binding, h0);
      if (rep >= 0) out.row(point.id, conf, "L1", "native-chain", "point", "status", rep, null, "", "failed", failed);
      continue;
    }
    // presentation of the leaf (holder d)
    const challenge = `nc-${point.id}-${rep}`;
    const bound = requestBinding(AUD, challenge);
    const coverOf = requested.map(p => bundle.findIndex(x => covers(x, p)));
    const groups = [];
    if (granularity === "grouped") {
      const open = new Map();
      requested.forEach((p, i) => {
        const c = coverOf[i];
        if (!kinds[c]) { groups.push([i]); return; }
        let g = open.get(c);
        if (!g || g.length >= MAX_GROUPED_PERMISSIONS) { g = []; open.set(c, g); groups.push(g); }
        g.push(i);
      });
    } else requested.forEach((_, i) => groups.push([i]));
    t = nowUs();
    const leafHandles = new Map();
    const reqs = groups.map(g => {
      const c = coverOf[g[0]];
      if (!leafHandles.has(c)) leafHandles.set(c, binding.loadCapability(bundle[c].cap));
      return binding.request(keys[d + 1], leafHandles.get(c), nativeParams(g.map(i => requested[i]), bound));
    });
    const present = nowUs() - t;
    let capC = 0, st = "ok";
    t = nowUs();
    for (let i = 0; i < reqs.length; i++) {
      const v = binding.verify(h0, reqs[i], nativeParams(groups[i].map(x => requested[x]), bound), true);
      capC += v.cap_verify_ns / 1000;
      if (v.status !== 0 || v.depth !== d + 2) st = "failed";
    }
    const verify = nowUs() - t;
    // Handles of this repetition are freed outside the timed sections (defect D-1).
    for (const h of leafHandles.values()) release(binding, h);
    release(binding, h0);
    if (rep < 0) continue;
    out.row(point.id, conf, "L1", "native-chain", "generate_c0", "time", rep, gen, "us");
    levelUs.forEach((v, j) => {
      out.row(point.id, conf, "L1", "native-chain", j === 0 ? "issue_root" : `issue_level_${j}`, "time", rep, v, "us");
      out.row(point.id, conf, "L1", "native-chain", `capability_bytes_level_${j}`, "bytes", rep, levelBytes[j], "bytes");
      out.row(point.id, conf, "L1", "native-chain", `capabilities_level_${j}`, "count", rep, levelCaps[j], "count");
    });
    out.row(point.id, conf, "L1", "native-chain", "present", "time", rep, present, "us");
    out.row(point.id, conf, "L1", "native-chain", "request_bytes", "bytes", rep, reqs.reduce((s, r) => s + bytes(r), 0), "bytes", "ok", "library JSON of the requests");
    out.row(point.id, conf, "L1", "native-chain", "requests", "count", rep, reqs.length, "count");
    out.row(point.id, conf, "L1", "native-chain", "verify", "time", rep, verify, "us", st);
    out.row(point.id, conf, "L0", "native-core", "verify:cap_verify(native-chain)", "time", rep, capC, "us", st);
  }
  out.flush();
}

/** Runs the CapAgent configurations of the given points; returns unsupported entries. */
export async function runCapAgent(points, {outDir, configurations, nativeAddon}) {
  const binding = loadCapAgentBinding(nativeAddon);
  const samples = join(outDir, "samples");
  mkdirSync(samples, {recursive: true});
  const out = new Out(join(outDir, "capagent-raw.csv"));
  const unsupported = [];
  for (const point of points) {
    for (const granularity of ["per-permission", "grouped"]) {
      const conf = "capagent-" + granularity;
      if (!configurations.includes(conf)) continue;
      if (point.configurations && !point.configurations.includes(conf)) {
        unsupported.push({point_id: point.id, configuration: conf, layer: "all", reason: "campaign is DeleMAS-only (infrastructure)"});
        continue;
      }
      const d = point.workload.levels.length - 1;
      const started = Date.now();
      if (d <= 1) await adapterPoint(binding, point, granularity, out, samples);
      else unsupported.push({point_id: point.id, configuration: conf, layer: "adapter",
        reason: "the integration adapter binds Root/Child identification locks for depth 0 and 1 only (operational depth policy); measured at the native-chain layer"});
      if (point.nativeChain) nativeChainPoint(binding, point, granularity, out);
      process.stderr.write(`${conf} ${point.id} ${((Date.now() - started) / 1000).toFixed(1)}s\n`);
    }
  }
  out.flush();
  return unsupported;
}
