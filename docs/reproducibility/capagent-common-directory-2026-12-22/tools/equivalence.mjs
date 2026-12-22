/**
 * Differential validation of grouped CapAgent requests with a common directory.
 *
 *   node --experimental-strip-types equivalence.mjs [--seed N] [--groups N] [--out FILE]
 *
 * For random delegation chains and random resource sets of one operation, three
 * decisions are compared, all through the Gateway's CapAgentVerifier and the
 * CapAgent library:
 *   grouped     one request for the whole set (rid list, common directory);
 *   individual  one request per resource (per-permission configuration);
 *               the set is accepted iff every request is;
 *   oracle      containment computed here on parsed URIs, without the adapter's
 *               scope functions (independent of the code under test).
 * Capabilities are derived directly with the binding, so the wallet's own
 * filter does not hide unauthorized sets, and delegators may be dishonest
 * (whitelists outside the inherited prefix, a prefix that ends inside a path
 * segment). Exit status 1 if a grouped set is accepted while an individual
 * request is refused, or if decisions differ on a chain that this adapter can
 * issue. The generator is seeded (mulberry32); keys and nonces are random and
 * do not affect decisions.
 */
import {writeFileSync} from "node:fs";
import {dirname, join} from "node:path";
import {fileURLToPath} from "node:url";
const REPO = join(dirname(fileURLToPath(import.meta.url)), "../../../..");
const M = await import(join(REPO, "poc/packages/capagent-mechanism/src/mechanism.mjs"));
const E = await import(join(REPO, "poc/packages/capagent-mechanism/src/encoding.mjs"));
const {CapAgentVerifier} = await import(join(REPO, "poc/apps/gateway/src/capagent-verifier.ts"));

const opt = (k, d) => { const i = process.argv.indexOf("--" + k); return i > 0 ? process.argv[i + 1] : d; };
const SEED = Number(opt("seed", 20261222)), GROUPS = Number(opt("groups", 12000)), OUT = opt("out", null);
let s = SEED >>> 0;
const rnd = () => { s = (s + 0x6D2B79F5) >>> 0; let t = s; t = Math.imul(t ^ (t >>> 15), t | 1); t ^= t + Math.imul(t ^ (t >>> 7), t | 61); return ((t ^ (t >>> 14)) >>> 0) / 4294967296; };
const int = n => Math.floor(rnd() * n), pick = a => a[int(a.length)];
const sample = (a, n) => { const c = [...a]; for (let i = c.length - 1; i > 0; i--) { const j = int(i + 1); [c[i], c[j]] = [c[j], c[i]]; } return c.slice(0, Math.min(n, c.length)); };

const ids = {engineer: "did:example:engineer", orchestrator: "did:example:orchestrator", backend: "did:example:backend"};
const REPOS = ["gitea://gitea.local/acme/app/branches/feature%2Fs-1", "gitea://gitea.local/acme/app/branches/feature%2Fs-10",
  "gitea://gitea.local/acme/app2/branches/feature%2Fs-1", "gitea://gitea.other/acme/app/branches/feature%2Fs-1"];
const HOME = REPOS[0];
// Nested, sibling and textually similar directories; files in the root and directly under directories.
const DIRS = ["", "src", "src/server", "src/server/routes", "src/client", "src-old", "src-old/server", "srcs", "docs", "tests", "tests/unit"];
const NAMES = ["a.ts", "a.tsx", "b.ts", "index.js", "server"];
const fileUri = (r, d, n) => `${r}/files/${d ? d + "/" : ""}${n}`;
const dirUri = (r, d) => `${r}/directories${d ? "/" + d : ""}`;
const FILES = DIRS.flatMap(d => NAMES.map(n => fileUri(HOME, d, n)));
const EXTRA = [...REPOS.slice(1).flatMap(r => [fileUri(r, "src", "a.ts"), fileUri(r, "src/server", "b.ts")]),
  HOME, "gitea://gitea.local/acme/app", // no hierarchical form
  `${HOME}/files/src/server%2Fa.ts`, `${HOME}/files/src%2F..%2Fdocs/a.ts`, // encoded separators: not canonical
  ...DIRS.map(d => dirUri(HOME, d))];

/* ---- oracle: independent of encoding.mjs */
const parse = u => { const m = /^(gitea:\/\/[^/]+\/[^/]+\/[^/]+\/branches\/[^/]+)\/(files|directories)(?:\/(.+))?$/u.exec(u);
  if (!m || (m[2] === "files" && !m[3]) || (m[3] ?? "").includes("%")) return null;
  const seg = m[3] ? m[3].split("/") : [];
  return {repo: m[1], seg, within: m[2] === "files" ? seg.slice(0, -1) : seg}; };
// `within` is the directory of a file: a file is covered when that directory is
// the granted one or lies below it. A file whose own path equals the granted
// directory is therefore outside (it cannot coexist with it in a Git tree).
const inside = (dir, u) => { const d = parse(dir), x = parse(u); return !!x && x.repo === d.repo && x.within.length >= d.seg.length && d.seg.every((v, i) => x.within[i] === v); };
const allowed = (rules, u) => rules.every(r => r.exact ? r.exact.includes(u) : inside(r.dir, u));

/* ---- chains: depth-0 restriction, depth-1 restriction */
const under = d => FILES.filter(f => inside(d, f));
const CHAINS = {
  "exact (Root)": () => [{exact: sample(FILES, 2 + int(12))}],
  "exact > exact": () => { const a = sample([...FILES, ...EXTRA], 4 + int(12)); return [{exact: a}, {exact: sample(a, 1 + int(a.length))}]; },
  "prefix (Root)": () => [{dir: dirUri(HOME, pick(DIRS))}],
  "prefix > exact": () => { const d = dirUri(HOME, pick(DIRS)); return [{dir: d}, {exact: sample(under(d), 1 + int(8))}]; },
  "prefix > prefix": () => { const d = pick(DIRS); return [{dir: dirUri(HOME, d)}, {dir: dirUri(HOME, pick(DIRS.filter(x => inside(dirUri(HOME, d), dirUri(HOME, x)))))}]; },
  "prefix > prefix + exact": () => { const d = pick(DIRS), c = pick(DIRS.filter(x => inside(dirUri(HOME, d), dirUri(HOME, x)))); return [{dir: dirUri(HOME, d)}, {dir: dirUri(HOME, c), exact2: sample(under(dirUri(HOME, c)), 1 + int(8))}]; },
  "dishonest delegator: whitelist beyond the prefix": () => [{dir: dirUri(HOME, pick(DIRS.slice(1)))}, {exact: sample([...FILES, ...EXTRA], 3 + int(12))}],
  "prefix ending inside a segment (not issued by the adapter)": () => [{raw: `${HOME}/~/${pick(["src", "src/ser", "s", "docs/a", "tests/unit"])}`}]
};
const restriction = r => [
  ...(r.exact ?? r.exact2 ? [{key: E.KEY.rid, mode: "whitelist", value: (r.exact ?? r.exact2).join(";")}] : []),
  ...(r.dir ? [{key: E.KEY.res, mode: "prefix", value: E.scopeForm(r.dir)}] : []),
  ...(r.raw ? [{key: E.KEY.res, mode: "prefix", value: r.raw}] : [])];
const flat = r => [...(r.exact ? [{exact: r.exact}] : []), ...(r.exact2 ? [{exact: r.exact2}] : []), ...(r.dir ? [{dir: r.dir}] : [])];

const b = M.loadCapAgentBinding(), provider = new M.CapAgentProvider(b), key = b.keyGenerate(), key2 = b.keyGenerate();
const verifier = {grouped: new CapAgentVerifier(b, provider, ids, {requestGranularity: "grouped"}),
  "per-permission": new CapAgentVerifier(b, provider, ids, {requestGranularity: "per-permission"})};
const exp = Math.floor(Date.now() / 1000) + 3600, spec = (r, flags) => JSON.stringify({expires_at: exp, flags, restrictions: r});
let serial = 0, nonce = 0;
function makeChain(levels) {
  const rootId = "r-" + serial++, depth = levels.length - 1;
  let cap = b.derive(key, provider.issueRoot(rootId, exp), spec([{key: E.KEY.op, mode: "lock", value: "read_file"}, ...restriction(levels[0]),
    {key: E.KEY.rcid, mode: "lock", value: rootId}, {key: E.KEY.rsub, mode: "lock", value: ids.orchestrator}], ["derivable", "verifyable"]));
  if (depth) cap = b.derive(key2, cap, spec([...restriction(levels[1]), {key: E.KEY.ccid, mode: "lock", value: rootId + "-c"},
    {key: E.KEY.csub, mode: "lock", value: ids.backend}], ["verifyable"]));
  return {rootId, depth, handle: b.loadCapability(cap), rules: levels.flatMap(flat),
    who: depth ? "backend" : "orchestrator", credential: depth ? rootId + "-c" : rootId,
    ids: depth ? {rootId, rootHolder: ids.orchestrator, childId: rootId + "-c", childHolder: ids.backend} : {rootId, rootHolder: ids.orchestrator}};
}
const accepted = async p => { try { await p; return true; } catch { return false; } };
async function decide(c, op, set, mode) {
  const challenge = "c-" + nonce++, bound = E.requestBinding("gateway", challenge), perms = set.map(resource => ({resource, operation: op}));
  const head = {mechanism: "capagent", credential_id: c.credential, root_credential_id: c.rootId, depth: c.depth};
  const ask = (list, body) => accepted(verifier[mode].verifyMultiple({presenter: c.who, audience: "gateway", challenge, required_permissions: list, signed_vp: JSON.stringify(body)}));
  if (mode === "grouped") return ask(perms, {...head, version: 2, granularity: "grouped", requests: [{covers: perms.map((_, i) => i),
    request: b.request(null, c.handle, perms.length === 1 ? E.requestParamsBound(perms[0], c.ids, bound) : E.groupedRequestParams(perms, c.ids, bound))}]});
  const each = [];
  for (const p of perms) each.push(await ask([p], {...head, version: 1, requests: [b.request(null, c.handle, E.requestParamsBound(p, c.ids, bound))]}));
  return each;
}

const started = Date.now(), names = Object.keys(CHAINS), result = {};
for (const n of names) result[n] = {groups: 0, accepted: 0, refused: 0, individual_requests: 0, grouped_accepts_individual_refuses: 0, grouped_refuses_individual_accepts: 0, oracle_mismatch: 0, sets: {}};
const examples = [];
for (let g = 0; g < GROUPS;) {
  const name = names[Math.floor(g / 4) % names.length], levels = CHAINS[name](), issued = !levels.some(l => l.raw), c = makeChain(levels);
  for (let k = 0; k < 4; k++, g++) {
    const inScope = issued ? [...FILES, ...EXTRA].filter(u => allowed(c.rules, u)) : FILES.filter(f => E.scopeForm(f).startsWith(levels[0].raw));
    // authorized set / authorized set plus one unauthorized resource / arbitrary set / other operation
    const kind = pick(["authorized", "authorized", "one-outside", "arbitrary", "other-operation"]);
    let set = kind === "arbitrary" ? sample([...FILES, ...EXTRA], 2 + int(7)) : sample(inScope, 1 + int(8));
    if (kind === "one-outside") set = sample([...set, pick([...FILES, ...EXTRA].filter(u => !inScope.includes(u)) .concat(HOME))], 16);
    set = [...new Set(set)];
    if (set.length === 0) set = [pick(FILES)];
    const op = kind === "other-operation" ? "update_file" : "read_file";
    const grouped = await decide(c, op, set, "grouped"), single = await decide(c, op, set, "per-permission"), all = single.every(Boolean);
    const r = result[name]; r.groups++; r[grouped ? "accepted" : "refused"]++; r.individual_requests += single.length; r.sets[kind] = (r.sets[kind] ?? 0) + 1;
    if (grouped && !all) r.grouped_accepts_individual_refuses++;
    if (!grouped && all) r.grouped_refuses_individual_accepts++;
    if (issued) {
      const expected = set.map(u => op === "read_file" && allowed(c.rules, u));
      if (grouped !== expected.every(Boolean) || single.some((v, i) => v !== expected[i])) { r.oracle_mismatch++; if (examples.length < 5) examples.push({name, levels, op, set, grouped, single, expected}); }
    }
  }
  b.releaseCapability(c.handle); provider.withdrawRoot(c.rootId);
}
const sum = (f, only = names) => only.reduce((t, n) => t + result[n][f], 0), issuedNames = names.filter(n => !n.includes("not issued"));
const report = {schema: "capagent-common-directory-equivalence/v1", seed: SEED, encoding: E.GROUPED_ENCODING,
  binding: {commit: b.capagentCommit, patches: b.capagentPatch, conformance_checks: [...b.conformanceChecks]},
  groups: sum("groups"), accepted: sum("accepted"), refused: sum("refused"), individual_requests: sum("individual_requests"),
  undue_acceptances: sum("grouped_accepts_individual_refuses"),
  discrepancies_on_issued_chains: sum("grouped_refuses_individual_accepts", issuedNames) + sum("oracle_mismatch", issuedNames),
  fail_closed_differences_on_other_chains: sum("grouped_refuses_individual_accepts") - sum("grouped_refuses_individual_accepts", issuedNames),
  by_chain: result, ...(examples.length ? {examples} : {})};
if (OUT) writeFileSync(OUT, JSON.stringify(report, null, 1) + "\n");
console.log(JSON.stringify({...report, by_chain: Object.fromEntries(names.map(n => [n, [result[n].groups, result[n].accepted, result[n].grouped_accepts_individual_refuses, result[n].grouped_refuses_individual_accepts, result[n].oracle_mismatch]])), seconds: (Date.now() - started) / 1000}, null, 1));
process.exit(report.undue_acceptances || report.discrepancies_on_issued_chains ? 1 : 0);
