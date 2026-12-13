// Development-time JSON-LD 1.1 validation of the DeleMAS VCDM-aligned profile.
//
// Uses jsonld.js (a JSON-LD 1.1 processor) with a document loader that serves
// ONLY the two trusted local context copies; any other URL is a failure, so
// nothing is fetched from the network. The DeleMAS authorization path does not
// use this tool: it performs type-specific processing with fixed contexts.
//
// Acceptance checks on representative samples (Root, Child, Grandchild with
// two ancestors, derived credential inside a VerifiablePresentation):
//  - context processing succeeds in safe mode (no term silently dropped);
//  - properties resolve to the intended IRIs; no JWT iat/exp semantics;
//  - ordered collections (per, pw, pp, hierarchy) are RDF lists in JSON order;
//  - ancestor entries are not identified with their issuer;
//  - nested credential contexts and nested Bitstring Status List entries work;
//  - protected terms cannot be redefined; legacy documents are not silently
//    accepted in safe mode.
// Passing these checks does NOT establish W3C conformance.

import { createHash } from "node:crypto";
import { readFileSync, readdirSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import jsonld from "jsonld";

const root = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const W3C_V2 = "https://www.w3.org/ns/credentials/v2";
const W3C_V2_SHA256 = "59955ced6697d61e03f2b2556febe5308ab16842846f5b586d7f1f7adec92734";
const profileRs = readFileSync(join(root, "src/delegation/credentials/profile.rs"), "utf8");
const DELEMAS_V1 = /DELEMAS_CONTEXT_V1: &str =\s*"([^"]+)"/.exec(profileRs)[1];
const DELEMAS_V1_SHA256 = /DELEMAS_CONTEXT_V1_SHA256: &str =\s*"([0-9a-f]{64})"/.exec(profileRs)[1];

const CRED = "https://www.w3.org/2018/credentials#";
const STATUS = "https://www.w3.org/ns/credentials/status#";
const RDF = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
const XSD = "http://www.w3.org/2001/XMLSchema#";

let failures = 0;
const check = (ok, message) => {
  if (!ok) {
    failures += 1;
    console.error(`FAIL ${message}`);
  }
};

function pinned(path, expected) {
  const bytes = readFileSync(join(root, path));
  const digest = createHash("sha256").update(bytes).digest("hex");
  if (digest !== expected) throw new Error(`${path}: SHA-256 ${digest} != pinned ${expected}`);
  return JSON.parse(bytes.toString("utf8"));
}

const contexts = new Map([
  [W3C_V2, pinned("contexts/w3c/credentials-v2.jsonld", W3C_V2_SHA256)],
  [DELEMAS_V1, pinned("contexts/delemas/v1.jsonld", DELEMAS_V1_SHA256)],
]);
const DLM = contexts.get(DELEMAS_V1)["@context"].dlm;

const documentLoader = async (url) => {
  if (!contexts.has(url)) throw new Error(`refusing to load ${url} (no network, no unknown contexts)`);
  return { contextUrl: null, documentUrl: url, document: contexts.get(url) };
};
const options = { documentLoader, safe: true };

async function quads(doc) {
  await jsonld.expand(doc, options);
  return jsonld.toRDF(doc, options);
}

const term = (t) => (t.termType === "Literal" ? `${t.value}^^${t.datatype?.value}` : t.value);
const objects = (qs, subject, predicate) =>
  qs.filter((q) => q.subject.value === subject && q.predicate.value === predicate).map((q) => q.object);
const one = (qs, subject, predicate) => {
  const found = objects(qs, subject, predicate);
  check(found.length === 1, `expected exactly one <${predicate}> on ${subject}, found ${found.length}`);
  return found[0];
};
function list(qs, head) {
  const items = [];
  let node = head;
  while (node.value !== `${RDF}nil`) {
    items.push(one(qs, node.value, `${RDF}first`));
    node = one(qs, node.value, `${RDF}rest`);
    if (!node) break;
  }
  return items;
}

/** Checks one Delegation Credential node (vcNode) against its JSON. */
function checkCredential(qs, vcNode, json, label) {
  const types = objects(qs, vcNode, `${RDF}type`).map((t) => t.value);
  check(types.includes(`${CRED}VerifiableCredential`), `${label}: VerifiableCredential type`);
  check(types.includes(`${DLM}DelegationCredential`), `${label}: DelegationCredential type`);
  check(one(qs, vcNode, `${CRED}issuer`)?.value === json.issuer, `${label}: issuer`);
  for (const [prop, key] of [["validFrom", "validFrom"], ["validUntil", "validUntil"]]) {
    const value = one(qs, vcNode, `${CRED}${prop}`);
    check(value?.value === json[key] && value?.datatype?.value === `${XSD}dateTime`, `${label}: ${prop}`);
  }
  const status = one(qs, vcNode, `${CRED}credentialStatus`);
  check(objects(qs, status.value, `${RDF}type`).some((t) => t.value === `${STATUS}BitstringStatusListEntry`), `${label}: status type`);
  check(one(qs, status.value, `${STATUS}statusListIndex`)?.value === json.credentialStatus.statusListIndex, `${label}: status index`);

  const subject = one(qs, vcNode, `${CRED}credentialSubject`).value;
  const s = json.credentialSubject;
  check(one(qs, subject, "https://www.iana.org/assignments/jose#sub")?.value === s.sub, `${label}: sub`);
  for (const key of ["issuedAtNs", "expiresAtNs"]) {
    const v = one(qs, subject, `${DLM}${key}`);
    check(v?.value === s[key] && v?.datatype?.value === `${XSD}nonNegativeInteger`, `${label}: ${key} typed nanoseconds`);
  }
  for (const key of ["av", "ias", "mw"]) check(one(qs, subject, `${DLM}${key}`)?.value === s[key], `${label}: ${key}`);
  check(Number(one(qs, subject, `${DLM}imv`)?.value) === s.imv, `${label}: imv`);
  const perms = list(qs, one(qs, subject, `${DLM}per`));
  check(perms.length === s.per.length, `${label}: per length`);
  perms.forEach((node, i) => {
    check(one(qs, node.value, `${DLM}resource`)?.value === s.per[i].resource, `${label}: per[${i}] resource order`);
    check(one(qs, node.value, `${DLM}operation`)?.value === s.per[i].operation, `${label}: per[${i}] operation`);
  });
  const pw = list(qs, one(qs, subject, `${DLM}pw`)).map((t) => t.value);
  check(JSON.stringify(pw) === JSON.stringify(s.pw), `${label}: pw order`);

  const ancestors = list(qs, one(qs, subject, `${DLM}hierarchy`));
  check(ancestors.length === s.hierarchy.length, `${label}: hierarchy length`);
  ancestors.forEach((node, i) => {
    const e = s.hierarchy[i];
    check(node.termType === "BlankNode", `${label}: ancestor ${i} is not identified with its issuer`);
    check(one(qs, node.value, `${DLM}ancestorIssuer`)?.value === e.ancestorIssuer, `${label}: ancestor ${i} issuer`);
    check(one(qs, node.value, `${DLM}credentialId`)?.value === e.credentialId, `${label}: ancestor ${i} credentialId`);
    check(one(qs, node.value, "https://www.iana.org/assignments/jose#sub")?.value === e.sub, `${label}: ancestor ${i} sub`);
    const st = one(qs, node.value, `${CRED}credentialStatus`);
    check(objects(qs, st.value, `${RDF}type`).some((t) => t.value === `${STATUS}BitstringStatusListEntry`), `${label}: ancestor ${i} status entry`);
    for (const key of ["issuedAtNs", "expiresAtNs"]) {
      check(one(qs, node.value, `${DLM}${key}`)?.value === e[key], `${label}: ancestor ${i} ${key}`);
    }
    const pp = list(qs, one(qs, node.value, `${DLM}pp`));
    check(pp.length === e.pp.length, `${label}: ancestor ${i} pp length`);
    pp.forEach((p, j) => check(one(qs, p.value, `${DLM}resource`)?.value === e.pp[j].resource, `${label}: ancestor ${i} pp[${j}] order`));
    const apw = list(qs, one(qs, node.value, `${DLM}pw`)).map((t) => t.value);
    check(JSON.stringify(apw) === JSON.stringify(e.pw), `${label}: ancestor ${i} pw order`);
    // The ancestor issuer DID is an object value, never a described node.
    check(!qs.some((q) => q.subject.value === e.ancestorIssuer), `${label}: ancestor ${i} issuer is not a subject`);
  });
  // No JWT NumericDate semantics anywhere.
  for (const jwt of ["https://www.iana.org/assignments/jwt#iat", "https://www.iana.org/assignments/jwt#exp"]) {
    check(!qs.some((q) => q.predicate.value === jwt), `${label}: no ${jwt}`);
  }
}

const samples = join(root, "tests/fixtures/w3c-alignment/samples");
let documents = 0;
for (const file of readdirSync(samples).filter((f) => f.endsWith(".json")).sort()) {
  const json = JSON.parse(readFileSync(join(samples, file), "utf8"));
  const qs = await quads(json);
  documents += 1;
  if (json.type.includes("VerifiablePresentation")) {
    const vp = qs.find((q) => q.predicate.value === `${RDF}type` && q.object.value === `${CRED}VerifiablePresentation`).subject.value;
    check(one(qs, vp, `${CRED}holder`)?.value === json.holder, `${file}: holder`);
    check(one(qs, vp, `${DLM}audience`)?.value === json.audience, `${file}: audience`);
    check(one(qs, vp, `${DLM}challenge`)?.value === json.challenge, `${file}: challenge`);
    const graph = one(qs, vp, `${CRED}verifiableCredential`).value;
    const inGraph = qs.filter((q) => q.graph.value === graph);
    const vc = inGraph.find((q) => q.predicate.value === `${RDF}type` && q.object.value === `${CRED}VerifiableCredential`);
    check(Boolean(vc), `${file}: derived credential in its own named graph`);
    if (vc) checkCredential(inGraph, vc.subject.value, json.verifiableCredential[0], `${file}#verifiableCredential`);
  } else {
    checkCredential(qs, json.id, json, file);
  }
  console.log(`ok   ${file} (${qs.length} quads)`);
}

// Negative controls: the processor must refuse these in safe mode.
const sample = JSON.parse(readFileSync(join(samples, "grandchild-vc.json"), "utf8"));
async function refused(label, doc) {
  try {
    await quads(doc);
    check(false, `${label} was accepted`);
  } catch {
    console.log(`ok   refused: ${label}`);
  }
}
{
  const legacy = structuredClone(sample);
  legacy["@context"] = [W3C_V2];
  legacy.type = ["DelegationCredential"];
  await refused("pre-alignment credential (undefined terms)", legacy);
}
{
  const redefinition = structuredClone(sample);
  redefinition["@context"] = [W3C_V2, DELEMAS_V1, { issuedAtNs: "https://example.org/other#issuedAt" }];
  await refused("redefinition of a protected DeleMAS term", redefinition);
}
{
  const redefinition = structuredClone(sample);
  redefinition["@context"] = [W3C_V2, DELEMAS_V1, { sub: "https://example.org/other#sub" }];
  await refused("redefinition of a protected W3C term", redefinition);
}
{
  const unknown = structuredClone(sample);
  unknown.credentialSubject.note = "x";
  await refused("undefined property", unknown);
}

if (failures > 0 || documents < 4) {
  console.error(`JSONLD_VALIDATION=FAIL (${failures} failed checks, ${documents} documents)`);
  process.exit(1);
}
console.log(`JSONLD_VALIDATION=PASS (${documents} documents, jsonld.js ${JSON.parse(readFileSync(join(root, "tools/jsonld-validation/node_modules/jsonld/package.json"))).version})`);
