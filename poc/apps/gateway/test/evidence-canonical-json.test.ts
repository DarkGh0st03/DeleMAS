import assert from "node:assert/strict";
import test from "node:test";
import {createHash, createHmac} from "node:crypto";
import {readFileSync} from "node:fs";
import {canonicalEvidenceJson} from "../src/evidence-canonical-json.ts";

// Expected outputs were produced by the serializer that each evidence module
// defined before consolidation. Evidence MACs and evidence_sha256 values
// depend on these exact bytes: a change here breaks existing receipts.

const EVIDENCE_MODULES = [
  "trusted-authority-only-gitea-create-evidence.ts",
  "trusted-authority-only-gitea-evidence.ts",
  "trusted-authority-only-gitea-mutation-evidence.ts",
  "trusted-authority-only-gitea-publisher.ts",
  "trusted-authority-only-runner-evidence.ts",
  "trusted-authority-only-runner-failure-evidence.ts",
  "trusted-authority-only-write-set-evidence.ts"
];

test("serializes scalars, strings and containers byte for byte", () => {
  const cases: [string, unknown, string][] = [
    ["null", null, "null"],
    ["true", true, "true"],
    ["false", false, "false"],
    ["zero", 0, "0"],
    ["negative zero", -0, "0"],
    ["integer", 42, "42"],
    ["float", 0.1 + 0.2, "0.30000000000000004"],
    ["large exponent", 1e21, "1e+21"],
    ["small exponent", 1.5e-7, "1.5e-7"],
    ["max safe integer", Number.MAX_SAFE_INTEGER, "9007199254740991"],
    ["NaN", NaN, "null"],
    ["-Infinity", -Infinity, "null"],
    ["empty string", "", "\"\""],
    ["quote and backslash", "a\"b\\c", "\"a\\\"b\\\\c\""],
    ["control characters", "\u0000\n\t\u001f", "\"\\u0000\\n\\t\\u001f\""],
    ["line and paragraph separators", "\u2028\u2029", "\"\u2028\u2029\""],
    ["lone surrogate", "\ud800", "\"\\ud800\""],
    ["emoji and combining mark", "😀é\u0301", "\"😀é\u0301\""],
    ["empty object", {}, "{}"],
    ["empty array", [], "[]"],
    ["nested, keys sorted at every level",
      {b: {d: [1, {z: null, a: "x"}], c: true}, a: [[], [{}]]},
      "{\"a\":[[],[{}]],\"b\":{\"c\":true,\"d\":[1,{\"a\":\"x\",\"z\":null}]}}"],
    ["unicode keys in UTF-16 code-unit order",
      {"é": 1, e: 2, "😀": 3, "\uff61": 4, Z: 5, "": 6, "10": 7, "2": 8},
      "{\"\":6,\"10\":7,\"2\":8,\"Z\":5,\"e\":2,\"é\":1,\"😀\":3,\"\uff61\":4}"],
    ["integer-like keys sorted as strings", {b: 1, 1: 2, a: 3, 0: 4},
      "{\"0\":4,\"1\":2,\"a\":3,\"b\":1}"],
    // Not produced by evidence (its fields are validated), pinned so that
    // the existing behaviour cannot drift unnoticed.
    ["undefined object value", {a: undefined, b: 1}, "{\"a\":undefined,\"b\":1}"],
    ["undefined array element", [undefined, 1], "[,1]"],
    ["Date (no own enumerable keys)", new Date(0), "{}"],
    ["Buffer (indexed keys)", Buffer.from("ab"), "{\"0\":97,\"1\":98}"]
  ];
  for (const [label, value, expected] of cases)
    assert.equal(canonicalEvidenceJson(value), expected, label);
  assert.throws(() => canonicalEvidenceJson({n: 10n}), TypeError);
});

test("evidence of every Gateway evidence type keeps its pinned digest and MAC", () => {
  const corpus = JSON.parse(readFileSync(
    new URL("./fixtures/evidence-canonical-corpus.json", import.meta.url), "utf8"));
  const key = Buffer.from(corpus.hmac_test_key_hex, "hex");
  const names = new Set<string>();
  for (const e of corpus.evidence) {
    const s = canonicalEvidenceJson(e.value);
    assert.equal(createHash("sha256").update(s).digest("hex"), e.canonical_sha256, e.name);
    assert.equal(createHmac("sha256", key).update(s).digest("hex"), e.hmac_sha256, e.name);
    names.add(e.name);
  }
  for (const m of EVIDENCE_MODULES) {
    const base = m.replace("trusted-authority-only-", "").replace(".ts", "");
    assert.ok(names.has(base + ":unsigned") && names.has(base + ":receipt"), base);
  }
});

test("every evidence module uses the shared serializer and defines no other", () => {
  for (const m of EVIDENCE_MODULES) {
    const src = readFileSync(new URL("../src/" + m, import.meta.url), "utf8");
    assert.match(src, /import \{canonicalEvidenceJson as canonical\} from "\.\/evidence-canonical-json\.ts";/u, m);
    assert.doesNotMatch(src, /function canonical\s*\(/u, m);
  }
});
