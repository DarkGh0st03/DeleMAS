// Version-2 test-source profiles: structured naming conventions from a
// closed vocabulary. Version-1 profiles keep their validation, matching and
// digests unchanged.
import test from "node:test";
import assert from "node:assert/strict";
import {
  createTrustedProjectTestSourceProfile, isProjectTestSource, isTrustedProjectTestSourceProfile,
  testSourceConventions, describeTestSourceProfile, conventionPattern, isProjectTestCreateGrant,
  isProjectTestWriteSetGrant, isProjectTestRepairGrant, isProjectTestReadGrant,
  TEST_SOURCE_EXTENSIONS, TEST_SOURCE_SUFFIXES, DEDICATED_TEST_ROOTS
} from "../src/gitea-permission-containment.mjs";
import {validateProjectProfile, projectProfileDigest, canonicalProjectProfileJson, testSourceProfileOf}
  from "../src/project-profile.mjs";
import {V2_PROFILES, V2_DECISIONS, V1_PROFILE, V1_AS_V2, V1_PATHS} from "./fixtures/test-source-matrix.mjs";

const trusted = Object.fromEntries(Object.entries(V2_PROFILES)
  .map(([k, v]) => [k, createTrustedProjectTestSourceProfile(structuredClone(v))]));

test("positive and negative decisions per ecosystem (shared table)", () => {
  for (const [name, path, expected] of V2_DECISIONS)
    assert.equal(isProjectTestSource(path, trusted[name]), expected, `${name}: ${JSON.stringify(path)}`);
});

test("closed vocabulary: extensions, affixes and shape", () => {
  const ok = c => createTrustedProjectTestSourceProfile({version: 2, roots: ["tests"], conventions: [c]});
  for (const extension of TEST_SOURCE_EXTENSIONS) assert.ok(ok({suffix: "_test", extension}));
  for (const suffix of TEST_SOURCE_SUFFIXES) assert.ok(ok({suffix, extension: ".py"}));
  const bad = [
    {suffix: "_test", extension: ".rb"}, {suffix: "_test", extension: ".PY"}, {suffix: "_test", extension: "py"},
    {suffix: "_check", extension: ".py"}, {prefix: "spec_", extension: ".py"}, {prefix: "test", extension: ".py"},
    {suffix: ".*_test", extension: ".py"}, {suffix: "*", extension: ".py"}, {prefix: "test_", suffix: "_test", extension: ".py"},
    {suffix: "_test", extension: ".py", pattern: ".*"}, {regex: "^test_.*\\.py$"}, {suffix: "_test"}, "test_*.py", null, []
  ];
  for (const c of bad) assert.throws(() => ok(c), /Invalid trusted project-test profile/, JSON.stringify(c));
  // Bounds and shape.
  const many = Array.from({length: 9}, (_, i) => ({suffix: TEST_SOURCE_SUFFIXES[i % 7], extension: TEST_SOURCE_EXTENSIONS[i]}));
  assert.throws(() => createTrustedProjectTestSourceProfile({version: 2, roots: ["tests"], conventions: many}), /between 1 and 8/);
  assert.throws(() => createTrustedProjectTestSourceProfile({version: 2, roots: ["tests"], conventions: []}), /between 1 and 8/);
  assert.throws(() => createTrustedProjectTestSourceProfile({version: 2, roots: Array.from({length: 17}, (_, i) => "t" + i),
    conventions: [{suffix: "_test", extension: ".go"}]}), /between 1 and 16/);
  assert.throws(() => createTrustedProjectTestSourceProfile({version: 2, roots: ["tests"],
    conventions: [{suffix: "_test", extension: ".go"}, {suffix: "_test", extension: ".go"}]}), /duplicate/);
  assert.throws(() => createTrustedProjectTestSourceProfile({version: 3, roots: ["tests"],
    conventions: [{suffix: "_test", extension: ".go"}]}), /unsupported version/);
  assert.throws(() => createTrustedProjectTestSourceProfile({version: 2, roots: ["tests"],
    conventions: [{suffix: "_test", extension: ".go"}], suffixes: [".test.ts"]}), /exactly version/);
});

test("affix-less conventions only with dedicated roots; '.' only with affixes and alone", () => {
  const p = (roots, conventions) => createTrustedProjectTestSourceProfile({version: 2, roots, conventions});
  for (const root of DEDICATED_TEST_ROOTS) assert.ok(p([root], [{extension: ".rs"}]));
  assert.throws(() => p(["src"], [{extension: ".rs"}]), /dedicated test roots/);
  assert.throws(() => p(["tests", "src"], [{extension: ".py"}]), /dedicated test roots/);
  assert.throws(() => p(["."], [{extension: ".go"}]), /dedicated test roots/);
  assert.throws(() => p([".", "tests"], [{suffix: "_test", extension: ".go"}]), /cannot be combined/);
  assert.ok(p(["."], [{suffix: "_test", extension: ".go"}]));
});

test("forbidden and unsafe roots are refused", () => {
  const p = root => createTrustedProjectTestSourceProfile({version: 2, roots: [root],
    conventions: [{suffix: "_test", extension: ".go"}]});
  for (const root of ["runner", "a/runner", ".github", "node_modules", "vendor/x", ".git", "Runner", "VENDOR",
    "../tests", "tests/..", "/tests", "tests/", "", "a//b", "a b", "t%65sts", "tests\\x", "a".repeat(161)])
    assert.throws(() => p(root), /Invalid trusted project-test profile/, root);
});

test("provenance: only constructor results are trusted, nothing else matches", () => {
  const forged = Object.freeze({version: 2, roots: Object.freeze(["tests"]),
    conventions: Object.freeze([Object.freeze({prefix: "test_", extension: ".py"})])});
  assert.equal(isTrustedProjectTestSourceProfile(forged), false);
  assert.equal(isProjectTestSource("tests/test_api.py", forged), false);
  // A model/A2A-shaped JSON copy of a trusted profile is not trusted either.
  const copy = JSON.parse(JSON.stringify(trusted.python));
  assert.equal(isProjectTestSource("tests/test_api.py", copy), false);
  assert.throws(() => testSourceConventions(copy), /Untrusted/);
  assert.throws(() => describeTestSourceProfile(forged), /Untrusted/);
  // Trusted profiles are deeply frozen.
  assert.ok(Object.isFrozen(trusted.python) && Object.isFrozen(trusted.python.conventions[0]));
});

test("version 1: decisions and digest unchanged; lossless mapping to version 2", () => {
  const v1 = createTrustedProjectTestSourceProfile(structuredClone(V1_PROFILE));
  const v2 = createTrustedProjectTestSourceProfile(structuredClone(V1_AS_V2));
  for (const path of V1_PATHS)
    assert.equal(isProjectTestSource(path, v1), isProjectTestSource(path, v2), path);
  assert.deepEqual(testSourceConventions(v1).map(c => ({...c})), V1_AS_V2.conventions);
  assert.deepEqual(describeTestSourceProfile(v1),
    {roots: "tests/backend, tests/frontend", list: ".test.ts, .test.tsx", naming: "suffixes .test.ts, .test.tsx"});
  // Digests recorded from the implementation before version 2 existed.
  const template = {version: 1, image: "node:22.15.0-bookworm",
    phases: [{name: "dependency_install", command: "npm ci"}, {name: "tests", command: "npm test"}],
    test_sources: {roots: ["test", "tests"], suffixes: [".test.js", ".test.ts", ".spec.js", ".spec.ts"]}};
  assert.equal(projectProfileDigest(template), "f24c22d1fa771cbf1d1732bfc6d879acae79ba5d8675bf4a7a8829f0c41804c0");
  assert.equal(projectProfileDigest({version: 1, image: "node:22.15.0-bookworm",
    phases: [{name: "tests", command: "npx vitest run", failure_report: "vitest"}],
    test_sources: {roots: ["tests/backend", "tests/frontend"], suffixes: [".test.ts", ".test.tsx"]}}),
  "0a20bb353a63dfeebc1b1cdfb1072f31086b393f0ea40ddbcead68fcbf89e35c");
  // A version-1 profile stays version 1: no silent conversion.
  assert.deepEqual(Object.keys(validateProjectProfile(template).test_sources), ["roots", "suffixes"]);
  // The same tests under a version-2 profile are a different, explicit profile.
  const migrated = {...template, test_sources: {version: 2, roots: ["test", "tests"], conventions: [
    {suffix: ".test", extension: ".js"}, {suffix: ".test", extension: ".ts"},
    {suffix: ".spec", extension: ".js"}, {suffix: ".spec", extension: ".ts"}]}};
  assert.notEqual(projectProfileDigest(migrated), projectProfileDigest(template));
});

test("project profile: version-2 test sources validate, canonicalize and bind by digest", () => {
  const profile = {version: 1, image: "python:3.12.8-slim", phases: [{name: "tests", command: "pytest -q"}],
    test_sources: {roots: ["tests"], conventions: [{extension: ".py", prefix: "test_"}], version: 2}};
  const v = validateProjectProfile(profile);
  assert.deepEqual(v.test_sources, {version: 2, roots: ["tests"], conventions: [{prefix: "test_", extension: ".py"}]});
  // Canonical key order regardless of input order.
  assert.equal(canonicalProjectProfileJson(profile),
    '{"version":1,"image":"python:3.12.8-slim","phases":[{"name":"tests","command":"pytest -q"}],' +
    '"test_sources":{"version":2,"roots":["tests"],"conventions":[{"prefix":"test_","extension":".py"}]}}');
  const changed = structuredClone(profile); changed.test_sources.conventions.push({suffix: "_test", extension: ".py"});
  assert.notEqual(projectProfileDigest(changed), projectProfileDigest(profile));
  const rule = testSourceProfileOf(profile);
  assert.ok(isTrustedProjectTestSourceProfile(rule));
  assert.equal(isProjectTestSource("tests/test_api.py", rule), true);
  assert.equal(isProjectTestSource("app/api.py", rule), false);
  for (const bad of [
    {version: 2, roots: ["tests"]},
    {version: 2, roots: ["tests"], conventions: [{prefix: "test_", extension: ".py"}], suffixes: [".test.ts"]},
    {version: 1, roots: ["tests"], conventions: [{prefix: "test_", extension: ".py"}]},
    {roots: ["tests"], conventions: [{prefix: "test_", extension: ".py"}]},
    {version: 2, roots: ["src"], conventions: [{extension: ".py"}]}])
    assert.throws(() => validateProjectProfile({...profile, test_sources: bad}), /Invalid project profile/, JSON.stringify(bad));
});

test("display helpers follow the closed vocabulary", () => {
  assert.equal(conventionPattern({prefix: "test_", extension: ".py"}), "test_*.py");
  assert.equal(conventionPattern({suffix: "_test", extension: ".go"}), "*_test.go");
  assert.equal(conventionPattern({extension: ".rs"}), "*.rs");
  assert.deepEqual(describeTestSourceProfile(trusted.go),
    {roots: "anywhere in the repository", list: "*_test.go", naming: "file names *_test.go"});
});

test("grant-shape helpers use the same decision for every ecosystem", () => {
  const B = "gitea://gitea.local/thesis/app/branches/feature%2Fs-1";
  const F = p => B + "/files/" + p.split("/").map(encodeURIComponent).join("/");
  for (const [name, path, expected] of V2_DECISIONS) {
    if (!/^[A-Za-z0-9_./-]+$/u.test(path) || path.includes("..") || path.includes("//") ||
        path.startsWith("/") || path.length > 200 || path.split("/").includes(".")) continue;
    const profile = trusted[name];
    const create = [{resource: F(path), operation: "create_file"}];
    assert.equal(isProjectTestCreateGrant(create, profile), expected, `create ${name} ${path}`);
    const repair = [{resource: F(path), operation: "read_file"}, {resource: F(path), operation: "update_file"}];
    assert.equal(isProjectTestRepairGrant(repair, profile), expected, `repair ${name} ${path}`);
    assert.equal(isProjectTestReadGrant([{resource: F(path), operation: "read_file"}], profile), expected,
      `read ${name} ${path}`);
  }
  // A write-set is a Test write-set only when every write matches.
  const py = trusted.python;
  const ws = paths => [{resource: F("app/api.py"), operation: "read_file"},
    ...paths.map(p => ({resource: F(p), operation: "create_file"}))];
  assert.equal(isProjectTestWriteSetGrant(ws(["tests/test_a.py", "tests/test_b.py"]), py), true);
  assert.equal(isProjectTestWriteSetGrant(ws(["tests/test_a.py", "app/b.py"]), py), false);
  assert.equal(isProjectTestWriteSetGrant(ws(["tests/test_a.py", "tests/conftest.py"]), py), false);
});
