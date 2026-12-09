/**
 * Shared decision table for test-source profiles: one profile per supported
 * ecosystem and the expected decision for each path. Every component test
 * that checks test-source decisions uses this table, so the proposer,
 * review host, staging registry, IPC owner, Gateway admissions and Runner
 * failure filter are checked against the same expectations.
 */
export const V2_PROFILES = Object.freeze({
  python: {version: 2, roots: ["tests"], conventions: [
    {prefix: "test_", extension: ".py"}, {suffix: "_test", extension: ".py"}]},
  java: {version: 2, roots: ["src/test/java"], conventions: [
    {suffix: "Test", extension: ".java"}, {suffix: "Tests", extension: ".java"}, {suffix: "IT", extension: ".java"}]},
  kotlin: {version: 2, roots: ["src/test/kotlin"], conventions: [
    {suffix: "Test", extension: ".kt"}, {suffix: "Tests", extension: ".kt"}]},
  go: {version: 2, roots: ["."], conventions: [{suffix: "_test", extension: ".go"}]},
  rust: {version: 2, roots: ["tests"], conventions: [{extension: ".rs"}]},
  typescript: {version: 2, roots: ["test", "tests"], conventions: [
    {suffix: ".test", extension: ".ts"}, {suffix: ".spec", extension: ".ts"}, {suffix: ".test", extension: ".tsx"}]}
});

/** [profile, path, expected] */
export const V2_DECISIONS = Object.freeze([
  ["python", "tests/test_api.py", true],
  ["python", "tests/unit/test_models.py", true],
  ["python", "tests/api_test.py", true],
  ["python", "app/api.py", false],
  ["python", "tests/api.py", false],
  ["python", "tests/conftest.py", false],
  ["python", "tests/pytest.ini", false],
  ["python", "tests/setup.py", false],
  ["python", "tests/TEST_x.py", false],
  ["python", "tests/test_.py", false],
  ["python", "tests/test_x.pyc", false],
  ["python", "tests/node_modules/test_x.py", false],
  ["python", "tests/vendor/test_x.py", false],
  ["python", "tests/requirements_test.py", true],
  ["java", "src/test/java/a/BTest.java", true],
  ["java", "src/test/java/a/b/CTests.java", true],
  ["java", "src/test/java/a/OrderIT.java", true],
  ["java", "src/main/java/a/B.java", false],
  ["java", "src/test/java/a/B.java", false],
  ["java", "src/test/java/a/Test.java", false],
  ["java", "src/test/resources/a/BTest.java", false],
  ["kotlin", "src/test/kotlin/x/RepoTest.kt", true],
  ["kotlin", "src/main/kotlin/x/Repo.kt", false],
  ["go", "pkg/x_test.go", true],
  ["go", "x_test.go", true],
  ["go", "internal/store/sql_test.go", true],
  ["go", "pkg/x.go", false],
  ["go", "main.go", false],
  ["go", "vendor/lib/x_test.go", false],
  ["go", "runner/x_test.go", false],
  ["go", "go.mod", false],
  ["go", "pkg/testdata/x_test.go", true],
  ["rust", "tests/it.rs", true],
  ["rust", "tests/api/mod.rs", true],
  ["rust", "src/lib.rs", false],
  ["rust", "src/tests.rs", false],
  ["rust", "tests/build.rs", false],
  ["rust", "tests/Cargo.toml", false],
  ["typescript", "tests/users.test.ts", true],
  ["typescript", "test/ui/List.test.tsx", true],
  ["typescript", "tests/users.spec.ts", true],
  ["typescript", "src/users.test.ts", false],
  ["typescript", "tests/vitest.config.ts", false],
  ["typescript", "tests/jest.config.test.ts", false],
  ["typescript", "tests/users.test.js", false],
  // Canonical path handling (all profiles share it).
  ["python", "tests/%74est_x.py", false],
  ["python", "tests\\test_x.py", false],
  ["python", "tests/../tests/test_x.py", false],
  ["python", "tests/./test_x.py", false],
  ["python", "tests//test_x.py", false],
  ["python", "/tests/test_x.py", false],
  ["python", "tests/test_x.py\n", false],
  ["python", "tests/" + "a/".repeat(120) + "test_x.py", false]
]);

/** Version-1 profile and the version-2 profile it maps to losslessly. */
export const V1_PROFILE = Object.freeze({roots: ["tests/backend", "tests/frontend"],
  suffixes: [".test.ts", ".test.tsx"]});
export const V1_AS_V2 = Object.freeze({version: 2, roots: ["tests/backend", "tests/frontend"],
  conventions: [{suffix: ".test", extension: ".ts"}, {suffix: ".test", extension: ".tsx"}]});
export const V1_PATHS = Object.freeze([
  "tests/backend/user.service.test.ts", "tests/frontend/UserList.test.tsx", "tests/backend/a/b/c.test.ts",
  "tests/backend/user.service.ts", "tests/backend/user.test.js", "apps/backend/src/user.test.ts",
  "tests/backend/.test.ts", "tests/backend/a..b.test.ts", "tests/backend/%2e.test.ts",
  "tests/frontend/x.y.z.test.tsx", "tests/backend/x.spec.ts", "tests/other/x.test.ts"
]);
