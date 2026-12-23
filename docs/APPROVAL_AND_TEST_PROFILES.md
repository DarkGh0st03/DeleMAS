# Hierarchical approval, test-source profiles and scalability

This document belongs to the comparison branch (`experiment/capagent-comparison`).
It describes three changes to the common application infrastructure, made to
prepare experiments on repositories of different sizes, structures and
languages. All three are shared by both delegation mechanisms (DeleMAS and
CapAgent) and change neither mechanism.

## 1. Hierarchical permission approval

### Interface

The permission review dialog shows the proposal as a tree instead of a flat
list:

- **Repository** (`create_branch`, `create_pull_request`), **Work branch**
  (`run_tests`) and **Files**, in that order;
- expandable and collapsible directories; single-child chains such as
  `apps/backend/src/users/` are shown as one row;
- one row per file with one chip per proposed operation (read, create, update
  and others, each with its own colour), each chip selectable on its own;
- a checkbox per directory and per file that selects or deselects every
  proposed permission beneath it, with an indeterminate state when only part
  of the group is selected, and a selected/total count per row;
- expand all and collapse all; large proposals (more than 60 permissions) open
  collapsed below the first directory level;
- filtering by path and operation (free text) and by operation family (read,
  create, update, other);
- explicitly proposed directory-scoped permissions shown on their directory as
  "directory scope, recursive (explicitly proposed)";
- a final summary of the exact authority to be signed, grouped by operation,
  with the number of permissions removed from the proposal;
- the approval bound: at most 128 permissions can be approved in one session
  (see §3); the dialog shows it and disables approval above it.

The same dialog serves DeleMAS and CapAgent sessions.

### Exact authorization semantics

The tree is presentation and interaction only. Nothing in it is a new
authorization mechanism:

- The dialog submits a set of **proposal permission ids**. The approval
  server maps each id back to the verified proposal, refuses any id outside
  it, and signs exactly those `(resource, operation)` pairs
  (`selectAuthorityOnlyGrant`), in canonical order.
- **A directory node is a grouping.** Selecting it selects the proposed
  permissions beneath it and nothing else; it never creates a directory
  permission and never includes a resource that was not proposed.
- **A directory-scoped permission** (`…/directories/<path>`) appears only when
  the proposal contains it, and is a separate, explicitly labelled item.
- **Filtering, collapsing and ordering never change the selection.** Bulk
  actions (a group checkbox, select all, select none) apply only to the
  permissions visible under the current filter; hidden permissions keep their
  state, and the dialog says how many selected permissions are hidden.
- Human approval, the immutable signed plan, Plan-to-Task binding,
  operation-specific authority, attenuation, canonical resource validation and
  the server-side approval checks are unchanged.

Source: `poc/engineer-console/public/review-tree.js` (tree model, no DOM),
`public/app.js` (rendering). Tests: `poc/engineer-console/test/review-tree.test.mjs`
(the signed grant equals the selected pairs; group, partial and filtered
selection; explicit directory scope; canonical resources; 256 permissions).

## 2. Test-source profiles, version 2

### Purpose

The project profile tells the Test specialist where it may create and repair
test files. Version 1 accepts only JavaScript/TypeScript suffixes
(`.test.ts`, `.spec.js`, …). Version 2 adds structured naming conventions for
other languages.

### Specification

```json
"test_sources": {
  "version": 2,
  "roots": ["tests"],
  "conventions": [
    {"prefix": "test_", "extension": ".py"},
    {"suffix": "_test", "extension": ".py"}
  ]
}
```

| Element | Rule |
|---|---|
| `version` | `2`. A `test_sources` without `version` is a version-1 profile (`roots`, `suffixes`). |
| `extension` | One of `.js .cjs .mjs .jsx .ts .tsx .py .java .kt .go .rs` (closed list). |
| Affix | At most one: `prefix` `test_`, or stem `suffix` `.test` `.spec` `_test` `_spec` `Test` `Tests` `IT` (closed lists). No regular expressions, wildcards or free text. The part of the name before the suffix, or after the prefix, must be non-empty. |
| No affix | Allowed only when every root is a dedicated test root: `test`, `tests`, `src/test/java`, `src/test/kotlin` (e.g. Rust integration tests in `tests/`). |
| Root `.` | Anywhere in the repository (co-located tests, e.g. Go). Only alone and only with affixed conventions. |
| Roots | 1–16, relative paths of `[A-Za-z0-9_-]` segments. |
| Conventions | 1–8, no duplicates. |
| Never test sources | Any path with a `runner`, `.github`, `node_modules`, `vendor` or `.git` segment; build, manifest, test-runner and CI files (`package.json`, `package-lock.json`, `go.mod`, `go.sum`, `Cargo.toml`, `Cargo.lock`, `build.rs`, `pom.xml`, `build.gradle*`, `settings.gradle*`, `pyproject.toml`, `setup.py`, `setup.cfg`, `requirements*.txt`, `Makefile`, `Dockerfile`, `conftest.py`, `pytest.ini`, `tox.ini`, `noxfile.py`, `jest.config.*`, `vitest.config.*`, `karma.conf.*`, `playwright.config.*`, `.gitlab-ci*`, `.travis*`, `.pre-commit*`). |
| Paths | Case-sensitive; at most 240 characters; no `%`, `\`, control characters, empty, `.` or `..` segments. |

Presets offered by the console:

| Ecosystem | Roots | Conventions |
|---|---|---|
| JavaScript / TypeScript | `test`, `tests` | `*.test.js`, `*.test.ts`, `*.spec.js`, `*.spec.ts` |
| Python | `tests` | `test_*.py`, `*_test.py` |
| Java | `src/test/java` | `*Test.java`, `*Tests.java`, `*IT.java` |
| Kotlin | `src/test/kotlin` | `*Test.kt`, `*Tests.kt` |
| Go | `.` | `*_test.go` |
| Rust integration tests | `tests` | `*.rs` |

### What stays the same

- **Provenance.** The rule is built only by the trusted constructor from the
  Engineer's validated profile; a profile-shaped object from a model, an A2A
  message or a tool argument is never trusted.
- **Digest binding.** The profile is bound by digest to the Engineer's signed
  approval; a changed profile is shown as changed before signing.
- **One matcher.** A single function (`isProjectTestSource`) serves every
  enforcement point: Orchestrator proposer, review host, effect staging
  registry, IPC owner, Gateway admissions, Gateway Runner failure filter and
  the scripted stand-ins.
- **Runner.** Image, commands and phases stay under the Engineer's profile.
- **Authorization model.** The profile limits what the Test role may write.
  No new separation-of-duties rule was added: application specialists can
  still edit a test file inside the signed scope, as before.

### Compatibility and migration

- Version-1 profiles keep their validation, matching, canonical JSON and
  digest byte for byte; earlier approvals and history stay valid. The npm
  template stays a version-1 profile.
- A version-1 suffix maps losslessly to a version-2 convention (`.test.ts` is
  `{suffix: ".test", extension: ".ts"}`), and the mapped profile takes the same
  decisions on the existing fixtures. The mapped profile is nevertheless a
  different profile with a different digest.
- **Nothing converts a profile automatically.** Moving to version 2 is an
  explicit Engineer edit: the console editor writes a version-2
  `test_sources` into the profile, the Engineer saves the policy, and the next
  approval shows the profile as changed ("Test-source profile version: 1 → 2").
- A repository may still declare its profile in `.github/test-profile.json`
  (default branch, reviewed merge). It is validated like any other profile and
  shown to the Engineer before signing.

### Console

The policy dialog has a test-sources editor: the active profile and its
version, the presets above, test folders, conventions chosen from the closed
lists, a preview of the files at the repository head that would be test
sources (and of the other files in the test folders, which the Test role
cannot write), the validator's message for invalid or unsupported
configurations, and a note that any change requires a new approval. The
preview is read-only. Models and specialist agents have no access to the
profile.

### Limitations of path-based identification

- A matching name does not show that a file contains meaningful tests, or any
  test. The Engineer reviews the Draft PR.
- Test code is untrusted code run in a throw-away container; a test can make a
  phase pass trivially. Test-runner configuration files (`conftest.py`,
  `TestMain`, `testdata/`) can change what runs: configuration files are
  never test sources, but Go `TestMain` lives in an ordinary `_test.go` file.
- **Rust unit tests** (`#[cfg(test)]` modules inside source files) cannot be
  separated from application code by path and are not supported; only
  integration tests in a dedicated root are.
- Structured failure details (failing tests, messages) are parsed only from
  Vitest and the TypeScript compiler. Other ecosystems get PASS/FAIL per phase.

Source: `poc/packages/plan-contracts/src/gitea-permission-containment.mjs`,
`project-profile.mjs`; console editor in `poc/engineer-console/public/app.js`,
preview in `poc/engineer-console/src/policy.mjs`. Tests:
`plan-contracts/test/test-source-profile-v2.test.mjs` (decision matrix per
ecosystem, closed vocabulary, canonical paths, provenance, version-1
digests), `orchestrator-runtime/test/test-source-profile-consistency.test.mjs`
(one matcher at every enforcement point, proposer decisions),
`engineer-console/test/test-source-profile.test.mjs` (explicit migration,
change reporting, preview, API).

## 3. Scalability

The complete inventory is in [`SCALABILITY_LIMITS.md`](SCALABILITY_LIMITS.md).

### Changes in this branch

- **Write-set mode check.** It fetched the whole recursive tree, which Gitea
  truncates at 1000 entries; every write-set failed on larger repositories.
  It now reads only the directories on the written paths. Same checks, cost
  independent of repository size.
- **Approval bound.** The review dialog states the 128-permission bound and
  the server explains a refusal.
- **Repeated failed detection.** The repository list no longer re-fetches the
  tree of a repository whose staging detection failed at the same commit.
- **Large proposals in the review.** The tree, collapsing, filtering and the
  linear-time state update replace the flat list.

### Mechanism-specific constraints

- **DeleMAS:** at most 128 permissions per credential, the `q` of the q-SDH
  assumption. Unchanged.
- **CapAgent (upstream):** a restriction value holds at most 255 bytes, so the
  adapter splits whitelists of more than 15 exact resources into several
  capabilities; a request is valid for 8 seconds. Unchanged.
- **CapAgent (adapter):** the 128-permission bound mirrors DeleMAS so that
  both mechanisms receive the same approved sets.

### Limits that bind first

- **Repository size:** the 4096-path snapshot, the Planning token budget (the
  full path list is sent to the Planner on every turn), the 256 KiB signed
  Planning checkpoint, and Planning reads that fail on files above 24 KB or
  directories above 200 entries.
- **Requirement size:** 128 approved permissions, 24 Children and 25
  decisions per session, 160 model calls per session, and an operational Root
  of about 28 minutes.

None of these was raised in that work: each one is a security bound, a cost
bound or part of what the Planner sees, and changing it is a separate decision.
On 23/12/2026 only three token ceilings were raised (session, adaptive
execution, one Planning call; see
[`SCALABILITY_LIMITS.md`](SCALABILITY_LIMITS.md), "Budgets of the final
evaluation").

### Recommendation for the experimental campaign

- Select repositories below about **3000 files** (4096 paths including
  directories) whose source files are mostly under 24 KB, until the Planner
  snapshot is redesigned.
- Select requirements that touch about **5–20 files**, so that the approved
  set stays well below 128 permissions and the plan fits 24 Children, with
  room for repair cycles.
- Vary repository size and requirement size **independently**: a large
  repository with a small requirement exercises only the repository-size
  limits.
- Keep JavaScript/TypeScript repositories on their version-1 profiles for
  continuity with earlier results; use version-2 profiles for other languages
  and record the profile version with each session.
- Treat Python, Go, Java/Kotlin and Rust (integration tests) as supported for
  authorization; expect less detailed repair feedback outside Vitest/TypeScript.

### Decisions requested before larger experiments

1. **Planner snapshot.** Send a bounded or digest-referenced view of the
   repository instead of the full path list on every turn (changes what the
   Planner sees and the cost model).
2. **Session budgets.** Children, decisions and model calls per session, for
   requirements above about 20 files.
3. **Operational Root lifetime** and signed-approval expiry for long
   sessions.
4. **Path alphabet.** Whether files outside `[A-Za-z0-9_@.-]` should be hidden
   from the Planner or the canonical resource rule extended.
5. **Two-directional separation of duties** for test files (not implemented).
6. **Failure parsers** for pytest, Go, JUnit and Cargo.

## 4. Validation

All end-to-end sessions are scripted: deterministic stand-in models drive the
real Planning, review, Gateway, OPA, Gitea, Runner and chain services. No
model provider was called, so none of this validates real-model behaviour.

- **Unit and integration suites.** The Node suites (console, plan contracts,
  Orchestrator runtime, Gateway, agent runtime, Runner, Orchestrator,
  MCP shared), OPA, the Rust crates, Solidity and the CapAgent binding and
  mechanism tests pass. New tests cover the review tree, the version-2
  decision matrix and consistency across enforcement points, the console
  profile editor and preview, the tree-mode lookup on large repositories and
  the console bounds.
- **JavaScript/TypeScript equivalence.** The default and optimized scripted
  scenarios (planning, approval, delegation, composite reads, atomic
  write-sets, tests, repair, failure, stop) were run on an image built from
  this branch with DeleMAS and with CapAgent: 26 sessions, each with a
  sequence of Gateway decisions identical to the same scenario on `main`,
  every allowed decision with verified attribution.
- **Python fixture (version-2 profile).** A small Python repository with a
  `tests` root and the `test_*.py` convention, configured through the
  console API, ran with both mechanisms: the Backend specialist published a
  three-file write-set, the Test specialist updated `tests/test_stock.py` and
  created `tests/test_threshold.py` in one write-set, the Runner ran
  `python -m unittest` in the profile's Python image (PASS) and a Draft PR was
  opened. `tests/conftest.py` was not a test source (it was edited by an
  application specialist inside the signed scope, as the authorization model
  allows).
- **Test role refused on application files.** With the scripted probe
  `test_application_file`, the first Test write targeting an application file
  was denied by the owner (`test_write_outside_test_sources`) with both
  mechanisms on the Python fixture, and with DeleMAS on a JavaScript fixture
  (version-1 profile). The denial ends the session.
- **Large repositories.** On the pinned Gitea, a 1534-entry repository is
  returned as 1000 entries with `truncated: true` by a single recursive
  listing; the new mode check reads the needed directories exactly.
- **Review dialog.** Rendered against the real console for a CapAgent session
  and, with a stubbed API, for proposals of 27 and 63 permissions: filtering,
  partial selection and the submitted ids were checked to be exactly the
  selected proposal permissions.
