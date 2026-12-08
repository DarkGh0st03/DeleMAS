# Delegation depth policy: real-stack integration check (07/12/2026)

Free check with no AI and no paid API (`GEMINI_API_KEY` empty). It verifies
the native Gateway verifier ABI and the trusted depth policy
([`docs/DELEGATION_DEPTH_POLICY.md`](../../DELEGATION_DEPTH_POLICY.md))
end to end on a real stack. It is not an experimental campaign and does not
replace any earlier measurement.

## Environment

- Sources: the working tree of the commit that adds this folder
  (`feature/rust-depth-enforcement`, from `main` `f1e8ac80`).
- Stack: isolated Compose project (`dpdepth`, separate volumes, network and
  ports), with Gitea, OPA (`poc/opa/policy.rego` unchanged), Anvil +
  registries freshly bootstrapped, the Runner and the Engineer console. No
  staging service. Repository `thesis/campus-library` from a copy of a local
  Gitea volume.
- Image `delemas-app:depth-policy` (`sha256:74fc040d…`): this tree's `poc/`,
  `deploy/` and `blockchain/did-client/` over a previous local app image with
  identical lockfiles (its `node_modules` reused). Both Node-API addons were
  built from this tree in `rust:1.99.0-bookworm` (glibc ≤ 2.34 symbols). All
  371 source files of this tree are byte-identical in the image; 22 extra
  files of the base image are modules this tree does not import.
- `DELEMAS_FREE_MODES=1` (scripted planner and agents, as in the offline
  sandbox).

## Results

**Loader.** The Gateway verifier started (`Gateway verifier: OK`) through
`loadDirectCoreRustVerifier`, which now requires the
`verify_verifiable_presentation_with_depth_policy` export. The built addon
exposes only that verification export and `assert_verification_ready`.

**Scripted session** ([`scripted-session-summary.json`](scripted-session-summary.json)):
`completed`, 9 approved permissions, 11 of 11 Gateway decisions allowed (Rust
verification with the roster-derived policy, then OPA): Orchestrator Planning
read and `create_branch`/`create_pull_request` with its Root, `data` and
`test` specialists' reads, writes (including a two-file write-set) and
`run_tests` with their Child credentials. Runner PASS, Draft PR #566 on the
local Gitea. Depth values are not logged per decision. Acceptance under a
policy that admits only depth 0 for the Orchestrator DID and depth 1 for
specialist DIDs implies those depths.

**Real-addon probe** ([`real-addon-probe.mjs`](real-addon-probe.mjs),
[`real-addon-probe-result.json`](real-addon-probe-result.json)), run in the app
container while the session waited for review. The Orchestrator wallet
signed one VP for the active preliminary Root (depth 0). The same VP,
context and challenge were then verified by the real addon against the real
chain, changing only the depth policy:

| Policy | Expected | Outcome |
|---|---|---|
| PoC policy derived from the roster (exact JSON sent by the Gateway) | accept | accept, depth 0 |
| `{"max_depth":0}` | accept | accept, depth 0 |
| Orchestrator at exact depth 1 (role mismatch, within max 1) | reject | reject |
| Orchestrator not listed, unlisted presenters denied | reject | reject |
| `{}` (no maximum) | reject | reject |
| Unknown field | reject | reject |
| Empty string | reject | reject |
| `DirectCoreRustVerifier`, roster mapping this DID to a depth-1 role | reject | reject |
| `DirectCoreRustVerifier`, correct roster | accept | accept, depth 0 |

Because the same VP is accepted before and after under valid policies, the
rejections come from the depth policy alone (the addon redacts its error
messages). No depth-1 VP was probed directly: Child acceptance is evidenced
by the session above, and depth-1 rejections by the Rust and adapter tests.
