# Scalability limits of the comparison platform

Inventory of the size, count, time and token limits that matter when the
platform runs on larger repositories or larger requirements. It covers the
common infrastructure and both delegation mechanisms. Values were read from
the code of this branch (paths are relative to the repository root) and from
the upstream CapAgent C library at revision `b335d83` (cited as
`capagent:`). Line numbers refer to the state before the changes listed in
"Status in this branch" and may have moved by a few lines. Items marked
**(est.)** are arithmetic estimates, not measurements.

Legend
- **Scope**: COMMON = shared infrastructure, used by both mechanisms. DeleMAS = DeleMAS-only (Rust credential or crypto path). CapAgent-UP = upstream C library. CapAgent-AD = integration adapter (JS, N-API or Gateway verifier).
- **Kind**: SEC = security constraint. RES = resource or cost bound. PoC = hard-coded PoC limitation. "cfg: X" names the environment variable that changes it.
- **Impact**: T = depends on the total repository size (paths, bytes, tree). R = depends on how many resources one requirement touches. Total repository size and the number of resources relevant to one requirement are different things: a large repository with a small requirement is bound by T rows only.
- **Raise?**: whether raising it looks necessary for repositories of a few thousand files with requirements touching about 5–40 files.

## Status in this branch

| Finding | Status |
|---|---|
| Write-set mode check fetched the whole recursive tree in one page; Gitea caps tree pages at 1000 entries (checked on the pinned Gitea 28.0.0: a 1534-entry repository returns 1000 entries with `truncated: true`), so every write-set failed on larger repositories | **Fixed**: only the directories on the written paths are read, every page, fail-closed bound of 50 000 entries per directory (`gitea-client.ts` `getTreeModes`) |
| Review dialog did not show the 128-permission approval bound; the server refused larger selections with "Select at least one valid permission" | **Fixed**: bound shown, approval disabled above it, explicit server message. The bound is unchanged |
| Repository list re-fetched the tree of a repository whose staging detection failed | **Fixed**: a failure is remembered for the same head commit; a new commit or an explicit analysis retries |
| Stale comment on the failure budget (`sessions.mjs`) | **Fixed** |
| Flat permission list hard to inspect for large proposals | **Fixed**: hierarchical review (see [`APPROVAL_AND_TEST_PROFILES.md`](APPROVAL_AND_TEST_PROFILES.md)) |
| Planner received the snapshot file list three times per turn (first message and two tool enums) | **Fixed** (pre-pilot refinement): once, in the first message; tool schemas take a bounded path checked against the trusted snapshot at the read boundary. See "Pre-pilot Planner refinement" at the end |
| A Planning read over 24,000 bytes (or over the 524,288-byte cumulative bound) ended the whole Planning | **Fixed**: recoverable refusal with the size and no content; the bounds are unchanged; authorization and evidence failures stay fatal |
| The 256 KiB signed checkpoint overflowed only after Planning had spent its model budget | **Mitigated**: a strict lower-bound check refuses, before any model call, a snapshot that can never fit; format and bound unchanged |
| Everything else below | **Retained**, see "Retained limits and decisions" at the end |

## A. Repository snapshot paths and path syntax

| Location (constant) | Value | Rationale (quoted or "not stated") | Enforced at | Scope | Kind | Impact | Raise? |
|---|---|---|---|---|---|---|---|
| `poc/engineer-console/src/gitea.mjs:90,101` `repositoryTree({maxPaths=4096})` | files + directories ≤ 4096. The count includes the root `""`, so 4095 real paths | "too large for Planning" (error text) | console tree fetch (Planning `sessions.mjs:906`, staging detection `app.mjs:102`) | COMMON | PoC/RES | **T**: refuses the whole repository before Planning | **Yes, at the upper end.** 3–4k files plus ~15–25% directories crosses it. Raising it alone is not enough (see the 256 KiB checkpoint in C and the 48k tokens per call in L) |
| `gitea.mjs:96,106` `per_page=1000`, `page > 10` | ≤ 11 pages of 1000 tree entries | not stated | console | COMMON | RES | T | Only if 4096 is raised above ~11k |
| `poc/packages/orchestrator-runtime/src/trusted-engineer-authority.ts:117-119` `maxPaths = hierarchical ? 4096 : 128` | each list ≤ 4096 (hierarchical) or ≤ 128 (exact-path Root) | "The signed Root stays O(1) for this explicit read-only mode; trusted snapshot paths stay bounded independently of Root permission count" | preliminary Root construction, also rechecked in the checkpoint (`trusted-authority-planning-checkpoint.ts:53`) | COMMON | RES | T | Same as the console bound. The console always sets `hierarchical_preliminary_read: true` (`sessions.mjs:912`) |
| `trusted-planning-discovery-ledger.ts:8` `MAX_PATHS=4096` | ≤ 4096 files and ≤ 4096 directories, counted separately | "Bounded, source-derived Planning discovery" | ledger (dynamic discovery only; the console does not enable it) | COMMON | RES | T | No (unused by the console) |
| `trusted-planning-discovery-ledger.ts:33` dynamic roots | 1–8 roots | not stated | ledger | COMMON | PoC | T | No |
| `trusted-engineer-authority.ts:74` path length | ≤ 1024 chars; no `%`, `\`, control characters or `.`/`..` | not stated | snapshot / Root | COMMON | SEC | T | No |
| `poc/packages/plan-contracts/src/authorization-envelope.mjs:9,18-19,22` `SEG`, segment ≤ 120, URI ≤ 1024 | each decoded path segment must match `[A-Za-z0-9_@.-]+`, ≤ 120 chars; resource URI ≤ 1024 | not stated (canonical-resource check) | proposal, grant and receipt validation (`authority-only-approval.mjs:109,146`) | COMMON | SEC | **T**: files whose names contain spaces, `+`, `~`, `()`, `#` or non-ASCII cannot be granted, although they appear in the snapshot | **Likely, for real repos**, or exclude such paths from the snapshot shown to the model |
| Path ≤ 240: `trusted-planning-discovery-ledger.ts:11`, `authority-only-planning-proposal.ts:67`, `trusted-adk-planner.ts:525,533` (zod), `poc/packages/agent-runtime/src/adk-specialized-agents.ts:174` | 240 chars | not stated | proposal compiler, planner tools, worker Task paths | COMMON | PoC | T (deep trees) | Rarely |
| Path ≤ 512: `poc/apps/gateway/src/gitea-client.ts:90,673,793,919`, decision proposer `:143,169`, `poc/apps/orchestrator/src/gemini-session-budget.mjs:87`, intent and evidence journals | 512 | not stated | Gateway / Gitea client, budget fingerprinting | COMMON | PoC | T | No |
| `poc/apps/gateway/src/validation.ts:78` `validateRepositoryPath` | ≤ 2048 | not stated | Gateway request normalisation | COMMON | SEC | T | No |

## B. Repository discovery and file reading

| Location (constant) | Value | Rationale | Enforced at | Scope | Kind | Impact | Raise? |
|---|---|---|---|---|---|---|---|
| `gitea.mjs:112,121` `fileText({maxBytes=65536})` | 64 KiB per console read; a larger file reads as `undefined` | "Text of one small file" | console: default policy `.github/test-profile.json` (`app.mjs:116`, `sessions.mjs:877`), staging detection (`app.mjs:104`) | COMMON | PoC | T (large `package.json` or lockfiles only) | No |
| `poc/engineer-console/src/staging-detect.mjs:14` `MAX_READS=12` | ≤ 12 files read for staging detection | not stated | console | COMMON | RES | T | No |
| `gitea.mjs:51` / `:118` | 120 s per admin API call / 20 s per raw file read | not stated | console | COMMON | RES | T (tree pages) | No |
| `gitea.mjs:64,128` `limit=50` | ≤ 50 repositories listed; ≤ 50 open PRs scanned | not stated (Gitea `MAX_RESPONSE_ITEMS` default is 50) | console | COMMON | PoC | neither | No |
| `poc/packages/orchestrator-runtime/src/trusted-adk-planner.ts:359,432` | ≤ 64 read calls per Planning; a `read_files` batch counts each path | not stated | Planner (also `trusted-authority-planning-checkpoint.ts:51` `verified_source_reads ≤ 64`) | COMMON | RES | R | Probably not for 5–40 files |
| `trusted-adk-planner.ts:407,454` | ≤ 24,000 bytes per file; ≤ 524,288 bytes cumulative | not stated | Planner | COMMON | RES | **T** (file sizes): any larger file makes the read fail. Because `denied=true` is fatal (`:598-604`), **the whole Planning fails** | **Yes** (or make the refusal non-fatal) |
| `trusted-adk-planner.ts:382`, `gitea-client.ts:294`, `trusted-planning-discovery-ledger.ts:9` `MAX_PER_LIST=200` | ≤ 200 entries per directory listing | "exceeds the 200-entry limit" | Gateway Gitea client, Planner, ledger | COMMON | RES | **T** (wide directories). Listing such a directory fails Planning (fatal, as above) | **Maybe**: depends on the repository layout |
| `trusted-adk-planner.ts:427`, `composite-authorization.ts:26` `MAX_COMPOSITE_ACTIONS=12`, `orchestrator-gateway-client.ts:45`, `orchestrator-gateway-transport.ts:230`, `trusted-planning-gateway-port.ts:114` | 2–12 files per Planning `read_files` VP | not stated | Planner, Orchestrator client and transport, Gateway | COMMON | RES | R | No |
| `composite-authorization.ts:460-462` | combined composite read result ≤ 2 MiB | not stated | Gateway | COMMON | RES | T | No |
| `trusted-adk-planner.ts:478` | ≤ 6 Agent Card reads | not stated | Planner | COMMON | RES | neither | No |
| `gitea-client.ts:1164` / `validation.ts:171` | read or write content ≤ 2,000,000 bytes; binary files are refused | "2 MiB Gateway read limit" | Gateway | COMMON | RES | T (file sizes) | No (token limits bind first, see L) |
| `gitea-client.ts:174` `timeoutMs ?? 3_000` | **3 s per Gitea API call in execution**. `canonical-owner-deployment.mjs:166-168` passes no `timeoutMs`; Planning uses 30 s (`sessions.mjs:930,934`) | not stated | execution Gateway Gitea client (reads, writes, compare, tree) | COMMON | PoC | **T**: full-tree calls (`getTreeModes`) and large files slow down with repository size | **Likely** |
| `gitea-client.ts:1081` `getTreeModes` `?recursive=true&per_page=10000` and `truncated===true` → error | entire recursive tree in one page | "recursive, untruncated" | write-set executor (`trusted-authority-only-write-set-executor.ts:163-164`; write sets are on by default, `sessions.mjs:384`) | COMMON | PoC | **T**: Gitea clamps `per_page` to `[api] DEFAULT_GIT_TREES_PER_PAGE` (default 1000, not overridden in `compose.yaml:101-113`) **(Gitea default)**. A repository with > 1000 tree entries then returns `truncated` and every write set is denied | **Yes (must fix)**: per-path lookup or paging |

## C. Planning context and proposal limits

| Location (constant) | Value | Rationale | Enforced at | Scope | Kind | Impact | Raise? |
|---|---|---|---|---|---|---|---|
| `poc/engineer-console/src/app.mjs:68` / `public/index.html:140` `maxlength` | requirement 10–4000 chars | not stated | console API and UI | COMMON | PoC | neither | No |
| `trusted-authority-only-adk-decision-proposer.mjs:68` | requirement ≤ 6000 | not stated | Orchestrator decisions | COMMON | PoC | neither | No |
| `plan-contracts/src/authority-only-approval.mjs:106`, `trusted-authority-only-engineer-session.ts:101` | requirement ≤ 8000 | not stated | proposal / session | COMMON | PoC | neither | No |
| `authority-only-planning-proposal.ts:54-55`, `authority-only-approval.mjs:45`, `authorization-envelope.mjs:49-50` | proposal ≤ 256 permissions. The automatic `create_file` → `read_file`+`update_file` pairing (`:88-95`) is applied after the model's ≤ 256 and before the ≤ 256 recheck | not stated | proposal compiler, approval contract, envelope | COMMON | RES | R | No (128 binds first, see D/E) |
| `authority-only-planning-proposal.ts:44-45` | assumptions / uncertainties ≤ 16 entries × 400 chars | not stated | proposal compiler | COMMON | PoC | R | No |
| `trusted-adk-planner.ts:599` | final model JSON ≤ 65,000 chars | not stated | Planner | COMMON | RES | R | No |
| `trusted-adk-planner.ts:552-558` (first message) and `:519-536` (tool `z.enum(sp.files)`) | the **full snapshot** (all directories and files) goes into the first message, and, because the console does not enable discovery, all files again into two tool enums. ADK resends both every turn | not stated | Planner | COMMON | RES | **T**: tokens per call grow with the path count (see L) | **Yes (redesign)** |
| `trusted-authority-planning-checkpoint.ts:119,134,136` | signed checkpoint (snapshot + proposal) ≤ 262,144 bytes | "checkpoint exceeds bound" | checkpoint store (written after Planning, so the model cost is already spent) | COMMON | RES | **T**: ~4096 paths × ~55 B plus a proposal of ~40 KB exceeds it **(est.)**; long paths make it bind well below 4096 | **Yes**, or store the snapshot by digest |
| `trusted-authority-planning-checkpoint.ts:49` / `trusted-active-authority-planning.ts:27-28` | checkpoint lifetime ≤ 1 h (default 15 min). The console uses 25 min (`sessions.mjs:38` `PROPOSAL_REVIEW_MS`) | "canonical maximum is 1 h" | checkpoint | COMMON | SEC | R (review time for large proposals) | Maybe |
| `plan-contracts/src/planning-limits.mjs:8` `MAX_PRELIMINARY_ROOT_SECONDS`; `poc/apps/gateway/src/planning-revisions.ts:19` | read-only preliminary Root and Planning pin ≤ 45 min | "Planning inference can last up to 15 minutes, but the … Engineer must still have time to review" | Root issuance, Gateway | COMMON | SEC | neither | No |

## D. Signed grant / approval size

| Location (constant) | Value | Rationale | Enforced at | Scope | Kind | Impact | Raise? |
|---|---|---|---|---|---|---|---|
| `authority-only-approval.mjs:45` `pairsUnique` | grant ≤ 256 pairs | not stated | approval contract (`selectAuthorityOnlyGrant`, `validateAuthorityOnlyGrant`) | COMMON | SEC | R | No |
| `poc/engineer-console/src/sessions.mjs:313` | **≤ 128 selected permission IDs** | not stated | console approve | COMMON | SEC | R | Tied to E |
| `poc/apps/orchestrator/src/engineer-approval-server.mjs:270` | signed receipt ≤ 128 KiB (pretty JSON) | "Authority receipt exceeds bound" | approval server | COMMON | RES | R (fine at ≤ 256 pairs, ~50 KB **(est.)**) | No |
| `orchestrator-runtime/src/signed-authority-only-store.ts:16` `MAX_BYTES=128*1024` | receipt read ≤ 128 KiB | not stated | store | COMMON | RES | R | No |
| `engineer-approval-server.mjs:62` / `:19` | approval request body ≤ 32 KiB; protected files ≤ 256 KiB | not stated | approval server | COMMON | RES | R (128 IDs ≈ 2.5 KB) | No |
| `poc/apps/orchestrator/src/authority-only-engineer-review.mjs:44` | receipt `expiresAt = sign time + 30 min` | not stated | approval signing | COMMON | SEC | R (see K: it caps execution time) | **Yes** (see K) |
| `authority-only-approval.mjs:24` `MAX_LIFETIME` | receipt lifetime ≤ 24 h | not stated | contract | COMMON | SEC | neither | No |

## E. Permissions per DeleMAS credential / presentation

| Location (constant) | Value | Rationale | Enforced at | Scope | Kind | Impact | Raise? |
|---|---|---|---|---|---|---|---|
| `src/delegation/accumulator/accumulator_utils.rs:13` `MAX_PERMISSIONS_PER_CREDENTIAL` | 128 | "With the metadata element, a credential accumulates at most `MAX_PERMISSIONS_PER_CREDENTIAL + 1` elements: this is the q of the q-SDH assumption on which membership soundness relies" | Rust issuance (`delegation_issuer.rs:142`), verification of disclosed permissions (`delegation_verifier.rs:312`) | DeleMAS | **SEC** (cryptographic parameter) | R | **Borderline**: 40 files with exact grants is about 90–130 permissions **(est.)**. Raising it changes q (security analysis and parameters). Directory grants are the alternative |
| `src/delegation/authorization/authorization_context.rs:132` `MAX_REQUIRED_PERMISSIONS` | 128 per authorization context | "Bound untrusted requests before the verifier performs public-key work" | Rust verifier | DeleMAS | SEC/RES | R | No |
| `services/delemas-adapter/src/crypto.rs:703` | issued Root grant count 1–128 | "Invalid issued root grant count" | Rust adapter (Root inspection) | DeleMAS | SEC | R | Tied to the 128 above |
| `trusted-authority-only-engineer-session.ts:58`, `trusted-engineer-native-port.ts:79`, `trusted-engineer-direct-core-port.ts:79`, `trusted-engineer-authority.ts:162` | operational / preliminary Root ≤ 128 | not stated | TS owner and ports | COMMON (mirrors Rust) | SEC | R | Tied |
| `trusted-authority-only-child-issuer.ts:167`, `trusted-authority-only-execution-coordinator.ts:263`, `poc/apps/gateway/src/trusted-authority-only-admissions.ts:508` | Task / Child ≤ 128 | not stated | issuer, coordinator, Gateway admission | COMMON | SEC | R (Tasks are ≤ 16 anyway) | No |
| `poc/apps/gateway/src/direct-core-verifier.ts:194` | required permissions per presentation ≤ 128 | not stated | Gateway DeleMAS verifier | DeleMAS | SEC | R | No |
| `services/delemas-core-node/src/lib.rs:40-42` | context ≤ 64 KiB; VP ≤ 2,000,000 B; depth policy ≤ 16 KiB | not stated | N-API verifier | DeleMAS | RES | R | No |
| `src/delegation/verification/depth_policy.rs:22` `MAX_CONFIGURABLE_DEPTH` | 64 | not stated | Rust | DeleMAS | SEC | neither | No |

## F. CapAgent restriction and resource limits

> **Update 21/12/2026.** The table below is the inventory before the
> resource-size adaptation. Since `delemas-resource-size-v1` restriction and
> parameter values reach 131199 bytes, exact resources are canonical URIs
> (no tokens, no bundles, at most 128 per capability), directory scope forms
> reach 1024 bytes and a longer one maps to `-`. See
> [`CAPAGENT_RESOURCE_SIZE_ADAPTATION.md`](CAPAGENT_RESOURCE_SIZE_ADAPTATION.md)
> for the new limits and the remaining bounds (2 MB presentation, 128 KiB
> wallet wire). **22/12/2026:** files under one directory grant share one
> request; no infrastructure limit was changed.

| Location (constant) | Value | Rationale | Enforced at | Scope | Kind | Impact | Raise? |
|---|---|---|---|---|---|---|---|
| `capagent: include/capability.h:34` `CAP_RESTRICT_VALUE_MAX_LEN 256`, with `uint8_t value_len` (`:72`); checked in `core/capability.c:712`, `core/serialize.c:139` | effective restriction value ≤ 255 bytes | "Restriction value payload size in cap_restrict_t (bytes 0–255 inclusive)" | C library | CapAgent-UP | RES (wire format) | R | No |
| `poc/packages/capagent-mechanism/src/encoding.mjs:39-40` `TOKENS_PER_CAPABILITY=15`, `MAX_VALUE=255` | whitelist ≤ 15 tokens of 16 chars (15×16 + 14 separators = 254 B). Larger groups are split into a "bundle" | "A whitelist value is at most 255 bytes (CAP_RESTRICT_VALUE_MAX_LEN), i.e. 15 tokens" | adapter `groupPermissions` (`:113-116`) | CapAgent-AD (derived from UP) | PoC | R: ⌈n/15⌉ capabilities per operation; no hard failure | No |
| `encoding.mjs:41,72,119` `MAX_PARAM=256` | directory prefix scope form ≤ 255 (base ≈ 90 chars, so ≈ 165 chars of path **(est.)**); longer → `~token` (no prefix match) or "directory scope exceeds the CapAgent restriction limit" | "fail closed" | adapter | CapAgent-AD | SEC (fail closed) | T (deep directories, directory grants only) | No |
| `capagent: include/capability.h:37` `CAP_MAX_RESTRICTS 255` | ≤ 255 restrictions per `cap_info` | "restrict_count is uint8_t" | C (`capability.c:732`), N-API (`services/capagent-node/src/capagent_napi.c:128`) | CapAgent-UP | RES | neither (adapter uses 4 at Root, 3 at Child) | No |
| Chain / depth | no upstream maximum found (linked list); the adapter fixes depth 0/1 (`mechanism.mjs`, `capagent-verifier.ts:67`) | not stated | adapter | CapAgent-AD | SEC | neither | No |
| `capagent: include/capability.h:43-46` | request params ≤ 64 entries; key ≤ 63; value ≤ 256; serialised ≤ 2048 | not stated | C `core/params.c:39,63,69`; N-API `:239,275` | CapAgent-UP | RES | neither (adapter sends 9 params, ≈ 1.2 KB max **(est.)**) | No |
| `capagent: include/capability.h:25` `CAP_REQUEST_DEFAULT_TTL_SECONDS 8` (`capability.c:1144`) | **request valid for 8 s**. The adapter does not override it (`capagent_napi.c:249`). Gateway revalidation is refused after expiry (`capagent-verifier.ts:128`) | "request default lifetime is short" | C library / Gateway CapAgent verifier | CapAgent-UP | SEC | T, indirectly: write-set staging plus re-verification grows with repository size (full-tree calls, B) | **Watch**: measure the write-set latency on large repositories |
| `capagent: include/capability.h:31` `CAP_DESC_MAX_LEN 256` | description truncated | not stated | C | CapAgent-UP | PoC | neither | No |
| `capagent_napi.c:42` `MAX_JSON 4 MiB`; `:191,212` spec ≤ 64 KiB | capability / request JSON ≤ 4 MiB | not stated | N-API | CapAgent-AD | RES | R | No |
| `encoding.mjs:88`, `mechanism.mjs:227` | 1–128 permissions per credential and per presentation | not stated (mirrors DeleMAS) | adapter | CapAgent-AD | PoC | R | Not required by upstream |
| `poc/apps/gateway/src/capagent-verifier.ts:69-70,168-169` | 1–128 requests per presentation; each ≤ 256 KiB; VP ≤ 2,000,000 chars | not stated | Gateway CapAgent verifier | CapAgent-AD | SEC/RES | R | No |
| `encoding.mjs:49` | resource URI ≤ 2048 for tokens | not stated | adapter | CapAgent-AD | PoC | T | No |

## G. Wallet request sizes

| Location (constant) | Value | Rationale | Enforced at | Scope | Kind | Impact | Raise? |
|---|---|---|---|---|---|---|---|
| `services/delemas-adapter/src/engineer_native.rs:29-30,111-112` | request ≤ 128 KiB; response ≤ 1 MiB (silently not written if larger); 10 s read/write timeout | not stated | Rust Engineer and role wallets (`start_role_wallet`, `delemas-engineer-node/src/lib.rs:177`) | DeleMAS | RES | R (credential size grows with permissions; not measured) | Probably not at ≤ 128 permissions |
| `services/delemas-engineer-node/src/lib.rs:34-37` | input ≤ 128 KiB; response ≤ 1 MiB; owner start / operation timeout 90 s | not stated | N-API | DeleMAS | RES | R | No |
| `orchestrator-runtime/src/trusted-engineer-native-port.ts:20,38` `SHA_MAX` | response ≤ 2 MiB; 90 s | not stated | TS client | DeleMAS | RES | R | No |
| `poc/engineer-console/src/capagent-role-wallet.mjs:18,33` | request ≤ 128 KiB; response ≤ 1 MiB; 10 s | "Same owner-private wire as the DeleMAS Rust wallets" | CapAgent wallet | CapAgent-AD | RES | R: Root envelope with 128 exact permissions ≈ 30–50 KB **(est.)** | No (measure) |
| `poc/packages/agent-runtime/src/trusted-effect-staging-unix-ipc.ts:31` | IPC body ≤ 4096; ack ≤ 1024; ≤ 1024 live nonces | not stated | worker ↔ owner staging IPC (identifiers only) | COMMON | SEC | neither | No |

## H. Reads, writes and effects per Task

| Location (constant) | Value | Rationale | Enforced at | Scope | Kind | Impact | Raise? |
|---|---|---|---|---|---|---|---|
| `plan-contracts/src/gitea-permission-containment.mjs:124` `MAX_TASK_READS` | 15 | "Most files one edit Task may read (the edited file plus its context)" | grant shapes (`:135,156,207`), `trusted-read-batch.ts:145`, `trusted-effect-staging-task-registry.ts:68,81,95`, `trusted-effect-staging-unix-ipc.ts:299,304`, `trusted-authority-only-sequential-write-set-stager.ts:69` (literal 15), `scripted-execution-models.mjs:119` | COMMON | SEC (least privilege) / RES | R | No |
| `gitea-permission-containment.mjs:175` `MAX_TASK_WRITES` | 8 | "maximum number of writes in ONE write-set Task (decision repair)" | shape `:207`; literals in many places (consistency issue 4) | COMMON | SEC/RES | R. An update must also be read in the same Task, so 8 updates leave 0 context reads | No |
| `gitea-permission-containment.mjs:177` `MAX_TASK_EFFECTS` | 16 | "maximum total permissions/effects of a Task (decision D2)" | shape `:195`; `task-registry.ts:96`, `sequential-effect-journal.ts:95,131`, `sequential-read-update-stager.ts:94`, decision proposer `:415`, choice diagnostic `:123`, `scripted-execution-models.mjs:143` | COMMON | SEC/RES | R | No |
| `trusted-write-batch.ts:32-33`, `trusted-authority-only-write-set-intent-journal.ts:19-20` | write set ≤ 6 MiB of JSON; ≤ 4,000,000 B in total; ≤ 2,000,000 B per file | "decision: 6 MiB" | Gateway | COMMON | RES | T (file sizes) | No |
| `adk-specialized-agents.ts:173,182`, `private-mcp-task-registry.ts:89,99`, `executor.ts:95`, `trusted-authority-only-a2a-owner.ts:228` | ≤ 32 paths or file permissions per Task | not stated | worker runtime / A2A owner | COMMON | SEC | R | No (≥ 16) |
| `poc/engineer-console/src/sessions.mjs:384` (`DELEMAS_BATCH_WRITES`), `:481` (`DELEMAS_BATCH_READS`) | write sets / batch reads on by default | "Write sets: on by default" | console | COMMON | PoC, cfg: `DELEMAS_BATCH_WRITES=0`, `DELEMAS_BATCH_READS=0` | R: with single writes, one file = one Child | Keep on |

## I. Tasks and Child credentials per session

| Location (constant) | Value | Rationale | Enforced at | Scope | Kind | Impact | Raise? |
|---|---|---|---|---|---|---|---|
| `sessions.mjs:413` `childCount` (Gemini 24; scripted `min(24, tasks + 2(f-1))`) | 24 Children | "One Child per Task; the free mode also reserves two per repair cycle" | `trusted-authority-only-execution-budgets.mjs:7`, `canonical-owner-deployment.mjs:111`, `scripted-execution-models.mjs:164` | COMMON | SEC (bounded authority) / RES | **R**: 40 files need ≥ 5 write-set Tasks with 0 context, realistically ~8–12, plus tests, `run_tests` and 2 Children per repair. Without write sets, ≈ 20 files max **(est.)** | **Likely, for 30–40 files** |
| `sessions.mjs:472`, `execution-budgets.mjs:16`, `trusted-authority-only-adaptive-work-loop.mjs:15`, `trusted-authority-only-operational-launcher.mjs:56`, `trusted-authority-only-review-host.mjs:839` | ≤ 25 Orchestrator decisions (`min(childCount+1, 25)`) | "24 signed Tasks may therefore require a 25th owner-budgeted model turn, never a 25th Child" | all listed | COMMON | SEC/RES | R | Together with the 24 Children |
| `review-host.mjs:977` | ≤ 8 Branch decisions | "branch exceeds original decision budget" | review host | COMMON | RES | neither | No |
| `trusted-authority-only-execution-coordinator.ts:33` `MAX_TASKS` | ≤ 256 Task registrations / epochs (decision proposer `:73-75`: ≤ 255 previous, epoch ≤ 256) | not stated | coordinator | COMMON | RES | R | No |
| `decision-proposer.mjs:164` | ≤ 24 specialist "no change" outcomes | not stated | decision proposer | COMMON | RES | R | Together with the 24 Children |
| `plan-contracts/src/planning-limits.mjs:13` `MAX_ADAPTIVE_SOURCE_OBSERVATIONS`; decision proposer `:128,152` | ≤ 8 source observations × 4096 chars | "Bounds the decision context (and cost)" | review host `:896`, decision proposer | COMMON | RES | R | Maybe |

## J. Repair and failure budgets

| Location (constant) | Value | Rationale | Enforced at | Scope | Kind | Impact | Raise? |
|---|---|---|---|---|---|---|---|
| `sessions.mjs:412` `maxVerifiedFailures` | 4 (Gemini) / 3 (scripted) | comment at `:470-471` is stale ("up to two … free runs stop at the first one") | owner budget (`execution-budgets.mjs:18` ≤ 4 and ≤ maxDecisions), review host `:723,1485`, decision proposer `:79,186` | COMMON | RES | R. Each repair costs 2 Children (`:410-411`) | No |
| `execution-budgets.mjs:9`, `review-host.mjs:193,727` | default 2 when no owner budget | "Existing default: two authenticated Test FAILs" | as above | COMMON | RES | R | No |
| `poc/engineer-console/src/provider-retry.mjs:26` `SESSION_MAX_PROVIDER_RETRIES` | 24 HTTP 503 retries per session (3 per call: 2/4/8 s) | docs/POC_LIMITATIONS.md | console retry layer | COMMON | RES | R | No |
| `trusted-adk-planner.ts:308`, `sessions.mjs:1068` | ≤ 2 proposal revisions (Gemini), 0 scripted | not stated | Planner | COMMON | RES | neither | No |

## K. Planning and execution timeouts / lifetimes

| Location (constant) | Value | Rationale | Enforced at | Scope | Kind | Impact | Raise? |
|---|---|---|---|---|---|---|---|
| `sessions.mjs:1068-1070` | Gemini Planning: 24 turns, 180 s per call, 12,288 output tokens, 600 s total, thinking LOW; scripted: 3 turns | not stated | console → Planner | COMMON | RES | T (more reads, larger context) | Maybe (600 s) |
| `trusted-adk-planner.ts:306-319` | hard caps: turns ≤ 96; call 1–360 s; output ≤ 32,000; total ≤ 900 s | not stated | Planner | COMMON | RES | — | — |
| `authority-only-engineer-review.mjs:44` + `sessions.mjs:536-538` | **operational Root validity = (receipt expiry − now) − 120 s ≤ ~28 min**, minimum 300 s; the 7200 s cap never binds | "The operational Root may not outlive the signed approval" | console / owner | COMMON | SEC | **R**: all Children, decisions and test runs must finish inside ~28 min | **Yes**, for 20–40-file requirements |
| `canonical-owner-deployment.mjs:36,46-47` | each Child needs ≥ 60 s left + 30 s clock margin | "Too little time left ends the session clearly" | owner deployment | COMMON | SEC | R | Follows the Root |
| `gemini-session-budget.mjs:304` | 180 s per Gemini call (hard-coded) | "Original paid A2A/Planning budget: up to three minutes per call" | budget wrapper | COMMON | RES | R | No |
| `decision-proposer.mjs:39-40` | Gemini decision: 180 s call / 190 s decision (scripted 25/30 s) | "Deliberate research-only timing policy" | decision proposer | COMMON | RES | R | No |
| `poc/engineer-console/src/gemini-models.mjs:71-82` | worker turns per Task: backend 20, frontend 14, docs/data/devops 10, test 10; 180 s per call | "tuned on earlier real Gemini sessions" | worker ADK | COMMON | RES | R | Maybe |
| `poc/packages/agent-runtime/src/adk-a2a-handler.ts:273-281,340` | defaults 8 turns / 60 s; +1 turn per extra signed read; ≤ 100 turns; ≤ 360 s per call | "Each further signed context read costs exactly one more model turn" | worker handler | COMMON | RES | R | No |
| `canonical-owner-deployment.mjs:306` | worker → Gateway: 60 s (test 900 s) | not stated | worker tool client | COMMON | RES | T (Gitea latency) | Maybe |
| `canonical-owner-deployment.mjs:235,241,247` | worker prepare TTL: 120 s (test 1200 s) | not stated | Gateway prepare | COMMON | SEC | R | No |
| `sessions.mjs:927,928,930` | Planning Gateway: prepare TTL 120 s; OPA 5 s; Gitea 30 s | not stated | Planning Gateway | COMMON | RES | T | No |
| `gitea-client.ts:174` | execution Gitea 3 s (see B) | not stated | execution Gateway | COMMON | PoC | **T** | **Likely** |
| `poc/apps/gateway/src/runner-client.ts:147` / `test-runner-controller/src/isolated-executor.ts:49` `MAX_RUN_TOTAL_MS` / `config.ts:79,83` / `adk-a2a-handler.ts:391` | Gateway→Runner 900 s; Runner total ≤ 840 s; per phase 600 s; Test agent runner wait 960 s | "Must finish before the canonical Gateway -> Runner 900s timeout" | Runner, Gateway, worker | COMMON | RES, cfg: `TEST_RUNNER_PHASE_TIMEOUT_MS`, `TEST_RUNNER_TOTAL_TIMEOUT_MS` (≤ 840000) | T (test-suite size) | Maybe (large suites) |
| `sessions.mjs:38` `PROPOSAL_REVIEW_MS`; `engineer-approval-server.mjs:20` | proposal reviewable 25 min; Engineer login session 15 min | "How long the Engineer may review a proposal (canonical maximum is 1 h)" | console / approval server | COMMON | SEC | R (reviewing 100+ permissions) | Maybe |

## L. Model-call and token budgets (Gemini)

| Location (constant) | Value | Rationale | Enforced at | Scope | Kind | Impact | Raise? |
|---|---|---|---|---|---|---|---|
| `gemini-session-budget.mjs:136-137` `SESSION_MAX_CALLS`, `SESSION_MAX_REPORTED_TOKENS` | 160 calls and 1,250,000 reported tokens per session, shared by all roles (1,000,000 until 23/12/2026) | "prevents an unbounded sequence of delegated Tasks … NEVER a guaranteed monetary spending limit" | `SessionModelUsageBudget` | COMMON | RES (cost) | **R**: Planning ≤ 24 + decisions ≤ 27 + ~10 turns × Tasks. 10–12 Tasks reach about 160 **(est.)** | **Likely** |
| `gemini-session-budget.mjs:371-397` `PRIVATE_GEMINI_SESSION_LIMITS` | planning 24 calls / 450k / **65,536 per call** (48,000 until 23/12/2026); adaptive-execution 27 / 650k (500k until 23/12/2026) / 48k; backend 480 / 1M / 65,536; frontend 336; test 240; docs, data, devops 120 / 500k | "Limits per model INSTANCE and entire SESSION" | `BudgetedGeminiModel` | COMMON | RES | **T for Planning**: every Planning call carries the whole snapshot about 3 times (C). ~1,000 files ≈ 40k tokens before any read **(est.)**. 450k / ~40k ≈ 11 usable calls | **Yes**, or remove the snapshot or enum from the prompt |
| `gemini-session-budget.mjs:206-207` | hard caps: calls ≤ 512, tokens ≤ 1,000,000, per call ≤ 65,536 | not stated | constructor | COMMON | RES | — | Ceiling for any raise |
| `gemini-session-budget.mjs:317,326` | ≤ 128 stream chunks and ≤ 1,000,000 bytes per response | not stated | budget wrapper | COMMON | RES | R | No |
| `gemini-session-budget.mjs:343` | ≤ 256 proposed write fingerprints per model | not stated | budget wrapper | COMMON | RES | R | No |
| Worker per call 65,536 tokens + `maxOutputTokens 20480` (`gemini-models.mjs:72`) | all reads of a Task must fit in one call's input (≈ 150–200 KB of source **(est.)**). A rewritten file, or a whole write set in one `write_files` call, must fit in 20,480 output tokens (≈ 60–80 KB) | "too little for a specialist that rewrites a whole file" (on the older defaults) | budget wrapper / ADK | COMMON | RES | **T** (file sizes), R | Maybe (large files) |
| Output caps: decisions 12,000 (`decision-proposer.mjs:289`); handler / Planner ≤ 32,000 (`adk-a2a-handler.ts:288`, `trusted-adk-planner.ts:316`) | — | "No model can select the generation settings or increase token limits" | — | COMMON | RES | R | No |
| Decision context: `root_permission_ceiling` holds all approved permissions (≤ 128), sent every decision (`decision-proposer.mjs:343`); decision text ≤ 16,000, instruction ≤ 4000 (`:383,410`) | — | not stated | decision proposer | COMMON | RES | R | No |

## M. Gateway request and evidence size limits

| Location (constant) | Value | Rationale | Enforced at | Scope | Kind | Impact | Raise? |
|---|---|---|---|---|---|---|---|
| `poc/apps/gateway/src/http.ts:5` `MAX_BODY_BYTES` | 2 MiB HTTP body | not stated | Planning Gateway HTTP server. Execution workers use the in-process `workerFetch` (`canonical-owner-deployment.mjs:224-251`) | COMMON | RES | R | No |
| `poc/apps/gateway/src/execute.ts:83` | `signed_vp` ≤ 2,000,000 | not stated | Gateway | COMMON | RES | R | No |
| `poc/apps/gateway/src/durable-audit-sink.ts:41` `MAX_RECORD_BYTES` | 512 KiB per audit record | "above the largest admissible record: about 267 KB for a 12-read composite" (`docs/ACCOUNTABILITY.md:79`) | audit sink | COMMON | RES | R | No |
| `validation.ts:190,196`; `gitea-client.ts:499,503` | PR body ≤ 20,000 (≤ 4096 in the client); title ≤ 512 (≤ 160) | not stated | Gateway | COMMON | PoC | neither | No |
| `sessions.mjs:487` | Draft PR body includes ≤ 3000 chars of the requirement | not stated | console | COMMON | PoC | neither | No |

## N. Runner and staging resource constraints

| Location (constant) | Value | Rationale | Enforced at | Scope | Kind | Impact | Raise? |
|---|---|---|---|---|---|---|---|
| `isolated-executor.ts:47` `MAX_ARCHIVE_BYTES` | repository tarball ≤ 100 MiB | not stated | Runner | COMMON | RES | **T** (total repository bytes, assets) | Maybe |
| `isolated-executor.ts:296-303` | test container: `--memory 3g --cpus 2 --pids-limit 512`, `/tmp` tmpfs | not stated | Runner | COMMON | RES | T (build and test cost) | Maybe |
| `isolated-executor.ts:46` `MAX_COMMAND_OUTPUT_BYTES` | 2 MiB of captured output per command (truncated) | not stated | Runner | COMMON | RES | T | Maybe |
| `test-runner-controller/src/private-vitest-failures.ts:6,8` | Vitest JSON ≤ 1 MiB and ≤ 1000 test files, otherwise **no structured failures** | not stated | Runner | COMMON | RES | **T** (test-suite size) → weaker repair feedback | Maybe |
| `test-failure-messages.ts:23-26`, `typecheck-diagnostics.ts:11,128`, `vitest-failure-files.ts:8` | ≤ 8 failures (name 200, message 600 / 12 lines); ≤ 8 type-check items (300 chars); ≤ 8 failing files | not stated | Runner → decisions | COMMON | RES | R | No |
| `test-runner-controller/src/http.ts:11` | Runner request ≤ 64 KiB | not stated | Runner | COMMON | RES | neither | No |
| `plan-contracts/src/project-profile.mjs:16,49`; `gitea-permission-containment.mjs:58-59` | ≤ 8 phases, command ≤ 4000; test roots ≤ 16, suffixes ≤ 8 | not stated | profile | COMMON | PoC | T (monorepos with many test roots) | Maybe |
| `deploy/staging/deployer.mjs:347-349,59,246/426,31` | staging build 3g / 1024 pids / 15 min create, 20 min build; preview 1g / 512 pids; log tail 4000 chars | not stated | staging | COMMON | RES, cfg: `STAGING_*` ports and poll only | T | No (optional) |
| `compose.yaml` | no CPU or memory limits on app, Gitea or OPA; no Gitea `[api]` paging overrides | — | — | COMMON | — | T | See B (`getTreeModes`) |

## O. Console rendering and approval usability

| Location (constant) | Value | Rationale | Enforced at | Scope | Kind | Impact | Raise? |
|---|---|---|---|---|---|---|---|
| `poc/engineer-console/public/app.js:825-857` `openReview` (at 73bce463) | flat table of **all** proposed permissions, **every one pre-checked**; no row cap; the 128 cap is **not** shown or enforced, so with a proposal of more than 128 the default selection always fails. (Commit 70193915, made after the audited revision, replaces it with a hierarchical tree, `review-tree.js`, filter, expand/collapse; still no 128 cap) | — | browser | COMMON | usability | R (dozens to hundreds of rows for 40-file requirements) | **Yes**: add the cap and directory grouping |
| `sessions.mjs:312-315` | > 128 selected → "Select at least one valid permission" (misleading) | — | console | COMMON | usability | R | Fix the message |
| `sessions.mjs:915` | Planning log prints only counts of files and directories | — | console | COMMON | — | T | No |
| `app.js:373` | session list shows the last 40 | not stated | browser | COMMON | PoC | neither | No |
| `sessions.mjs:127,637,648,657/946` | session record caps: 200 provider events, 400 model calls, 4000 timing prepares, 2000 rejections. `gateway_decisions` and `log` are unbounded and the whole session JSON is rewritten on every event | not stated | console | COMMON | RES | R | No |
| `poc/engineer-console/src/app.mjs:39` | console API body ≤ 64 KiB | not stated | console | COMMON | RES | neither | No |

---

## Consistency issues (duplicated constants and inconsistencies)

1. **Snapshot bound, 3 copies with different semantics.** The console counts files + directories together, including the root `""` (`gitea.mjs:101`). The Engineer authority checks each list separately against 4096 (`trusted-engineer-authority.ts:117-119`), and so does the ledger (`trusted-planning-discovery-ledger.ts:81`). A fourth, hidden bound is the 256 KiB signed checkpoint, which contains the full snapshot (`trusted-authority-planning-checkpoint.ts:119,134,136`). It fails after Planning has already spent the model budget.
2. **Path rules differ by component.** Length: 240 (proposal, ledger, planner tool, worker), 512 (Gitea client, journals, budget fingerprint), 1024 (snapshot/Root, envelope URI), 2048 (Gateway validation, CapAgent token). Characters: the snapshot allows almost any segment (`trusted-engineer-authority.ts:72-80`), but grants require `[A-Za-z0-9_@.-]+` (`authorization-envelope.mjs:9,18-19`). The model therefore sees paths it can never request. Requesting one rejects the proposal contract and spends a revision.
3. **Permission count is 256 vs 128.** The proposal, grant and envelope allow 256 (`authority-only-planning-proposal.ts:55`, `authority-only-approval.mjs:45`, `authorization-envelope.mjs:50`). The console approval (`sessions.mjs:313`), engineer session (`:58`), native port (`:79`), direct-core port (`:79`) and Rust (`accumulator_utils.rs:13`, `crypto.rs:703`) allow 128. The UI shows no cap, and the error message is misleading. The automatic `create_file` pairing (`authority-only-planning-proposal.ts:88-95`) can push a model proposal of ≤ 256 over 256.
4. **Per-Task bounds are repeated as literals instead of imported.** `MAX_TASK_WRITES` = 8 and `MAX_TASK_EFFECTS` = 16 appear as literals in `trusted-effect-staging-task-registry.ts:95-96`, `trusted-write-batch.ts:33`, `gitea-client.ts:1017`, `trusted-authority-only-admissions.ts:1451`, `write-set-intent-journal.ts:77`, `sequential-effect-journal.ts:95,99,131,134`, `sequential-write-set-stager.ts:69` (also 15 reads), `sequential-read-update-stager.ts:94`, `a2a-owner.ts:228`, `adk-specialized-agents.ts:213`, `gateway-tool-client.ts:475`, `decision-proposer.mjs:415`, `choice-diagnostic.mjs:123` and `scripted-execution-models.mjs:143`. They are consistent today. `sequential-effect-journal.ts:123` allows 32 effects per manifest, a looser superset.
5. **Composite Planning read (12) and Task read batch (15) are different constants.** The 12 appears in 5 places (`composite-authorization.ts:26`, `trusted-adk-planner.ts:427`, `orchestrator-gateway-client.ts:45`, `orchestrator-gateway-transport.ts:230`, `trusted-planning-gateway-port.ts:114`). `trusted-read-batch.ts:145` imports `MAX_TASK_READS` (15).
6. **24 Children / 25 decisions are literals in 8+ places.** `sessions.mjs:413,472`, `execution-budgets.mjs:7,16`, `canonical-owner-deployment.mjs:111`, `adaptive-work-loop.mjs:15`, `operational-launcher.mjs:56`, `review-host.mjs:839`, `scripted-execution-models.mjs:164`, `decision-proposer.mjs:164`. They are consistent with each other.
7. **The failure budget has a stale comment.** `sessions.mjs:412` sets 4 (Gemini) and 3 (scripted), but the comment at `:470-471` says "two … free runs stop at the first one". The default 2 is in `execution-budgets.mjs:9` and `review-host.mjs:193,727`. The cap 4 is checked in 3 places.
8. **Requirement length is 4000 / 6000 / 8000.** Console (`app.mjs:68`), decision proposer (`:68`), proposal (`authority-only-approval.mjs:106`). Safe only because the console is the minimum. A requirement of 6001–8000 chars would pass Planning and then fail at the first execution decision.
9. **Planner config defaults differ inside the same check.** `trusted-adk-planner.ts:311-316` uses `??120000` vs `??60000` and `??16384` vs `??8192`. Harmless, but confusing.
10. **Gitea page-size assumptions differ.** The console pages the tree with `per_page=1000` and handles truncation (`gitea.mjs:96-106`). `getTreeModes` asks for `per_page=10000` and treats truncation as an error (`gitea-client.ts:1081-1083`). With Gitea's default page size of 1000 **(Gitea default)**, write sets fail on any repository with > 1000 tree entries.
11. **The 2 MiB Gateway HTTP body (`http.ts:5`) is below the 6 MiB `write_files` limit (`trusted-write-batch.ts:32`).** There is no conflict today, because execution bypasses `http.ts`. Routing write sets through `http.ts` would silently lower the cap.
12. **CapAgent `MAX_PARAM` 256 vs `MAX_VALUE` 255 (`encoding.mjs:40-41,72,119`).** A 256-char scope form passes `scopeForm` but fails `groupPermissions`; both fail closed. The upstream `CAP_RESTRICT_VALUE_MAX_LEN` 256 is really 255, because `value_len` is `uint8_t` (`capability.h:34,72`). The adapter correctly uses 255.
13. **CapAgent's 128 permissions per credential and per presentation is an adapter mirror of DeleMAS.** It appears in `encoding.mjs:88`, `mechanism.mjs:227` and `capagent-verifier.ts:69,168`. Upstream has no such limit (one request per permission). The comparison therefore applies DeleMAS's q-SDH bound to CapAgent by design.
14. **Response caps: JS 2 MiB vs Rust 1 MiB.** `trusted-engineer-native-port.ts:20` accepts 2 MiB; `engineer_native.rs:30` sends at most 1 MiB. Consistent (JS is looser). Note that Rust silently writes nothing when the answer exceeds 1 MiB (`:135-137`).

## Avoidable processing overhead in repository discovery

1. **`app.mjs:166-170` + `:95-109`.** Every `GET /api/repos` runs `detectRepository` for each non-empty repository: `repositoryDetail` (3 calls) + the full paginated recursive tree + ≤ 12 file reads. The result is cached only on success (`staging.saveDetection`). A repository that fails (for example > 4096 paths) is fetched again in full on every listing. This happens only when staging is enabled.
2. **`sessions.mjs:906`.** Planning fetches the full recursive tree again and does not reuse the detection tree when `head_sha === base_sha`. `repositoryDetail` is also called at request creation (`app.mjs:312`) and again at Planning start (`sessions.mjs:856`).
3. **`trusted-adk-planner.ts:552-558` and `:519-536`.** The full path lists are sent once in the first user message and twice more as enum values of `read_file` / `read_files`, because the console never sets `dynamic_discovery_roots`. ADK resends history and declarations every turn, so the cost is O(turns × paths) tokens. This is the main reason the 48k-tokens-per-call Planning budget binds long before 4096 paths. `adk-request-shape.ts` already reports `declaration_json_chars` and `content_text_chars`, so this can be measured.
4. **`gitea-client.ts:1077-1090`, called twice per write set (`write-set-executor.ts:163-164`).** The whole recursive tree is downloaded to read the mode of ≤ 8 paths. The cost grows with repository size, the calls run under the 3 s execution Gitea timeout, and the response truncates above the Gitea page size.
5. **`trusted-adk-planner.ts:396-399` (discovery mode only).** After each listing, all ledger paths are copied back into the planner's set, and `observeListings` clones both sets (`trusted-planning-discovery-ledger.ts:59`). This is O(n) per listing; negligible next to the network calls.
6. **`sessions.mjs:946-952`.** The entire session JSON is rewritten on every Gateway decision or rejection. The cost grows with Tasks, not with repository size.

## Most likely binding limits for the planned experiments (a few thousand files, 5–40 files per requirement)

- Repository-size driven, in the order they bind (estimated):
  1. Planning tokens: 65,536 per call and 450k per Planning (48k per call when this list was estimated, with the snapshot sent ×3 per call; it is now sent once).
  2. `getTreeModes` truncation above 1000 tree entries **(Gitea default)**, and the 3 s execution Gitea timeout.
  3. The 256 KiB checkpoint.
  4. 4096 snapshot paths.
  5. 24 KB per Planning read and 200 entries per listing, both fatal to Planning.
  6. Path character set.
- Requirement-size driven:
  1. ~28 min operational Root lifetime (30-min receipt).
  2. 160 calls / 1.25M tokens per session.
  3. 24 Children / 25 decisions.
  4. 128 permissions per Root: a cryptographic parameter on the DeleMAS side, mirrored on the CapAgent side.
- Probably adequate: 15 / 8 / 16 per Task, 256 per proposal, wallet sizes, CapAgent restriction sizes (15 tokens per capability scaled by bundling; widened on 21/12/2026, see section F), Gateway body and evidence sizes.

## Retained limits and decisions

- **128 permissions per credential (DeleMAS).** It is the `q` of the
  q-SDH assumption on which accumulator membership soundness relies
  (`accumulator_utils.rs`). Unchanged. The CapAgent adapter applies the same
  bound by design so that both mechanisms see the same approved sets; it is
  not an upstream CapAgent limit.
- **CapAgent 255-byte restriction value and 8 s request lifetime.** Upstream
  C library properties (`capagent: include/capability.h`). Not modified; the
  adapter's 15-token whitelist split follows from the 255-byte value.
- **Per-Task bounds (15 reads, 8 writes, 16 effects), 24 Children and 25
  decisions per session, verified-failure budgets.** Security and cost
  bounds shared by both mechanisms; unchanged. They limit requirements of
  more than about 20–30 files (est.) and are a methodology choice for the
  campaign.
- **Operational Root lifetime (about 28 minutes) and signed-approval expiry
  (30 minutes).** Security lifetimes; unchanged.
- **4096 snapshot paths, 256 KiB Planning checkpoint, Planning token budgets,
  the snapshot sent in full to the Planner.** These bind first on repository
  size. Changing them changes what the Planner sees and what it costs, so they
  need a separate decision (see the recommendations in
  [`APPROVAL_AND_TEST_PROFILES.md`](APPROVAL_AND_TEST_PROFILES.md)).
- **Path-segment alphabet `[A-Za-z0-9_@.-]`.** Canonical resource rule shared
  by the credential and the Gateway; unchanged. Files whose names fall outside
  it can be read in the snapshot but never granted.
- **3 s Gitea timeout during execution.** Unchanged. The tree change above
  removes the one call whose cost grew with repository size.

## Budgets of the final evaluation (23/12/2026)

Three token ceilings were raised after the R3 pilot, for both mechanisms and
every provider: session 1,000,000 → 1,250,000, adaptive execution 500,000 →
650,000, one Planning call 48,000 → 65,536. Everything else is unchanged: 160
calls, 27 adaptive calls, 25 decisions, 24 Tasks, 16 effects per Task, 128
permissions, 450,000 Planning tokens, the specialists' limits, output caps,
timeouts and credential lifetimes. The ceilings are computational; the answer
that crosses one is refused, although the provider may already have billed it.
A session can therefore report at most 1,250,000 tokens in accepted answers
plus one refused answer.

## Measuring the retained limits

The experiment record now captures what these decisions need: per-call
Planning input tokens, snapshot size, execution time against the operational
Root lifetime, and the outcome classes `budget_exhaustion`,
`credential_expiry` and `planning_failure`. The proposals that depend on those
measurements are listed, not implemented, in
[`MEASUREMENT.md`](MEASUREMENT.md) section 12.

## Pre-pilot Planner refinement

Focused change before the first real-model pilots. Credential bounds, the
cryptographic constructions, the CapAgent algorithms, delegation depth, Root
and Child lifetimes, session, Task and recovery budgets are unchanged. Dynamic
discovery stays disabled in the console. Figures:
[`reproducibility/planner-scale/`](reproducibility/planner-scale/) (offline,
deterministic fixtures; token figures are estimates, not provider counts).

**Path representation.** Before, every Planning request carried the snapshot
file list three times: in the first message and as `enum` values of the
`read_file` and `read_files` tool schemas, resent by ADK on every turn. The
tool schemas now declare a bounded string (1–1024 characters, the trusted
snapshot path rule; the discovery mode keeps its 240). The model still receives
the complete file and directory lists once, in the first message. Every read
is decided at the trusted read boundary before any provider call: exact branch
(still an enum), exact membership in the trusted snapshot, then the Gateway
port's own membership check, canonical resource derivation and preliminary
Root authorization, all unchanged. A path outside the snapshot gets a
recoverable refusal that reads nothing, which is what the former enum produced
(ADK returned the schema error to the model); a schema-valid path is never
trusted because of its syntax. Both mechanisms and both providers use the same
tool schemas. Effect at 3,000 short paths: first request 245 KB → 134 KB
(−46%), tool declarations 113 KB → 1.1 KB, estimated input tokens ~61k → ~33k,
which brings the first Planning call under the 48,000-token per-call Planning
budget of that time (estimate; 65,536 since 23/12/2026). With long paths (about 100 characters) the request still
exceeds that budget at about 1,800 paths (estimate).

**Large files.** A read whose verified content exceeds 24,000 bytes now returns
`file_exceeds_planning_read_limit` with the size, the limit and
`content_returned: false`; a `read_files` batch with an oversized file returns
no content at all (atomic), and the model may repeat it without that file. The
same applies to the cumulative 524,288-byte bound
(`planning_read_volume_exhausted`). The refusal is decided only after the
provider evidence (provider, tool, branch, path, pinned revision) has been
verified, so a size refusal never hides an evidence or authorization failure;
Gateway denials, revision mismatches and provider errors stay fatal. Files over
the Gateway's 2 MiB read limit still fail as provider errors (fatal), because
the Planner cannot tell that refusal apart from other provider failures.

**Directory listings over 200 entries.** Unchanged and fail-closed: the
Gateway's Gitea client refuses them with a generic provider error, which the
Planner must treat as fatal. With the console's snapshot mode the model already
has every path in the first message, so it does not need to list large
directories. Recommendation if pilots show the model listing wide directories:
give the Gateway a typed "listing too large" result, then make it recoverable
in the Planner exactly like the file-size case. No discovery redesign is needed.

**Checkpoint.** The signed checkpoint still embeds the full snapshot. Measured:
129 KB at 3,000 short paths (fits), 220 KB at 2,000 long paths (fits), 326 KB at
3,000 long paths (exceeds 256 KiB). The bound binds only for repositories with
both many and long paths (a serialized snapshot above about 250 KB, roughly
paths × (average length + 3) plus the proposal). Storing the snapshot
separately and binding it by digest would remove this, but it changes the
signed format and its verification, and is not needed for the planned
repositories (under about 3,000 paths with ordinary path lengths). It is
therefore not implemented. Instead, the active Planning bridge computes a
strict lower bound (the checkpoint with the snapshot and an empty proposal)
and refuses before any model call only when that bound already exceeds the
limit; a session that could have been stored is never refused.

**Further reduction, not implemented.** Grouping the first-message file list by
directory would shrink it by about 37% (short paths) to 65% (long paths)
(`grouped_file_list_bytes_hypothetical` in the results). It changes how the
model must reconstruct exact paths, so it should be decided after measuring
real path errors in the pilots.

**Not yet observable in pilots.** The Planner emits each recoverable refusal
as an observation (`refused_recoverable`, with the reason and sizes but never
the path), but the console does not pass an observation sink to the Planner,
so these refusals do not reach the session record or the experiment export.
Counting them in pilots needs that connection first.

**Validation.** No model provider or paid call was used.
- Unit tests: 6 new Planner and checkpoint tests (unknown paths refused before
  the provider and recoverable, for single and batch reads; oversized single
  and batch reads return no content and Planning continues; exactly 24,000
  bytes is still accepted; an oversized read never masks a revision, evidence
  or Gateway failure; no path appears in any tool declaration for Gemini or
  Claude; the capacity check is a strict lower bound and refuses an
  over-capacity snapshot before any model call). The three behaviour tests fail
  on the previous Planner and pass now. Node suites: console 165,
  plan-contracts 52, gateway 310, agent-runtime 255, orchestrator-runtime 442,
  orchestrator 81, runner 50, mcp-shared 42, all passing.
- Scripted end-to-end sessions on a rebuilt isolated installation (image from
  `a92e784c`), both mechanisms: plain, repair and stop scenarios; composite
  Planning reads (`read_files` through the Gateway batch path); scripted
  through the Claude adapter and through the Gemini stack. 12 sessions, all
  with the expected outcome. The Gateway decision sequences equal the
  references recorded before this change (plain, repair, stop and Claude
  scenarios), the proposals are identical, and composite Planning differs from
  single-read Planning only in its one Planning read. Their experiment exports
  verify and aggregate unchanged.
