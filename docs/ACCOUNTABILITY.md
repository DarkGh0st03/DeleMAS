# Accountability in DeleMAS

Accountability is an integral part of the DeleMAS authorization path: no
operation reaches a provider unless its attributed authorization record is
durable. Related documents:
[`DELEGATION_CREDENTIAL_MECHANISM.md`](DELEGATION_CREDENTIAL_MECHANISM.md)
(the verified identities come from it), [`ARCHITECTURE.md`](ARCHITECTURE.md)
and [`VALIDATION.md`](VALIDATION.md).

## 1. Definition

Accountability is the ability to establish **who performed an operation and
what that operation was**. For every protected operation DeleMAS must be able
to establish, from trusted records that outlive the session:

- who: the verified presenter DID, its role, the presented Delegation
  Credential, the issuer that delegated it and the Root of its authenticated
  issuance chain;
- what: request, Task, session, operation, protected resource;
- with which result: the authorization decision, the provider outcome and the
  provider evidence (commit, revision, pull request, tested commit).

It is not a tamper-evident logging infrastructure: records are trusted
because only the owner-side Gateway writes them, into owner-private files.

## 2. Design

1. **Verified attribution on every post-verification event** (`types.ts`
   `VerifiedAttribution`, `audit-attribution.ts`): `presenter_id`,
   `credential_id`, `issuer_id`, `root_credential_id`, `chain_depth`,
   `disclosed_permission_count`, labelled `attribution: "verified"`. Copied
   only from the verifier result (`VerifiedDelegation`). Events before a
   successful verification carry `attribution: "unverified"` and no identity.
   Batch items that reuse a verification carry the attribution of that
   verification and `batch_verification: "reused"`.
2. **Gateway-owned context**: `authority_digest` (the session authority
   binding, the same value as in the effect receipts) and `plan_task_id`
   (Engineer-plan Task), from the prepared record, never from the caller.
3. **Authorization before effect**: an `authorization_granted` record is
   persisted before every provider call (single operations, read-batch
   items, write-set publication). If it cannot be persisted the provider is
   not called and the request is refused (`audit_unavailable`).
4. **Outcome separate from decision**: `execution_outcome` = `executed`
   (provider result confirmed; for `run_tests` including an authenticated
   FAIL), `not_executed`, `failed` (CAS conflict, not found, operation
   unavailable: no effect), `uncertain` (provider called, no confirmed
   result). For write-sets the admissions' authoritative phase decides
   (`published` → executed even if evidence sealing failed). Unauthenticated
   provider results and unsealed receipts are recorded (`uncertain`).
5. **Rejected attempts** (`authorization_rejected`): malformed body, unknown
   request, expired request, replay, binding guards, every Prepare refusal,
   composite refusals, HTTP transport refusals and refusals on the
   in-process worker channel (`channel_role`). Caller values are claims:
   bounded, sanitized identifiers (`<invalid:n>` otherwise), roles
   restricted to the known set. A replay carries `original`, the verified
   attribution of the original operation, explicitly distinct from the
   (unauthenticated) replaying party.
6. **Durable trail** (`durable-audit-sink.ts`): one JSON Lines file per
   session in an owner-private directory (0700/0600, `O_APPEND|O_NOFOLLOW`,
   regular file, single link), synchronous append and `fsync` per record,
   `seq` and `session_id` on every record. Canonical deployment:
   `<session>/execution/audit/gateway-audit.jsonl`; console Planning Gateway:
   `<session>/planning-audit/gateway-audit.jsonl`.
7. **Console projection**: `session.json` (0600) `gateway_decisions` gain the
   attribution, request/Task identifiers, outcome and provider evidence;
   `gateway_rejections` lists refused attempts.
8. **Composite reads, operation by operation**: the
   `composite_authorization_verified` record (verified attribution) and the
   `composite_read_executed` record carry `operations`, the list of
   Gateway-derived `{tool, operation, resource_uri}` in execution order. The
   first read starts only if the authorization record was persisted
   (otherwise `503 audit_unavailable`, zero reads). The outcome record adds
   `started_operations`, `completed_operations` and, on a failure,
   `failed_operation_index`: reads `0..completed-1` were returned, read
   `failed_operation_index` was attempted (provider called if
   `started_operations` exceeds `completed_operations`), later reads were
   never started. All-or-nothing results, authorization, the pinned
   revision and result validation are unchanged.
9. **Record size**: limit 512 KiB per record, above the largest
   admissible record: about 267 KB for a 12-read composite whose
   255-character branch and 2048-character paths consist of 3-byte UTF-8
   characters (9 bytes each once percent-encoded in the resource URI), with
   4096-character identifiers. Above the limit only
   optional diagnostics (timings, error detail) are dropped
   (`diagnostics_omitted`). An attributed record that still does not fit is
   never replaced: persistence fails, the sink becomes unavailable and the
   operation is refused before the provider. Only unauthenticated rejection
   records may be reduced to `stage`, `reason`, `status` (`record_reduced`);
   their caller claims are already bounded at 160 characters.
10. **Sink lifecycle**: `close()` refuses new requests at once; each
    Execute and composite Execute holds the sink (`acquire`/`release`) so
    the file stays open until the outcome of an admitted operation is
    written, then closes. The owner deployment closes its sink if assembly
    fails after creating it; the console closes the Planning and Execution
    sinks of a session at completion, execution failure, STOP and Planning
    failure (after aborting the in-flight calls).

Unchanged: cryptographic construction, credentials, trust model, permission
granularity, revocation, batching semantics, policy, approvals, Task
completion, effect receipts.

## 3. Trusted sources of attribution

| Value | Source | Trust |
|---|---|---|
| presenter DID, credential, issuer, Root, depth | `VerifiedDelegation` from the native Rust verifier (VP signature, issuer-signed commitments, recursive parent binding, trust anchor) | cryptographically verified |
| role, Task (runtime), tool, resource, operation | Gateway prepared record (resource and operation derived by the Gateway); in authority-only flows role and presenter DID are checked against the bound Task and enrolled Child | Gateway state |
| authority digest, plan Task | admissions binding of the prepared record | owner state |
| policy version, decision | OPA response, Gateway decision | Gateway |
| provider evidence | provider result after the existing authentication (independent Gitea observation, Runner MAC) | authenticated provider result |
| session identifier | durable sink (the session the Gateway belongs to) | owner configuration |
| claimed fields of rejected requests | caller input | **untrusted**, bounded |
| `channel_role` | in-process worker binding of the canonical deployment | owner wiring, not a cryptographic identity |

## 4. Records and correlation

| Record | Written by | Durable | Holds |
|---|---|---|---|
| `gateway-audit.jsonl` | Gateway (durable sink) | yes, fsync per record | every Prepare, grant, decision, outcome, rejection with attribution |
| HMAC effect receipts (read, update, create, Runner PASS/FAIL, write-set) | owner executors | yes (exclusive create, fsync, MAC) | session, authority digest, Root, Task, runtime Task, agent DID, credential, request, request fingerprint, effect data |
| Task/Child/intent journals | owner | yes | Child → Root, Task ↔ credential ↔ request, intents |
| `session.json` | console | yes (0600) | projection for the Engineer |

Correlation keys: `request_id` (audit ↔ receipts ↔ `session.json`),
`session_id` and `authority_digest` (audit ↔ receipts), `credential_id` /
`agent_did`=`presenter_id` / `root_credential_id` (audit ↔ receipts ↔ Child
journal), `task_id` = receipt `runtime_task_id`, `plan_task_id` = receipt
`task_id`. A regression on the real authority-only read path checks that the
audit record and the MAC-protected receipt agree on all of them.

## 5. Coverage

| Operation category | Decision and attribution | Effect evidence |
|---|---|---|
| Orchestrator Planning reads (single, composite) | audit trail (verified attribution; every read's resource and the reads performed) | pinned revision in the audit record; Gitea |
| Specialist reads (single) | audit trail | HMAC read receipt |
| Read batches (one verification, reused) | audit trail, `batch_verification`, original attribution on reused items | HMAC read receipts |
| Updates / creates (single) | audit trail; grant before CAS | HMAC mutation/create receipts and intent journals |
| Write-sets | audit trail per item; grant before CAS; reverification recorded | HMAC write-set receipts, intent journal, admissions phase |
| Runner (`run_tests`) | audit trail | HMAC Runner PASS/FAIL receipts |
| Branch creation, Draft PR | audit trail (commit, PR number) | Gitea (no separate receipt) |
| Policy and verification denials | audit trail | — |
| Provider failures / uncertain results | audit trail (`execution_outcome`) | intent journals decide uncertain effects |
| Replay, unknown, malformed, expired, Prepare refusals, transport and channel refusals | audit trail (`authorization_rejected`, unverified) | — |
| Interruption (STOP, abort) | grant recorded; outcome `uncertain`/`failed` on the aborted call | intent journals |

## 6. Persistence guarantees and failure behaviour

- A record is acknowledged only after `write` + `fsync`.
- Every operation that reaches a provider has a durable, attributed
  authorization record first (`authorization_granted`; for composite reads
  `composite_authorization_verified` with the list of operations).
  If writing any record fails, the sink becomes unavailable, one line is
  written on stderr, and the Gateway refuses every later Prepare and Execute
  (`503 audit_unavailable`): no new effect can occur without a record.
- An outcome record written after the provider call can still fail; the
  grant record plus the effect receipts and intent journals then establish
  the operation, and further operations are refused.
- Rejected, unauthenticated attempts are bounded per sink (5000 by default);
  beyond it one `audit_rejections_suppressed` marker is written and further
  attempts are counted, still refused.
- Every admissible record fits the size limit; an attributed record never
  loses its attribution to fit (section 2, item 9).
- A Gateway restart in the same session appends to the same file (sequence
  numbers restart; timestamps and the session order them).
- The sink is closed when its session ends, after the outcome records of
  the operations already admitted (section 2, item 10).
- Access: owner-private directory and file; the console serves only the
  `session.json` projection to the authenticated Engineer.

## 7. Security and privacy

Never recorded: keys, accumulator secrets, raw credentials or presentations,
challenges, permission lists (only counts), tool arguments beyond the
Gateway-derived resource URI, file content, provider tokens. Untrusted values
are length-bounded single tokens; JSON encoding prevents line injection.
DIDs and credential identifiers are pseudonymous identifiers of agents and
are recorded by design. The trail is not tamper-evident against the owner.

## 8. Tests

Regressions (`poc/apps/gateway/test/accountability.test.ts`, read batch,
write-set, composite, deployment lifecycle, receipt correlation, console
projection) run on the production Prepare/Execute/HTTP code with the
production durable sink. They cover: a successful operation attributed to
presenter, credential, issuer and Root; persistence after the session and
across a restart; no identity on a failed verification; policy denial;
provider conflict (`failed`) and failure after send (`uncertain`); replay
with the original attribution, unknown and malformed requests including an
injection attempt; Prepare refusals; the rejection bound; fail-closed
behaviour when the trail cannot be written, including before the provider
call; HTTP transport refusals; reused batch verifications; unsealed
receipts; write-set publication and its authoritative phase; composite reads
with every operation and resource, partial failures and no read without a
persisted authorization record; the largest admissible records persisted
intact, oversized attributed records refused before the provider, optional
diagnostics dropped and unauthenticated rejections reduced; closing the
sink with and without an operation in flight; closing it when deployment
assembly fails; correlation of the audit record with the MAC-protected
receipt on the real authority-only read path.

Real-stack results and measured overhead:
[`VALIDATION.md`](VALIDATION.md).

## 9. Limitations

1. Not tamper-evident (no hash chain or signature over the trail): integrity
   relies on the owner's host.
2. Branch creation and Draft PR have no HMAC receipt; their evidence is the
   audit record and Gitea itself.
3. `channel_role` identifies the in-process worker binding, not a
   cryptographically verified party; refused attempts are never attributed.
4. Records of rejected attempts are bounded; above the bound only their
   count is kept.
5. The outcome of an `uncertain` effect is established by the intent
   journals and the provider, not by the audit trail.
