# Owner-private MCP crypto workers: session lifecycle

Optional optimization, selected with `DELEMAS_MCP_LIFECYCLE` (default
`per-operation`, the original behaviour). Ported from the private development
archive (commit `d9471155`); see [`ARCHIVE_PORT_LOG.md`](ARCHIVE_PORT_LOG.md).

## Original lifecycle (`per-operation`)

Two operations reach a role wallet through an owner-private MCP stdio worker:

| Operation | Created by | Wallet | Frequency |
|---|---|---|---|
| Child issuance (`issue_child`) | the Orchestrator's Child port (`trusted-child-crypto-port.ts`) | Orchestrator wallet | one per delegated Task |
| Specialist presentation (`create_presentation`) | the Task's `DelegationEvidenceHandler`, transport `mcp-stdio` | the specialist's own wallet | one per write-set, read batch, test run or single write |

Root issuance and revocation, the Orchestrator's own presentations and status
reads use the native IPC directly, without an MCP worker.

`createOwnerPrivateNativeCryptoMcpSession(...).invokeOnce()` spawns
`owner-private-native-crypto-stdio.mjs` with an environment holding only the
worker flag, the operation, a random reference and `PATH` (no bearer,
credential or secret, nothing on the command line), performs the MCP
handshake, checks that exactly the operation's tool is listed, makes one
`tools/call` carrying the wallet socket, bearer, timeout and body over the
private stdio channel, checks the response keys, the reference echo and the
child PID, and terminates the process in every case. The worker consumes its
single call before the wallet request, so an ambiguous outcome is never
retried.

The process holds no authority of its own. The checks stay in the owner
(approved plan, live Root, durable Child reservation, Task/Child binding), in
the wallet (role bearer, parent, capability, status) and in the Gateway (VP
verification, single-use challenge, revocation, OPA).

In the development measurements about 96% of an MCP operation (~225 ms
median) was process management: spawn and handshake ~204 ms, wallet call
~9 ms.

## Session lifecycle (`session`)

- **Selection.** Trusted owner environment only (`ownerMcpLifecycle()`),
  never from A2A, ADK, a model or a tool. Unknown values refuse to start.
- **Granularity: one worker per wallet and execution session.** A wallet is
  one key, one bearer and one socket, and the execution session already has
  closing points for completion, failure and Stop.
  - Orchestrator: the session's Child port spawns its worker at the first
    `issue_child`; `close()` runs in the `finally` of the execution.
  - Specialists: each role's A2A host spawns a worker bound to **its own**
    wallet socket at the first `create_presentation` and closes it with the
    host, including on a failed start. The evidence handler accepts a worker
    only with the `mcp-stdio` transport and only if it is bound to the
    agent's own wallet socket.
- **Session worker.**
  - bound at spawn to one operation and one wallet socket; a call for
    another socket is refused;
  - every call carries the bearer and a fresh, single-use `request_ref`;
    duplicates are refused;
  - pins the SHA-256 fingerprint of the bearer at its first call and refuses
    a different bearer;
  - one call at a time (FIFO queue in the owner; the worker refuses a
    concurrent call);
  - keeps no bearer, request, credential or VP between calls (only the set
    of used references and the fingerprint).
- **Failures.** Any error, timeout, abort (Stop) or protocol anomaly discards
  the process. The operation fails and is not retried; the next operation
  spawns a new worker.

### Security

Preserved in both modes: operation bound at spawn, no secret in the
environment or command line, private stdio channel, reference echo and PID
checks, no retry after an ambiguous outcome, and every authorization check
repeated for every operation. A persistent process does not imply persistent
validity: the worker decides nothing and caches no result, so a revoked
credential or an already used challenge is refused as before.

New risks and mitigations:

| Risk | Mitigation |
|---|---|
| The bearer passes through a child process for the whole session instead of ~0.2 s | Not stored by the worker (per-call local, fingerprint only). The owner process, same user and container, holds the same bearer for the session anyway. Terminated at session end |
| Worker used for another wallet | Socket bound at spawn, bearer fingerprint pinned, one worker per wallet, handler accepts only the worker of the agent's own socket |
| Request or response reuse | Fresh single-use `request_ref`, echo checked by the owner, no result cache |
| Corrupted state after an error | The process is discarded; the next operation uses a new one |
| Concurrent requests | Owner FIFO queue; the worker refuses a second call in flight |
| Orphan processes | Closed in the execution `finally` and with the A2A host, on Stop and on failed start; the child also ends with the owner's stdio pipe |
| Cross-session persistence | Workers belong to per-session objects (Child port, A2A host); no global registry |
| Memory | One live worker per wallet in use, ~75 MB each |

Trusted computing base: no new component or dependency; the session worker
runs the same module and the same IPC as the one-shot worker. Added: the
owner-side lifecycle manager (queue, discard, close) and the session branch
of the worker, about 200 lines.

## Configuration

| Variable | Values | Default | Effect |
|---|---|---|---|
| `DELEMAS_MCP_LIFECYCLE` | `per-operation`, `session` | `per-operation` | `session`: one MCP worker per wallet and execution session |

With `DELEMAS_EXPERIMENT_TIMING=1`, `mcp_crypto_timing` lines add
`lifecycle`, `reused` and `worker_seq` in session mode, and
`mcp_worker_timing` records spawn, discard and close.

## Tests

`poc/mcp-shared/test/owner-private-native-crypto-session-worker.test.ts`
(real processes, simulated wallet): many operations on one process, each a
new wallet call with its own challenge; concurrency serialized; isolation
between wallets (another wallet's bearer refused, worker discarded); direct
worker refusals (other socket, repeated reference, concurrent call); crash,
timeout and abort discard the process without retry; no cached evidence after
revocation; session isolation and close; Child through the session worker;
no residual process. `poc/packages/orchestrator-runtime/test/mcp-session-ports.test.ts`:
the Child port is per-operation by default and closes its session worker;
the evidence handler accepts only the worker of the agent's own wallet.

## Development results (archive)

Microbenchmark (simulated wallet, alternated modes, medians): N sequential
operations took 266 / 227 ms for N=1, 2136 / 242 ms for N=10 and
43111 / 435 ms for N=200 (per-operation / session). Warm session operations
took 0.85–1.5 ms.

Full stack, alternated A/B on scripted sessions:

| Per session | per-operation | session |
|---|---|---|
| MCP operation total (median) | 238.7 ms (all cold) | first 253.3 ms, then 5.5 ms |
| Cumulative MCP time (nested in Tasks) | 2461–2651 ms | 912–1162 ms (−58.9%) |
| MCP processes created | 11 | 3–4 |
| Peak worker RSS | ~78 MB | ~228–286 MB |
| End-to-end session time | — | −5.8% on the regression battery; within noise on the longer scenarios |

The cumulative MCP time is nested in Task durations and is never added to
the session wall time. Authorization decisions were identical between the
modes for every comparable session; no residual MCP process remained.
These numbers predate the depth policy and the port; the measurements on the
ported code are in [`experiments/archive-port/`](experiments/archive-port/README.md).

## Limits

- The first operation of each wallet stays cold (~0.2 s).
- Up to one live worker per wallet in use (~75 MB each).
- Operations of the same wallet are serialized; the current workflow issues
  none concurrently.
- In sessions dominated by model calls the expected end-to-end gain is small
  (the MCP lifecycle was 1–2% of such sessions in the development records);
  it has not been measured with real models.
