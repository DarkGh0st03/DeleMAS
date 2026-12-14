# EVM receipt polling interval

Selected with `DELEMAS_EVM_RECEIPT_POLL_MS`. Since 15/12/2026 the Compose
stack (local Anvil) defaults to `250`; outside it the variable stays unset and
the client library chooses (7000 ms for a non-loopback host). `7000`
reproduces the original behaviour of the stack.

## Problem

Every on-chain write of the trusted native runtimes (Engineer core and role
wallets: accumulator publication, status-list registration and update, Root
revocation) sends a transaction and waits for its receipt
(`PendingTransactionBuilder::get_receipt`, one confirmation). The EVM client
library polls for the receipt at an interval chosen from the RPC host:
250 ms for a loopback host, **7000 ms** otherwise. In the Compose stack the
RPC host is the service name `anvil`, which is not loopback, so every
transaction waited about 7 s for a receipt that the local node had produced
within milliseconds.

In the development measurements this wait appeared as ~7 s per revocation
(Root revocations at approval and at session end) and in the first
status-list registration of a stack. It is unrelated to block inclusion time.

## Mechanism

- `ADAPTER_EVM_RECEIPT_POLL_MS` (set by the console from
  `DELEMAS_EVM_RECEIPT_POLL_MS`) is parsed by
  `services/delemas-adapter/src/config.rs::parse_receipt_poll_interval`:
  unset or empty keeps the library default; an integer between 50 and 7000
  sets the interval; any other value refuses to start (fail-closed).
- `evm_profile.rs::apply_receipt_poll` applies it to each freshly connected
  transaction-sending client. Nothing else changes.

Unchanged:

- each transaction is still awaited until its receipt exists (one
  confirmation);
- every post-transaction on-chain check (anchor read-back, status
  verification) and every fail-closed condition;
- the transactions themselves, their order and their number.

The interval only changes how often the client asks the node whether the
receipt exists. On a public chain the wait would be dominated by block time
and confirmation policy, and a shorter interval only adds RPC requests.

## Configuration

| Variable | Values | Default | Effect |
|---|---|---|---|
| `DELEMAS_EVM_RECEIPT_POLL_MS` | integer 50–7000 | unset (library default, 7000 ms for `anvil`) | receipt polling interval of the trusted native clients |

The value used in the measurements, 250 ms, is the library's own interval
for a local node.

## Opt-in timing

With `DELEMAS_AUTH_TIMING=1` the adapter writes one JSON line on stderr per
transaction (`evm_tx_timing`: connect, build/sign/submit, receipt wait,
total, block number, polling interval) and per credential operation
(`credential_op_timing`: Root issuance phases, status update). The console
forwards those lines from the wallets. They contain no key material and do
not affect control flow. Unset, nothing is emitted.

## Development results

Targeted development campaign (same image for both arms, 5 randomized
rounds, scripted agents, local Anvil; median over sessions). Arms differ only
by the polling interval:

| Scenario | Latency to PR, 7000 ms | Latency to PR, 250 ms | Final revocation, 7000 ms | Final revocation, 250 ms |
|---|---|---|---|---|
| S1 | 17.3 s | 11.3 s | 6.80 s | 0.21 s |
| S2 | 21.4 s | 14.5 s | 7.02 s | 0.11 s |
| S3 | 24.4 s | 17.1 s | 6.92 s | 0.31 s |
| S4 | 36.7 s | 30.6 s | 6.92 s | 0.11 s |

These numbers predate the verifier-side depth policy; they are development
measurements, not part of the validation in [`VALIDATION.md`](VALIDATION.md).

## Adoption in the local stack (15/12/2026)

Approved as the reference configuration of the local Anvil environment.

* **Unchanged semantics** (`services/delemas-adapter/src/evm_profile.rs`):
  `apply_receipt_poll` only sets the client's polling interval; every
  transaction is still awaited with `get_receipt()` (one confirmation), and an
  operation succeeds only after the on-chain anchor is read back and matches
  (existence, purpose, version and artifact hash for Status List registration
  and update, the material commitment for accumulator publication). A
  reverted or missing transaction therefore fails the operation; a revocation
  is never reported before its receipt and read-back.
* **Scope.** 250 ms is the library's own interval for a local node, and Anvil
  mines each transaction immediately. On a public or permissioned chain the
  wait is bounded by block time and confirmation policy; that deployment
  chooses its interval (and, if needed, more confirmations) itself.
