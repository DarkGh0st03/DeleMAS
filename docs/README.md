# DeleMAS documentation

## Current design

These documents describe the implementation on `main`.

| Document | Content |
|---|---|
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Overview: layers, authorization path, configuration, deployment, assumptions |
| [`DELEGATION_CREDENTIAL_MECHANISM.md`](DELEGATION_CREDENTIAL_MECHANISM.md) | Delegation Credential: representation, accumulator, issuer commitment, parent binding, algorithms, revocation, key resolution, security arguments |
| [`DELEGATION_DEPTH_POLICY.md`](DELEGATION_DEPTH_POLICY.md) | Trusted delegation depth policy in the Rust verifier |
| [`ACCOUNTABILITY.md`](ACCOUNTABILITY.md) | Attribution of every Gateway decision and the durable audit trail |
| [`VALIDATION.md`](VALIDATION.md) | Test suites, security regressions, CI, benchmarks, scripted sessions and their results |
| [`OPTIMIZATIONS.md`](OPTIMIZATIONS.md) | Optional performance modes, measurement and validation switches, defaults |
| [`DID_RESOLVER_OPTIMIZATION.md`](DID_RESOLVER_OPTIMIZATION.md), [`EVM_RECEIPT_POLLING.md`](EVM_RECEIPT_POLLING.md), [`MCP_SESSION_LIFECYCLE.md`](MCP_SESSION_LIFECYCLE.md) | Design of the optional performance modes |
| [`PHASE_R_BATCH_READ_DESIGN.md`](PHASE_R_BATCH_READ_DESIGN.md), [`PHASE_W_BATCH_WRITE_DESIGN.md`](PHASE_W_BATCH_WRITE_DESIGN.md) | Design and invariants of read batches and atomic write-sets (Italian; written during development, the behaviour they specify is current) |
| [`POC_LIMITATIONS.md`](POC_LIMITATIONS.md) | Verified limitations of the current implementation and deployment (hosting, scale, budgets, test conventions, diagnostics, staging), distinct from the mechanism |
| [`ACCEPTANCE_TESTING.md`](ACCEPTANCE_TESTING.md) | Step-by-step acceptance test on a new installation, with expected outcomes and a checklist |
| [`LOCAL_SETUP.md`](LOCAL_SETUP.md) | Detailed local deployment guide (Italian); the English quick start is in the [root README](../README.md) |
| [`VISUAL_IDENTITY.md`](VISUAL_IDENTITY.md) | Console visual identity |

Component documentation: [`poc/`](../poc/README.md),
[`poc/opa/`](../poc/opa/README.md), [`blockchain/`](../blockchain/README.md),
[`services/delemas-adapter/`](../services/delemas-adapter/README.md),
[`services/delemas-core-node/`](../services/delemas-core-node/README.md),
[`services/delemas-engineer-node/`](../services/delemas-engineer-node/README.md).

## Historical records

These documents record how the framework was built and measured at earlier
checkpoints. Their descriptions and numbers describe those checkpoints, not
the current Delegation Credential mechanism or accountability; current
results are in [`VALIDATION.md`](VALIDATION.md).

| Document | Content |
|---|---|
| [`ARCHITECTURE_DECISIONS.md`](ARCHITECTURE_DECISIONS.md) | Architecture decision records, October–November 2026 |
| [`REFACTOR_STEP0_INVARIANTS.md`](REFACTOR_STEP0_INVARIANTS.md) | Security invariants before the multi-hop generalization (Italian) |
| [`RUN_LOG.md`](RUN_LOG.md), [`MEASUREMENT_RESULTS.md`](MEASUREMENT_RESULTS.md) | Earlier runs and measurement campaigns |
| [`PHASE_R_RESULTS.md`](PHASE_R_RESULTS.md), [`PHASE_W_RESULTS.md`](PHASE_W_RESULTS.md) | Results of the read-batch and write-set development phases (Italian) |
| [`ARCHIVE_PORT_LOG.md`](ARCHIVE_PORT_LOG.md) | Port of the experimental optimizations into DeleMAS |
| [`experiments/`](experiments/) | Raw records of those experiments (depth policy, multi-permission verification benchmarks, read batches, write-sets, archive port) |
