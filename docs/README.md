# DeleMAS documentation

These documents describe the implementation on `main`. The root
[README](../README.md) introduces the framework and gives the quick start.

## Framework architecture

| Document | Content |
|---|---|
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Layers, authorization path of one operation, configuration, deployment, security assumptions, Root retirement |
| [`CAPAGENT_INTEGRATION.md`](CAPAGENT_INTEGRATION.md) | Comparison platform (this branch): CapAgent integration, per-session mechanism selection, component classification, differences between the mechanisms |
| [`APPROVAL_AND_TEST_PROFILES.md`](APPROVAL_AND_TEST_PROFILES.md) | Comparison platform (this branch): hierarchical permission approval, test-source profiles version 2, scalability changes, campaign recommendations |
| [`MODEL_PROVIDERS.md`](MODEL_PROVIDERS.md) | Comparison platform (this branch): model providers (Gemini, Claude), trusted catalog, per-session selection, credentials, budgets, retries, usage, comparability |
| [`SCALABILITY_LIMITS.md`](SCALABILITY_LIMITS.md) | Comparison platform (this branch): inventory of limits by component and mechanism |
| [`MEASUREMENT.md`](MEASUREMENT.md) | Comparison platform (this branch): measurement and reproducibility infrastructure: levels, manifest, metrics and units, export, aggregation, cost estimates, overhead, open methodology questions |
| [`BATCH_READ_DESIGN.md`](BATCH_READ_DESIGN.md) | Read batches: one presentation for all the signed reads of a Task, and their invariants (Italian) |
| [`WRITE_SET_DESIGN.md`](WRITE_SET_DESIGN.md) | Atomic write sets: one presentation and one publication for 2–8 writes, and their invariants (Italian) |

## Delegation Credential mechanism

| Document | Content |
|---|---|
| [`DELEGATION_CREDENTIAL_MECHANISM.md`](DELEGATION_CREDENTIAL_MECHANISM.md) | Representation, accumulator, issuer commitment, parent binding, algorithms, revocation, key resolution, security arguments |
| [`DELEGATION_DEPTH_POLICY.md`](DELEGATION_DEPTH_POLICY.md) | Trusted delegation depth policy in the Rust verifier |
| [`W3C_VCDM_PROFILE.md`](W3C_VCDM_PROFILE.md) | DeleMAS profile of the W3C VCDM 2.0: credential and presentation format, what is authenticated vs. validated, JSON-LD context and vocabulary, remaining deviations |

## Security and trust assumptions

- Cryptographic and trust assumptions, process model and Root retirement:
  [`ARCHITECTURE.md`](ARCHITECTURE.md) §5.
- Security arguments of the credential: [`DELEGATION_CREDENTIAL_MECHANISM.md`](DELEGATION_CREDENTIAL_MECHANISM.md).
- What the deployment does not provide: [`POC_LIMITATIONS.md`](POC_LIMITATIONS.md).

## Accountability

| Document | Content |
|---|---|
| [`ACCOUNTABILITY.md`](ACCOUNTABILITY.md) | Attribution of every Gateway decision, effect receipts and the durable audit trail |

## Installation and usage

| Document | Content |
|---|---|
| [Root README](../README.md), "Getting started" | Quick start (English) |
| [`LOCAL_SETUP.md`](LOCAL_SETUP.md) | Detailed local deployment and console guide (Italian) |
| [`ACCEPTANCE_TESTING.md`](ACCEPTANCE_TESTING.md) | Step-by-step acceptance test on a new installation, with expected outcomes and a checklist |
| [`VISUAL_IDENTITY.md`](VISUAL_IDENTITY.md) | Console visual identity |

## Operational configuration

| Document | Content |
|---|---|
| [`OPTIMIZATIONS.md`](OPTIMIZATIONS.md) | Every operational, measurement and validation switch, with defaults |
| [`DID_RESOLVER_OPTIMIZATION.md`](DID_RESOLVER_OPTIMIZATION.md), [`EVM_RECEIPT_POLLING.md`](EVM_RECEIPT_POLLING.md), [`MCP_SESSION_LIFECYCLE.md`](MCP_SESSION_LIFECYCLE.md) | Design of the optional performance modes |

## Validation and reproducibility

| Document | Content |
|---|---|
| [`VALIDATION.md`](VALIDATION.md) | Test suites, security regressions, CI, benchmarks, scripted sessions and their results |
| [`reproducibility/`](reproducibility/) | Reproduction tools: multi-permission verification benchmarks on EVM, depth-policy probe |

## Current limitations

| Document | Content |
|---|---|
| [`POC_LIMITATIONS.md`](POC_LIMITATIONS.md) | Verified limitations of the implementation and deployment (hosting, scale, budgets, test conventions, diagnostics, staging), distinct from the mechanism |

## Components

[`poc/`](../poc/README.md), [`poc/opa/`](../poc/opa/README.md),
[`blockchain/`](../blockchain/README.md),
[`services/delemas-adapter/`](../services/delemas-adapter/README.md),
[`services/delemas-core-node/`](../services/delemas-core-node/README.md),
[`services/delemas-engineer-node/`](../services/delemas-engineer-node/README.md).
