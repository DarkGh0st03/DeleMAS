# DeleMAS

**Delegated Authorization and AI Agent Interoperability in Cloud Software Engineering Workflows**

[![Tests](https://github.com/DarkGh0st03/DeleMAS/actions/workflows/tests.yml/badge.svg)](https://github.com/DarkGh0st03/DeleMAS/actions/workflows/tests.yml)

DeleMAS is a research framework for delegated authorization in multi-agent
systems. A human approves a bounded set of permissions. AI agents can
delegate parts of that authority to other agents, and the authority can only
narrow along the way. Every operation is verified independently of the agents
before it reaches a protected resource.

The framework is demonstrated in a software-engineering setting. A team of AI
agents implements a requirement in a Git repository, tests it and opens a
Draft Pull Request, and each agent holds only the authority its current Task
needs.

DeleMAS was developed in the context of a Master's thesis in Computer
Engineering at the University of Salerno. It is a **research prototype**,
intended to be studied, run and evaluated, not deployed in production.

> **This is the experimental comparison branch
> (`experiment/capagent-comparison`).** It extends the standalone DeleMAS
> implementation on [`main`](https://github.com/DarkGh0st03/DeleMAS/tree/main)
> into a research platform that runs the same workflow with one of two
> delegation mechanisms, chosen for each session in the Engineer Console:
>
> - **DeleMAS** (default): the Delegation Credentials of `main`, unchanged.
> - **CapAgent**: capability chains of
>   [CapAgent](https://github.com/Yan-ice/CapAgent) (J. Yan, G. Chen, Y. Meng
>   and H. Zhu, *Governing AI Agent with Capability and Delegation Chain*,
>   ACM CCS 2026), original library at revision `b335d83`, integrated as a
>   comparison baseline.
>
> The platform supports the comparative evaluation of the thesis. The CapAgent
> library is fetched and compiled at build time and is not redistributed by
> this repository. The integration, the component classification (original
> mechanism, adapters, protocol-conformance corrections, common
> infrastructure, instrumentation) and the differences between the two
> mechanisms are described in
> [`docs/CAPAGENT_INTEGRATION.md`](docs/CAPAGENT_INTEGRATION.md). For the
> reference implementation of DeleMAS, use `main`.

- [Motivation](#motivation)
- [Key features](#key-features)
- [Architecture](#architecture)
- [Execution workflow](#execution-workflow)
- [Technology stack](#technology-stack)
- [Getting started](#getting-started)
- [Usage](#usage)
- [Documentation](#documentation)
- [Research status and limitations](#research-status-and-limitations)
- [Acknowledgments and attribution](#acknowledgments-and-attribution)

## Motivation

AI agents increasingly read code, change it, run tests and open pull requests.
To do so they need authority over real resources. Typically an agent receives
a broad credential, such as an API token or a service account, and unrestricted
access to its tools. That approach has three problems:

- **Over-privilege.** A mistaken or manipulated agent, for example one
  following instructions injected into repository content, can use everything
  the credential allows.
- **Opaque delegation.** When an agent hands work to another agent, the
  credential is shared or copied. Nothing bounds what the second agent may do
  or records on whose behalf it acts.
- **Weak verification and accountability.** The resource sees a valid token.
  It cannot check that a specific operation by a specific agent was approved
  by a human.

Agent protocols such as A2A and MCP provide **interoperability**: how agents
exchange tasks and call tools. They do not define **delegated
authorization**: who granted which rights, how those rights shrink when work
is delegated again, and how each request is verified. DeleMAS keeps these
concerns separate:

- A2A carries the work.
- Delegation Credentials carry the authority.
- A gateway verifies that authority on every request.

## Key features

- **Human-approved authority.**
  - An agent proposes the permissions a requirement needs.
  - The Engineer can only remove entries before signing.
  - The signature also covers the repository's test profile.
  - The resulting Root credential carries exactly the approved authority.
- **Transitive delegation with attenuation.**
  - Permissions are `operation` on `resource` pairs with hierarchical scopes:
    a directory grant can be narrowed to a single file.
  - A delegatee can re-delegate only permissions it holds, so authority
    only narrows.
  - A trusted depth policy fixes where each role may appear in a delegation
    chain.
- **Accumulator-based Delegation Credentials.**
  - A credential's permissions and one metadata element are encoded in a
    constant-size cryptographic accumulator.
  - The issuer signs a commitment to the accumulator value that also binds
    the parent credential. A credential therefore verifies only within its
    actual issuance chain.
- **Selective disclosure.**
  - The holder reveals only the permissions an operation uses.
  - Under the mechanism's assumptions, the verifier learns neither the
    undisclosed permissions of the presented credential nor their number
    (cardinality hiding). The ancestor permissions that justify the
    disclosed ones are revealed.
  - Presentations of the same credential are **linkable**: DeleMAS does not
    provide unlinkability.
- **Request-bound presentations.** The agent's wallet signs a Verifiable
  Presentation bound to a single-use challenge for one specific request (or
  one read batch or write-set). The
  verifier checks that holder signature and, separately, the issuer signature
  of every credential in the chain. Replayed or mismatched presentations are
  refused.
- **Revocation.**
  - Credentials use W3C Bitstring Status Lists, anchored on an EVM chain.
  - Each verification checks the status of the credential and all its
    ancestors against the currently anchored list. A revocation therefore
    takes effect for every verification made after the issuer publishes
    and anchors the updated list.
- **Independent enforcement.** For every operation:
  - a native Rust verifier checks the whole credential chain;
  - the Gateway checks that the request matches the delegated Task;
  - Open Policy Agent applies the repository policy.

  All three must allow the operation.
- **Dynamic specialist selection.** An Orchestrator splits the work into Tasks
  and assigns each one to a specialist role:
  - Backend, Frontend, Documentation, Data, DevOps or Test.
  - Only the roles the work needs take part.
  - Each Task gets a short-lived Child credential with only that Task's
    permissions.
- **Accountability.** Before any effect, the Gateway durably records who acted
  and on what authority (presenter, credential, issuer, Root), and what was
  requested. It also records outcomes, refusals and replays.
- **Independently verified tests.**
  - A separate Runner executes the Engineer-approved test commands on the
    exact commit and returns authenticated results.
  - A Draft Pull Request requires a pass on the latest commit.
  - A pass shows that the approved test profile succeeds. It does not prove
    that the change is functionally correct.

The credential mechanism, its algorithms and its security arguments, which
are proof sketches under stated assumptions, are specified in
[`docs/DELEGATION_CREDENTIAL_MECHANISM.md`](docs/DELEGATION_CREDENTIAL_MECHANISM.md).

## Architecture

```mermaid
flowchart LR
  eng(["Software Engineer<br/>Engineer Console"])

  subgraph models["Untrusted: model reasoning and output"]
    llm["Model provider API<br/>Gemini or Claude, chosen per session"]
    omodel["Orchestrator model<br/>proposes Tasks"]
    agents["Specialist agents<br/>Google ADK"]
  end

  subgraph owner["Trusted owner: deterministic orchestration and enforcement"]
    core["Engineer core<br/>Root issuance and revocation"]
    control["Orchestration control<br/>validates proposals, delegates Tasks"]
    wallets["Role wallets<br/>Child issuance, presentation signing"]
    gw["Cloud Access Gateway<br/>Rust verifier, Task binding, audit trail"]
  end

  subgraph trustsvc["Trusted services"]
    opa["Open Policy Agent<br/>repository policy"]
    chain[("EVM registries<br/>DIDs, trust anchors, status lists")]
    runner["Test Runner<br/>authenticated results"]
  end

  gitea[("Gitea<br/>protected repositories")]

  eng -->|"requirement, signed approval"| core
  core -->|"Root credential"| control
  omodel -.->|"proposed Task"| control
  control -->|"A2A: Task and Child credential"| agents
  control -.->|"MCP: issue Child"| wallets
  agents -.->|"MCP: sign presentation"| wallets
  agents -->|"operation and presentation"| gw
  control -->|"own operations"| gw
  gw -->|"policy query"| opa
  gw -->|"keys, anchors, status"| chain
  gw -->|"allowed effect"| gitea
  gw -->|"allowed test run"| runner
  runner -->|"reads the tested commit"| gitea
  omodel <-->|"prompts and responses"| llm
  agents <-->|"prompts and responses"| llm
```

The diagram shows **logical** trust boundaries. Model output is treated only
as a proposal: Tasks, tool calls and file contents become effects only after
the trusted components validate them against the signed approval, the
verified credential chain and the policy. Repository content and test output
are data and never grant authority.

The process layout is different. The console, Engineer core, orchestration
control, Gateway and agent runtimes share one Node.js process in the `app`
container. The role wallets are separate processes in the same container.
OPA, Gitea, the EVM chain and the Runner are separate containers. The Runner
executes each test run in a throw-away container. The Gateway's checks do
not depend on that layout, but the prototype does not isolate the agent
runtimes from the owner components at process level.

See [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) for the authorization path
of a single operation.

## Execution workflow

1. **Requirement.** The Engineer selects a repository and describes the change
   in natural language.
2. **Read-only planning.** A preliminary Root allows only reading the
   repository at a pinned revision. The Orchestrator reads relevant files
   through the Gateway and proposes the permissions the work needs.
3. **Human approval.** The Engineer reviews the proposal, removes anything
   unnecessary and signs the permissions together with the test profile. The
   preliminary Root is revoked and an operational Root with exactly the signed
   permissions is issued.
4. **Delegation.** The Orchestrator decides one Task at a time, chooses the
   specialist and issues a Child credential with that Task's permissions
   only. A Task holds a bounded number of permissions. Several files changed
   by the same specialist can be published as one atomic write-set. The
   signed permissions are a ceiling, not a list of operations to perform.
5. **Verified execution.** Every read, write, branch creation and test run
   passes the Gateway checks before it takes effect.
6. **Testing and recovery.** The Test specialist writes tests for the new
   behaviour, and the Runner executes the signed test profile. Failures are
   repaired within the same signed permissions and a bounded number of
   attempts; beyond that, the session stops without a pull request.
7. **Draft Pull Request.** After a pass on the latest commit, the Orchestrator
   opens a Draft Pull Request and the operational Root is revoked.
8. **Human review and merge.** The Engineer reviews the Draft PR, optionally
   with a running preview, and decides whether to merge.

The Engineer can stop a session at any time, which revokes its Root.

## Technology stack

| Area | Technologies |
|---|---|
| Delegation core | Rust: credentials and presentations in the data model of W3C VCDM 2.0 (DeleMAS profile, own securing mechanism), pairing-based accumulators on BN254 (`arkworks`, `vb_accumulator`), Ed25519 |
| Trust layer | Solidity contracts on a local EVM chain (Foundry, Anvil), `did:ethr` (ERC-1056), W3C Bitstring Status List |
| Gateway, Orchestrator, console | Node.js 22 and TypeScript, native Rust modules through N-API |
| Agents | Google Agent Development Kit with Gemini or Anthropic Claude (Claude through an ADK model adapter over the official Anthropic SDK, on this branch); A2A between Orchestrator and specialists; MCP for wallet workers |
| Policy and resources | Open Policy Agent (Rego), Gitea, Docker-based test Runner |
| Deployment | Docker Compose |

## Getting started

### Data leaving your machine

DeleMAS is deployed locally, but it is not an offline system.

- **Real-model sessions** send prompts to the provider chosen for the
  session: the Gemini API or, on this branch, the Anthropic Claude API. The
  prompts include the requirement and relevant repository content, such as
  file contents, test failures and compiler messages.
- **Costs.** Model calls may incur costs on your Google or Anthropic account.
  Per-session call and token limits are not monetary limits, so set a
  spending limit with the provider too.
- **GitHub** is contacted to list and import repositories.
- **Scripted sessions** make no model calls.

### Prerequisites

- Docker with Compose v2. On Windows, use Docker Desktop with the WSL 2
  backend. Everything else is built inside the images.
- Git, and a GitHub account to import repositories from.
- A Gemini API key and/or, on this branch, an Anthropic API key (Claude
  Console, not a claude.ai subscription), for real-model sessions only.
- Free local ports 3000, 8181, 8545 and 8700, plus 8801+ and 8901+ for staged
  applications. All ports are bound to `127.0.0.1`.
- Several minutes and a few GB of disk for the first build.

### 1. Clone and configure

```bash
git clone https://github.com/DarkGh0st03/DeleMAS.git
cd DeleMAS
cp .env.example .env
```

Edit `.env`. It is ignored by Git; keep it private.

| Variable | Purpose |
|---|---|
| `ENGINEER_PASSWORD` | Required. Console password (at least 8 characters); it also unlocks the Engineer's signing key. `ENGINEER_USERNAME` defaults to `engineer`. |
| `GITHUB_OWNER` | Required. The only GitHub account repositories are imported from. `GITHUB_TOKEN` (read-only) is needed only for its private repositories. |
| `GEMINI_API_KEY` | Required for Gemini sessions. Only the `app` service receives it, and only its model clients use it; DeleMAS never places it in prompts, tool arguments, A2A messages or credentials. `GEMINI_MODEL` defaults to `gemini-3.8-flash`. |
| `ANTHROPIC_API_KEY` | This branch. Optional; required for Claude sessions. Same handling as the Gemini key, sent only to `api.anthropic.com`. A Gemini-only installation leaves it empty. See [`docs/MODEL_PROVIDERS.md`](docs/MODEL_PROVIDERS.md). |
| `INITIAL_REPOSITORY_URL` | Optional. A public GitHub repository, optionally pinned with `INITIAL_REPOSITORY_SHA`. It is imported once, when the installation is first created. Later changes are ignored, a failed import does not block startup, and a repository deleted from the console is not recreated. |

### 2. Start

```bash
docker compose up -d --build
docker compose ps -a
```

The preparation services (`setup`, `gitea-users`, `gitea-bootstrap`,
`trust-bootstrap`) should show `Exited (0)`. The other services should be
running.

To also enable free **scripted sessions**, add the override file. Then repeat
the same `-f` options on every later `docker compose` command:

```bash
docker compose -f compose.yaml -f deploy/compose.scripted.yaml up -d --build
```

<details>
<summary>Behind a TLS-intercepting proxy</summary>

If the build fails with certificate errors (`SELF_SIGNED_CERT_IN_CHAIN`),
pass the proxy's CA bundle as the optional build secret `extra_ca`:

1. Copy the bundle to `proxy-ca.pem` in the repository root.
2. Create `ca-override.yaml` with the content below. Git ignores both files.

```yaml
services:
  app: {build: {secrets: [extra_ca]}}
  anvil: {build: {secrets: [extra_ca]}}
secrets:
  extra_ca: {file: ./proxy-ca.pem}
```

3. Start with `docker compose -f compose.yaml -f ca-override.yaml up -d --build`.

The CA is used only by the build. Importing from GitHub still requires
container access to GitHub without TLS interception.

</details>

### 3. Open the console

Open **http://127.0.0.1:8700** and sign in. The status panel (gear icon) shows
when all components are ready.

### Stop, restart and update

The local EVM chain starts empty at every start, and identities are registered
again. Always stop and start the whole stack. Repositories, keys,
configuration and session records persist in Docker volumes. Sessions that
were running are not resumed.

| Action | Commands |
|---|---|
| Restart | `docker compose down`, then `docker compose up -d` |
| Update | `git pull --ff-only`, `docker compose down`, then `docker compose up -d --build` |
| Logs | `docker compose logs -f app` |
| Delete everything | `docker compose down -v` removes all data, including repositories and keys |

More detail and troubleshooting are in [`docs/LOCAL_SETUP.md`](docs/LOCAL_SETUP.md)
(Italian). A step-by-step acceptance test is in
[`docs/ACCEPTANCE_TESTING.md`](docs/ACCEPTANCE_TESTING.md).

## Usage

1. **Import a repository** from your GitHub account. To try the demonstration
   projects, fork one first:
   - [delemas-demo-iam-console](https://github.com/DarkGh0st03/delemas-demo-iam-console): web application with a backend, a frontend and tests;
   - [delemas-demo-campus-library](https://github.com/DarkGh0st03/delemas-demo-campus-library): web application with data, documentation and a Dockerfile;
   - [delemas-demo-unit-convert](https://github.com/DarkGh0st03/delemas-demo-unit-convert): library without a user interface.
2. **Configure the policy and the test profile** ("Configure policy").
   - The policy sets protected branches, paths agents may not modify and
     Draft-only pull requests.
   - The test profile sets the Docker image and the test commands. A
     repository may supply its own profile in `.github/test-profile.json`.
   - The test sources (where the Test agent may write tests) are edited in
     the same dialog. Version-1 profiles use JavaScript/TypeScript suffixes;
     version 2, on this branch, adds structured naming conventions for
     Python, Java, Kotlin, Go and Rust integration tests, with a preview of
     the matching files. Moving to version 2 is an explicit edit and requires
     a new approval. See
     [`docs/APPROVAL_AND_TEST_PROFILES.md`](docs/APPROVAL_AND_TEST_PROFILES.md).
3. **Choose the delegation framework** in the composer: **DeleMAS**
   (default) or **CapAgent**. The choice is made before Planning, is fixed for
   the whole session and is shown in the session list, the session page, the
   permission review and the summary. CapAgent is offered when its binding is
   available (see the environment page).
4. **Choose the model** (this branch): provider and model from the trusted
   catalog (Gemini `gemini-3.8-flash`, the default, or Claude Sonnet 5.6,
   Sonnet 5.5, Opus 5.5 or Haiku 5.5) and its reasoning setting (Gemini thinking level,
   Claude effort). Any framework can be combined with any model. The choice
   is fixed before Planning and shown with the session. See
   [`docs/MODEL_PROVIDERS.md`](docs/MODEL_PROVIDERS.md).
5. **Submit a requirement** and choose the mode:
   - **Real model** uses the chosen model.
   - **Simulated (no AI)**, available with the scripted override, runs the
     same authorization, Gateway, policy, Runner and pull-request path with
     deterministic agents at no cost.
6. **Review and sign the permissions.** On this branch the review shows the
   proposal as a repository / branch / file tree with per-operation chips,
   group selection, filtering and a summary of the exact authority to be
   signed. It only changes how the proposal is shown: the signed grant is
   exactly the selected proposed permissions, and a directory row never
   creates a directory permission.
7. **Follow the execution.** The session page shows the Tasks, every Gateway
   decision with its reason, the model calls and the test runs.
8. **Review the Draft Pull Request** in Gitea at http://127.0.0.1:3000, with
   an optional running preview, and decide whether to merge. To read the
   local Gitea administrator login:

   ```bash
   docker compose exec app sh -c 'grep -E "^GITEA_ADMIN_(USER|PASSWORD)=" /config/local.env'
   ```

**Provider failures.** DeleMAS retries a model request only after an
eligible transient error (HTTP 503 `UNAVAILABLE`), and only when the failed
attempt returned no response. The retry waits briefly, stays within the
call's time and usage budget, and stops at once if the session is stopped.
A partially received response is never re-sent. Tool calls, repository
changes, credentials, test runs and pull requests are never repeated. Other
provider errors stop the session, and the console reports the provider as
the cause.

## Documentation

| Document | Content |
|---|---|
| [`docs/CAPAGENT_INTEGRATION.md`](docs/CAPAGENT_INTEGRATION.md) | Comparison platform: CapAgent integration, mechanism selection, component classification, differences between the mechanisms |
| [`docs/APPROVAL_AND_TEST_PROFILES.md`](docs/APPROVAL_AND_TEST_PROFILES.md) | Comparison platform: hierarchical permission approval, test-source profiles version 2, scalability changes and campaign recommendations |
| [`docs/MODEL_PROVIDERS.md`](docs/MODEL_PROVIDERS.md) | Comparison platform: model providers (Gemini, Claude), trusted model catalog, per-session model selection, credentials, budgets and retries, usage records, comparability |
| [`docs/SCALABILITY_LIMITS.md`](docs/SCALABILITY_LIMITS.md) | Comparison platform: inventory of repository, requirement, time and token limits, per mechanism |
| [`docs/MEASUREMENT.md`](docs/MEASUREMENT.md) | Comparison platform: measurement levels, session manifest, metric definitions and units, export and aggregation, cost estimates, overhead, methodology questions |
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Layers, authorization path, configuration, security assumptions |
| [`docs/DELEGATION_CREDENTIAL_MECHANISM.md`](docs/DELEGATION_CREDENTIAL_MECHANISM.md) | Credential representation, accumulator, issuer commitment, algorithms, revocation, security analysis |
| [`docs/DELEGATION_DEPTH_POLICY.md`](docs/DELEGATION_DEPTH_POLICY.md) | Trusted delegation-depth policy |
| [`docs/ACCOUNTABILITY.md`](docs/ACCOUNTABILITY.md) | Attribution of Gateway decisions and the audit trail |
| [`docs/VALIDATION.md`](docs/VALIDATION.md) | Test suites, security regressions, CI, benchmarks, end-to-end sessions, commands to run the tests |
| [`docs/POC_LIMITATIONS.md`](docs/POC_LIMITATIONS.md) | Limitations of the current implementation and deployment |
| [`docs/OPTIMIZATIONS.md`](docs/OPTIMIZATIONS.md) | Optional performance modes |
| [`docs/LOCAL_SETUP.md`](docs/LOCAL_SETUP.md) | Detailed setup and troubleshooting (Italian) |
| [`docs/ACCEPTANCE_TESTING.md`](docs/ACCEPTANCE_TESTING.md) | Step-by-step acceptance test |

The test suites run in CI on every push
([`.github/workflows/tests.yml`](.github/workflows/tests.yml)). The full
documentation index is [`docs/README.md`](docs/README.md).

## Research status and limitations

DeleMAS demonstrates the delegation mechanism and the architecture end to
end. It is not a hardened product.

**Mechanism.**
- The security arguments are proof sketches, not complete formal proofs.
- They rely on standard cryptographic assumptions, on honest issuers and
  registries, and on verifiers that issue fresh challenges.
- Presentations are linkable.
- See §7 and §9 of the
  [mechanism specification](docs/DELEGATION_CREDENTIAL_MECHANISM.md).

**Prototype.** These choices belong to this implementation, not to the
approach:
- The owner host is trusted, and the audit trail is not tamper-evident against
  it.
- The Engineer's signing key is held by the `app` container, not by a
  hardware key.
- The owner components and agent runtimes share one process.
- The Runner and staging services use the host Docker socket.
- Agents work on a local Gitea. On this branch real sessions use Gemini or
  Claude; the Claude path has been validated offline only (mocked
  responses), not with real Claude calls.
- Repository size, per-Task permissions and session budgets are bounded
  (inventory: [`docs/SCALABILITY_LIMITS.md`](docs/SCALABILITY_LIMITS.md)).
- Structured test feedback targets JavaScript/TypeScript projects. On this
  branch, test-file conventions also cover Python, Java, Kotlin, Go and Rust
  integration tests (version-2 profiles); Rust unit tests inside source files
  cannot be separated by path.

**Evidence.** Evaluation used a small number of small JavaScript/TypeScript
web repositories, mostly with deterministic scripted agents, plus a limited
number of real-model sessions. Behaviour on larger repositories, other
ecosystems or other models has not been measured.

**CapAgent sessions** (comparison platform). CapAgent capabilities are bearer
secrets; the provider's reference roots live in the console process and are
lost when it restarts; Children cannot be revoked individually; CapAgent
provides no selective disclosure or cardinality hiding. These are properties
of the compared mechanism, kept as they are. See §6 of
[`docs/CAPAGENT_INTEGRATION.md`](docs/CAPAGENT_INTEGRATION.md).

Details: [`docs/POC_LIMITATIONS.md`](docs/POC_LIMITATIONS.md).

## Acknowledgments and attribution

**Pre-existing work**

- **Delegation credential core.** The Rust library in `src/` originates from
  a pre-existing research implementation of transitive delegation with
  accumulator-based Delegation Credentials, developed outside this thesis.
- **Accumulator foundations.**
  - L. Nguyen, *Accumulators from Bilinear Pairings and Applications*,
    CT-RSA 2005.
  - G. Vitto and A. Biryukov, *Dynamic Universal Accumulator with Batch Update
    over Bilinear Groups*, CT-RSA 2022.
  - The `vb_accumulator` and `arkworks` libraries.
- **Selective disclosure.** The use of accumulators for compact selective
  disclosure is inspired by A. Buldini, C. Mazzocca, R. Montanari and
  S. Uluagac, *Compact and Selective Disclosure for Verifiable Credentials*
  (CSD-JWT), ACSAC 2025.
- **Standards and protocols.** W3C Verifiable Credentials Data Model 2.0
  (credentials and presentations follow its data model; they are secured by
  the DeleMAS mechanism, not by a W3C securing mechanism, so they are aligned
  with, not conforming to, the specification: see
  [`docs/W3C_VCDM_PROFILE.md`](docs/W3C_VCDM_PROFILE.md)), JSON-LD 1.1,
  Bitstring Status List, `did:ethr` (ERC-1056), A2A and the Model Context
  Protocol.
- **Vendored ERC-1056 registry.** The registry in `blockchain/src/vendor/`
  is the ERC-1056 registry by Pelle Braendgaard (uPort), MIT licence.

- **CapAgent** (comparison platform only). The CapAgent mechanism and its
  implementation, [Yan-ice/CapAgent](https://github.com/Yan-ice/CapAgent), are
  the work of J. Yan, G. Chen, Y. Meng and H. Zhu (ACM CCS 2026,
  DOI 10.1145/3830454.3846604). This branch uses the original library at
  revision `b335d83cfb7e5ad069062d13386f9fa710cd31d6`, fetched and compiled at
  build time and not redistributed; the upstream repository declares no
  software licence. The binding, encoder, wallets, verifier adapter and the
  declared protocol-conformance corrections are integration code written for
  the comparison.

**Developed for DeleMAS**

- **Extensions of the credential core.**
  - The `operation` on `resource` permission model with hierarchical scopes.
  - Issuer-authenticated accumulator commitments with parent binding.
  - Randomized accumulator initialization.
  - The trusted depth policy.
  - The on-chain trust and issuer registries.
- **The multi-agent framework**, in `poc/`, `services/` and
  `blockchain/did-client/`:
  - the Engineer Console;
  - the Cloud Access Gateway;
  - the Orchestrator and specialist agents;
  - the role wallets;
  - the test Runner and the deployment.

This repository does not yet include a licence. Third-party components keep
their own licences, as stated in their source files and package metadata.
