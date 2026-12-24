# Current limitations of the proof of concept

These limitations belong to the **current implementation and deployment** of
DeleMAS. None of them is a property of the Delegation Credential mechanism
(issuance, attenuation, presentation, request binding, revocation, depth
policy) or of the Gateway's verification and policy path, which do not depend
on the repository's language, size or hosting provider. Each statement below
was checked against the source on `main`; the operational limits are
deliberate bounds on authority and cost and are not meant to be raised
without a concrete need.

## Repository hosting and import

| Aspect | Current behaviour | Source |
|---|---|---|
| Work repositories | Agents act only on repositories of the local **Gitea** organisation; every effect goes through the Gateway. Other providers would need a new Gateway adapter. | `poc/apps/gateway/src/gitea-client.ts` |
| Console import | Only from the GitHub account in `GITHUB_OWNER`. **Public** repositories need no token; **private** repositories of that account are imported with an optional read-only `GITHUB_TOKEN`, used server-side for the one-time clone and never shown to agents. Gitea keeps no mirror. | `poc/engineer-console/src/github.mjs`, `gitea.mjs` (`importRepository`) |
| Initial repository | `INITIAL_REPOSITORY_URL` accepts only a **public** `https://github.com/<owner>/<name>` URL, imported **once** when the installation is created ([LOCAL_SETUP](LOCAL_SETUP.md#repository-iniziale-facoltativa)). | `deploy/bootstrap/setup.mjs`, `initial-repository.mjs` |
| Base branch | The repository's own default branch (any safe name) is protected and used as the base of the work branch. | `poc/engineer-console/src/policy.mjs`, `sessions.mjs` |
| Console import, partial failure | If Gitea accepts the clone but then refuses the branch protection or the collaborator setup, the console reports the error and the repository may remain in Gitea without them; the Gateway is then not a collaborator and cannot write to it. Delete it from the console and import it again. | `gitea.mjs` (`importRepository`) |

## Repository scale

| Limit | Value | Source |
|---|---|---|
| Paths in the Planning snapshot (files + directories) | 4096; a larger repository is refused for Planning | `poc/engineer-console/src/gitea.mjs` (`repositoryTree`), `trusted-planning-discovery-ledger.ts` |
| Source excerpts passed to the Orchestrator | at most 8 observations of 4096 characters each | `poc/packages/plan-contracts/src/planning-limits.mjs` |
| Single file read by the console | 64 KiB | `gitea.mjs` (`fileText`) |

## Execution budgets (bounded authority and cost)

| Limit | Value | Source |
|---|---|---|
| Reads in one Task | 15 | `poc/packages/plan-contracts/src/gitea-permission-containment.mjs` (`MAX_TASK_READS`) |
| Writes in one write-set Task / permissions in one Task | 8 / 16 | same file (`MAX_TASK_WRITES`, `MAX_TASK_EFFECTS`) |
| Child credentials and Orchestrator decisions per session | 24 / 25 | `poc/engineer-console/src/sessions.mjs` |
| Independently verified test failures per session | 4 (3 in scripted sessions) | `sessions.mjs` |
| Model usage per session | 160 calls and 1,250,000 reported tokens, shared by all roles; this is not a monetary limit | `poc/apps/orchestrator/src/gemini-session-budget.mjs` |

No separate limit exists for unfinished Tasks: each one uses a decision, a Child
and the model calls it made, within the limits above.

A requirement that needs more than these bounds must be split into several
sessions. Raising them widens what one Engineer approval can authorise.

## Specialist Tasks that end without writing

The trusted components observe operations, not reasons. When a specialist ends
its Task after attested reads and writes nothing:

| Signed Task | Recorded outcome | What is not known |
|---|---|---|
| One existing file to edit (`read_then_update`) | `no_change` | Whether the file already satisfied the requirement or the specialist could not make the change. The outcome covers both cases; the specialist's text is not evidence. |
| Several writes, or a new file (`read_then_write_set`, `read_then_create`) | `incomplete` | Why it ended. The Orchestrator learns only the granted reads, the attested reads and the missing writes. |

In both cases the Task is not completed, its Child cannot be used for further
operations and a new independent Test is required before the Draft PR. The
`no_change` outcome is unchanged: distinguishing its two cases would need a
structured report from the specialist, which would still be model output.

Neither outcome guarantees that the missing work is done later. The Orchestrator
is told that the work remains to be done if the requirement needs it, but it is
the model that decides: if the new Test passes, a Draft PR can lack that work.
As for any Draft PR, whether the requirement is satisfied is for the human
review to establish.

An unfinished Task can be reported after a single attested read, even if more
reads were granted: the observation lists the two sets separately.

## Model provider

Real sessions use Gemini (`GEMINI_MODEL`, default `gemini-3.8-flash`). On
the comparison branch they can also use Anthropic Claude (Sonnet 5.6, Sonnet
5.5, Opus 5.5, Haiku 5.5), chosen per session from a trusted catalog; the Claude path
has been validated offline only (see [`MODEL_PROVIDERS.md`](MODEL_PROVIDERS.md)).
Scripted sessions use deterministic offline models and are for validation.

**Transient unavailability.** Google ADK and `@google/genai` do not retry on
this path (ADK sets no `retryOptions`). DeleMAS has one retry layer
(`poc/engineer-console/src/provider-retry.mjs`), placed between the
per-session budget and the provider:

| Aspect | Behaviour |
|---|---|
| What is retried | One model request answered with HTTP 503 / `UNAVAILABLE` and nothing else. |
| Schedule | 3 retries, after 2, 4 and 8 s. At most 24 retries per session. |
| Request | Sent again unchanged. A failed attempt that returned part of a response is never re-sent. |
| Not retried | Quota (429), key and permission (401/403), invalid request (400/404), internal error (500), timeout (504), network errors, safety blocks. |
| Limits | Retries stay inside the same budget call: same 180 s per-call limit and same STOP. Tokens are counted only from the successful attempt. |
| Diagnostics | Physical attempts and retries are counted separately (session summary, activity log, `provider_events` in the session data). |
| Never repeated | Tool calls, Gateway operations, write-sets, credentials, Runner executions, pull requests. |

**After a provider failure.** If the provider still fails, the session stops
through the existing controlled path: the Root is revoked and no Draft PR is
created. There is no resumption. The changes already committed stay on the
work branch, and a new session starts from scratch. The console reports the
provider failure as the cause, separately from authorization, budget and test
outcomes.

## Tests and diagnostics

| Aspect | Current behaviour | Source |
|---|---|---|
| Runner | Language-independent: the Engineer's project profile fixes the Docker image and the test commands, run on the exact commit in a throw-away container. | `poc/packages/plan-contracts/src/project-profile.mjs` |
| Default profile | A plain npm project (`node:22.15.0-bookworm`, `npm ci`, `npm test`, tests under `test/` or `tests/`). It is a template the Engineer adapts before Planning. | `poc/engineer-console/src/policy.mjs` |
| Test-source naming | Version-1 profiles: files under the profile's roots whose name ends with `.test` or `.spec` followed by a JavaScript or TypeScript extension. Version-2 profiles (this branch): structured conventions from a closed vocabulary for JavaScript/TypeScript, Python, Java, Kotlin, Go and Rust integration tests ([`APPROVAL_AND_TEST_PROFILES.md`](APPROVAL_AND_TEST_PROFILES.md)). Rust unit tests inside source files cannot be separated by path. A matching name does not show that a file holds meaningful tests. The profile restricts what the Test specialist may write; it does not by itself stop an application specialist from editing a test file inside the signed scope. | `gitea-permission-containment.mjs` (`isProjectTestSource`) |
| Structured failure feedback | Failed test names and messages are extracted from Vitest JSON output (`failure_report: "vitest"`) or from a JUnit XML report (`failure_report: "junit"`: the phase command writes it to the Runner-owned path in `$DELEMAS_TEST_REPORT`, e.g. Playwright, Vitest, Jest, node:test, pytest); compiler errors only from TypeScript compiler output in a phase named `typecheck`. A phase without a declared report still gets PASS/FAIL only, so repair Tasks get less detail. Messages are untrusted, cleaned and bounded data (at most 8, first lines without stack frames or code frames, plus the failing location), kept only for failing files that are project test sources inside the signed read scope; they never change the outcome. Failing-file paths must still have the form `*.test.*` / `*.spec.*` with a JavaScript or TypeScript extension (shared path grammar), so reports from other languages yield no messages until that grammar is generalised. Sanitisation and untrusted-data labelling reduce, but do not exclude, prompt injection through test output. | `poc/apps/test-runner-controller/src/isolated-executor.ts`, `junit-failure-report.ts`, `typecheck-diagnostics.ts` |

## Staging and previews (optional)

Automatic detection proposes a configuration for Node.js projects (including
npm workspaces and common web frameworks), Python projects (Django, Flask,
FastAPI, Streamlit) and static sites with `index.html`. Anything else, including
projects that only have a `Dockerfile`, is configured by hand in the console.
The `staging` service mounts the host Docker socket (see the root README).
Its Gitea account reads code and pull requests of **every** repository of the
local organisation (team `staging-deploy`, read-only, one member). A team
limited to chosen repositories would have to be updated on every import and
whenever staging is switched on, by a component that today has no team rights;
the wider read scope is accepted because the account cannot write and is
unknown to the agents, the Gateway and the Runner.
Source: `poc/engineer-console/src/staging-detect.mjs`.

## Specialist roles

The role registry is closed and signed: Backend, Frontend (browser user
interfaces), Documentation, Data, DevOps and Test. Other kinds of work (for
example native mobile or desktop interfaces) have no dedicated specialist;
adding one is a registry change. Source:
`poc/packages/plan-contracts/src/agent-roles.mjs`.

## Empirical coverage

The functional and experimental validation used a small number of small
JavaScript/TypeScript web repositories. Behaviour on larger repositories or
other ecosystems has not been measured.
