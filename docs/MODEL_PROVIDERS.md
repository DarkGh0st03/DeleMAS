# Model providers and models (experimental branch)

Status: experimental branch `experiment/capagent-comparison`, Phase 4.
This document is the integration design and the operating guide for running
DeleMAS and CapAgent sessions with more than one LLM provider. It does not
apply to `main`.

## 1. Scope and invariants

The provider layer chooses **which language model answers** a model call. It
never decides what a call may do. These parts do not depend on the provider
or the model, and this phase leaves them unchanged:

- delegation mechanisms (DeleMAS, CapAgent) and their credentials;
- Planning proposal, Engineer approval and the signed plan;
- Task authorization, Gateway enforcement, OPA policy, Runner validation;
- A2A and MCP message semantics, accountability records, repository execution.

A provider or a model is never an authority over a security decision. A model
proposes; trusted code validates. Provider, model, generation settings and
budgets come only from trusted configuration and the Engineer's choice before
Planning. No model output, MCP tool argument or A2A message can select a
model, change its settings or raise a budget.

## 2. Analysis of the Gemini-only stack (before this phase)

| Concern | Where | Gemini-specific? |
|---|---|---|
| Model identifier | `plan-contracts/src/gemini-model.mjs` (`gemini-3.8-flash`), `GEMINI_MODEL` | yes |
| Provider object | `agent-runtime/src/gemini-adk-model.ts` (ADK `Gemini`, Developer API) | yes |
| Request shape | ADK `LlmRequest` (`contents`, `config.systemInstruction`, `config.tools[].functionDeclarations`, `config.maxOutputTokens`, `config.thinkingConfig.thinkingLevel`) | the shape is ADK's; `thinkingConfig` is Gemini-only |
| Response shape | ADK `LlmResponse` (`content.parts` with `text` / `functionCall` / `thought`, `finishReason`, `usageMetadata`) | ADK's, filled by the Gemini SDK |
| Budget | `apps/orchestrator/src/gemini-session-budget.mjs`: buffers the whole answer, requires `finishReason` `STOP` and a final valid `usageMetadata`, call/token/per-call limits, 180 s per call, STOP fence | works on the ADK shape only |
| Retry | `engineer-console/src/provider-retry.mjs`: 503 `UNAVAILABLE` only, 2/4/8 s, 24 per session | error classification is Google-specific |
| Usage and cost | `engineer-console/src/gemini-models.mjs` `usageRecord` (Gemini fields; rates now read from the shared price configuration) | yes |
| Preflight | `preflightGemini`: free `models.get` | yes |
| Role settings | Planner LOW/12288/180 s; decision proposer 12000/LOW/180 s only for the validated model; workers 20/14/10 turns, 20480 tokens, LOW | output caps and times are generic; thinking level is Gemini-only |
| Proposer timing | `originalAuthorityOnlyDecisionTimeouts`: 180/190 s only for the validated model, otherwise 25/30 s | keyed on the Gemini ID |
| Session wiring | `engineer-console/src/sessions.mjs`: mode `gemini`, `GEMINI_API_KEY`, `GEMINI_MODEL` read at several points in time | yes |
| Console | `gemini_available`, "Gemini calls" panel, hints | yes |

Common, provider-independent responsibilities already present: the budget
gate (because it works on the ADK shape), cancellation (AbortSignal through
every layer), the session-wide call/token counter, the observers, and every
consumer of model output (Planner, proposer, A2A handler), which read only ADK
`LlmResponse` fields.

## 3. Design

### 3.1 One normalization point

Every provider is an ADK `BaseLlm`. The Anthropic adapter
(`agent-runtime/src/anthropic-adk-model.mjs`) translates an ADK `LlmRequest`
into one Claude Messages API request and translates the complete response
back into one ADK `LlmResponse`. Everything above it (observer, retry, budget,
Planner, proposer, A2A handler, tool authorization) is unchanged and does not
know which provider answered. This follows the ADK model abstraction; no
second agent framework is introduced.

The installed `@google/adk` 2.2.1 has no Anthropic model class (its
`LLMRegistry` resolves only the Gemini and Apigee/Chrome classes; no
`anthropic` or `claude` symbol is present in its distribution). The adapter
uses the official Anthropic TypeScript SDK `@anthropic-ai/sdk`, pinned to
1.14.0 in `packages/agent-runtime`, with its own retries disabled
(`maxRetries: 0`) so that the bounded retry layer stays the only one.

Stack per role, outside in (identical for both providers):

```
outer observer -> budget gate (calls/tokens per phase and session, STOP-only,
whole answer buffered, 180 s per call, STOP fence) -> bounded provider retry
-> provider observer (one record per physical attempt) -> provider model
(ADK Gemini | AnthropicClaudeModel)
```

### 3.2 Request mapping (ADK -> Claude Messages API)

| ADK | Claude | Notes |
|---|---|---|
| `config.systemInstruction` | `system` | text only |
| `contents[].role` `user` / `model` | `user` / `assistant` | consecutive same-role turns merged; a tool-result turn puts `tool_result` blocks first |
| `text` part | `text` block | empty text omitted |
| `functionCall {id,name,args}` | `tool_use {id,name,input}` | the id is kept; a call without id is refused (no ADK `adk-` ids reach Claude in practice: Claude always returns `toolu_` ids) |
| `functionResponse {id,name,response}` | `tool_result {tool_use_id, content}` | content is the JSON of the response; missing id refused |
| thought part written by this adapter | the original `thinking` / `redacted_thinking` block | restored byte for byte (see 3.4) |
| `config.tools[].functionDeclarations` | `tools[] {name, description, input_schema}` | genai `Schema` (upper-case types) converted to JSON Schema; `parametersJsonSchema` used as is |
| `config.maxOutputTokens` | `max_tokens` | required; must not exceed the catalog limit of the model |
| session reasoning setting | `thinking: {type: "adaptive"}`, `output_config.effort` | bound when the session starts; request `thinkingConfig` is ignored |
| `toolConfig` mode `NONE` | `tool_choice: {type: "none"}` | `ANY` is refused (forced tool choice returns 400 on the current Claude models) |
| `temperature`, `topP`, `topK`, `responseSchema`, `responseMimeType`, other tool kinds, inline data | refused | not used by the trusted callers; refusing keeps the request explicit |

### 3.3 Response mapping (Claude -> ADK)

| Claude | ADK |
|---|---|
| `text` block | `text` part |
| `tool_use {id,name,input}` | `functionCall {id,name,args}` |
| `thinking`, `redacted_thinking` | `thought: true` part (see 3.4) |
| `stop_reason` `end_turn`, `tool_use`, `stop_sequence` | `finishReason` `STOP` |
| `max_tokens`, `model_context_window_exceeded` | `MAX_TOKENS` (the budget gate discards the whole answer) |
| `refusal` | `SAFETY` (discarded) |
| anything else (e.g. `pause_turn`) | `OTHER` (discarded) |
| `usage` | `usageMetadata`: `promptTokenCount` = input + cache read + cache creation; `candidatesTokenCount` = output; `totalTokenCount` = their sum; `cachedContentTokenCount` = cache read when reported; `thoughtsTokenCount` never set |
| raw usage, stop reason, request id | `customMetadata.provider_usage` (no content) |

If `usage` is missing or malformed, no `usageMetadata` is produced and the
budget gate refuses the answer, as for Gemini.

The adapter uses one non-streaming request per model call. A Claude answer
therefore arrives complete or not at all: a partially generated tool call can
never be yielded, and the budget gate still checks the whole answer before
any tool runs. ADK's `stream` flag is ignored.

### 3.4 Thinking blocks and preserved thinking

Current Claude models think adaptively, and Claude Opus 5.5 and Fable 5.2
cannot turn thinking off. During tool use the thinking blocks of the last
assistant turn must be sent back complete and unmodified; on the models with
preserved thinking (Opus 5.5, Sonnet 5.6, Sonnet 5.5, Haiku 5.5, Fable 5.x) a block is
also bound to the exact earlier conversation (system prompt, tools, earlier
messages).

The adapter stores each thinking block in an ADK thought part whose
`thoughtSignature` carries the base64 JSON of the original block (marker
`delemas-anthropic-block:v1:`), and restores it unchanged on the next request.
The part's `text` is never empty, because ADK drops from the history an event
whose first part has empty text. Thought parts are not forwarded to the
console, A2A messages or tool calls. ADK builds the same system instruction
and tool list for every turn of one agent run, so the prefix stays stable
inside a run. A history change that the API rejects ends the call with a 400,
which is not retried: the session fails closed. This has been checked offline
only (Section 8).

### 3.5 Trusted model catalog

`packages/plan-contracts/config/model-catalog.json`, validated by
`packages/plan-contracts/src/model-catalog.mjs`. The operator can point
`DELEMAS_MODEL_CATALOG` at another file with the same schema (trusted
configuration, read once at start). Per model: provider, exact API ID,
display name, status (`validated`, `offline-validated`), supported generation
parameters, reasoning parameter with allowed values and default, context and
output limits (or `null` where they could not be re-verified), required
credential, usage-reporting characteristics, and the source and date of the
verification. Adding a compatible model of an existing provider is a
configuration change only. A new provider needs a new adapter.

The default is Gemini `gemini-3.8-flash` with thinking level `LOW`, as before.
It is not migrated.

### 3.6 Per-session selection

The Engineer chooses provider, model and reasoning setting before Planning.
The server validates the choice against the catalog, checks that the
provider's credential is configured, records the effective configuration in
the trusted session metadata (`session.model_config`, with the per-role
generation settings) and builds the session's models once from that record.
Nothing later reads the environment or the catalog again for this session,
so a configuration change cannot affect an approved session. There is no
fallback: a failing provider ends the call, and the session fails with a
provider error.

The selection is independent of the delegation mechanism: DeleMAS and
CapAgent run with either provider.

### 3.7 Credentials

`GEMINI_API_KEY` and `ANTHROPIC_API_KEY` are read from `.env` by Compose and
passed only to the `app` service, as environment variables at run time (not
build arguments, not image layers). The console process creates the provider
client in its own memory. Child processes (wallets, DID resolver, MCP
workers, Runner) receive explicit minimal environments that never include a
provider key. Keys are never put in prompts, tool arguments, A2A or MCP
messages, logs, diagnostics, exports or the console API, and each key is sent
only to its provider's endpoint (`generativelanguage.googleapis.com`,
`api.anthropic.com`). A Gemini-only installation needs no Anthropic key. A
Claude session without `ANTHROPIC_API_KEY` is refused before Planning, and the
free preflight (`GET /v1/models/{id}`) checks the key and the model before any
paid call.

### 3.8 Budgets, retries, cancellation

The budget gate, its limits and the session totals are unchanged and apply to
both providers. Token limits compare provider-reported totals. These are not
equivalent across providers (different tokenizers; Claude's output count
includes thinking, Gemini reports thoughts separately), so a token limit
bounds each provider's own reported usage.

Retry: Gemini keeps its policy (503 `UNAVAILABLE` only). Claude retries only
HTTP 529 `overloaded_error` that produced no response, and never when the
response says `x-should-retry: false`. Same waits (2/4/8 s), same per-session
retry limit (24), inside the same call claim and deadline. Not retried:
authentication (401/403), rate limit and spend limit (429), billing (402),
invalid requests (400/404/413), internal errors (500), time-outs (504),
connection errors, cancellations, refusals and any partial answer.

Cancellation: STOP and time-outs abort the Anthropic SDK request through its
AbortSignal; the budget gate also races the request, so a late answer never
reaches ADK. A request already sent may still be billed.

### 3.9 Usage telemetry

One record per physical attempt (provider observer) with: provider, exact
model, role and Task, reasoning setting, input, output, cached and (Gemini
only) thinking tokens, the provider-specific usage fields, duration, outcome
and finish reason; retry events carry the attempt number and the provider
error category. A field the provider does not report is `null`, never 0.
The session usage record keeps the cost field of the earlier phase (Gemini
rates only). The experiment summary and export estimate the cost of every
physical attempt, for both providers, from the versioned and sourced price
configuration `plan-contracts/config/model-pricing.json`; an attempt without a
configured price or without usage stays unestimated, never free. Definitions,
prices, sources and what the estimate leaves out are in
[`MEASUREMENT.md`](MEASUREMENT.md) section 8.

## 4. Supported models

| Provider | API ID | Status | Reasoning setting | Verified |
|---|---|---|---|---|
| Google Gemini | `gemini-3.8-flash` | validated (earlier real sessions) | `thinkingLevel` `LOW` | existing validated configuration; Google documentation not reachable from this environment on 09/12/2026 |
| Anthropic | `claude-sonnet-5-6` | offline-validated | `effort` `low` / `medium` / `high` (default `medium`) | Anthropic model page, 23/12/2026 |
| Anthropic | `claude-sonnet-5-5` | offline-validated | `effort` `low` / `medium` / `high` (default `low`) | Anthropic models overview, 09/12/2026 |
| Anthropic | `claude-opus-5-5` | offline-validated | `effort` `low` / `medium` / `high` (default `low`) | same |
| Anthropic | `claude-haiku-5-5` | offline-validated | `effort` `low` / `medium` / `high` (default `low`) | same |

"Offline-validated" means mocked responses and fixtures only: no real Claude
call was made in this phase.

**Final evaluation.** Every role of both configurations uses
`claude-sonnet-5-6` with effort `medium`, chosen per session like any other
model; the previous models stay available. Facts read in Anthropic's
documentation on 23/12/2026: fixed ID without date suffix; context 1M tokens,
output up to 128K; adaptive thinking always on (`disabled`, `between_tools` and
`enabled` with a budget are refused with a 400); `tool_choice` `auto` or `none`
only; no sampling parameters and no assistant prefill; earlier messages,
system prompt and tools must stay unchanged when thinking blocks are returned;
input 2, output 10, cache write 2.50 (5 min) or 4 (1 h), cache read 0.10 USD per
million tokens, with no long-context surcharge; thinking billed as output. The
documentation does not say whether failed, timed-out or cancelled requests are
billed. The adapter already met these rules, so it was not changed
(`anthropic-adk-model.test.mjs`). It sends one non-streaming request, which the
SDK allows up to 21,333 output tokens; the largest cap in use is 20,480. The
adapter has no model fallback and does not enable prompt caching.

## 5. Comparability

A mechanism comparison (DeleMAS vs CapAgent) must keep the provider, model,
reasoning setting, role settings and workflow fixed; the effective
configuration is recorded per session for this purpose. Prompts are the same
for both providers; the only provider-specific adaptations are those in
Sections 3.2 to 3.4. Gemini `thinkingLevel` and Claude `effort` are different
controls: equal labels (`LOW` / `low`) do not mean equal reasoning or equal
computation, and token counts are not comparable across providers.

## 6. How to add a model

1. Check the exact API ID and limits in the provider's official documentation.
2. Add an entry to the catalog (or to the file named by
   `DELEMAS_MODEL_CATALOG`) with status `offline-validated` and the
   verification source and date.
3. Run `npm run plan-contracts:test` (catalog validation) and restart the
   console. The model appears in the selector.

## 7. Running

```
cp .env.example .env    # set ENGINEER_PASSWORD and the key(s) you use
docker compose up -d --build
```

Open the console, choose the framework (DeleMAS or CapAgent) and the model,
then send the requirement. Free scripted sessions remain available for
testing and never call a provider.

## 8. Scalability review (provider layer)

This review covers the outstanding limits of
[`SCALABILITY_LIMITS.md`](SCALABILITY_LIMITS.md) as they relate to the
provider layer. No limit was changed and no budget was raised in this phase.

| Limit | Effect of the provider layer | Recommendation |
|---|---|---|
| Planner snapshot repetition | **Fixed at the source** (pre-pilot refinement): the path lists reach the model once, in the first message; the `read_file`/`read_files` schemas carry a bounded string checked against the trusted snapshot, identically for Gemini and Claude (tool declarations about 1.1 KB at any repository size). The first message is still resent every turn by ADK; prompt caching is not enabled for either provider, and cached tokens would count toward the token budgets. | Measure the provider-reported input of the first Planning call in the pilots; see [`SCALABILITY_LIMITS.md`](SCALABILITY_LIMITS.md). |
| Planning tokens (48k per call at the time of this review, 65,536 since 23/12/2026; 450k per Planning) | The limit is on provider-reported tokens. Gemini and Claude use different tokenizers, so the same snapshot reaches the 48k ceiling at different repository sizes per provider. | Do not raise now. In Phase 5, record per provider the input tokens of the first Planning call against snapshot size, and report the binding repository size per provider. |
| Thinking inside the token budget | Gemini's total includes `thoughtsTokenCount`; Claude's `output_tokens` include thinking. Both totals include reasoning, so both are bounded, but the amounts are not comparable. | Keep the same budgets for both; do not compare reasoning amounts across providers. |
| Planning checkpoint (256 KiB) | Unaffected: the checkpoint holds the snapshot and the proposal, not provider output formats. | None. |
| Operational Root lifetime (about 28 minutes) | Claude latency per call is unmeasured. Higher effort can lengthen calls, and a 180 s call limit still applies. | Use the default `low` effort for campaigns, record wall time per call (already recorded), and check Root-lifetime margins in the first paid Claude pilot. |
| Session call and token budgets (160 calls, 1.25M tokens; 1M at the time of this review) | Shared by both providers without change. Calls are comparable; tokens are not (different tokenizers). | Keep. Report calls and tokens separately per provider. |
| Discovery and path syntax | Unaffected (Gateway, credential and Planner rules). The tool schemas no longer carry path `enum` lists, so their size no longer grows with the repository. | The first message of a 3,000-path snapshot is still about 130 KB (offline); check the provider-reported input in the first pilot before large-repository campaigns. |
| Non-JavaScript failure parsing | Unaffected (Runner, test profile). | None. |
| New: one non-streaming Claude request per call | Bounded by the existing 180 s per call; the worker output cap (20480 tokens) is within the SDK's non-streaming guidance. | Keep. If output caps are ever raised, move the adapter to streaming with whole-response buffering (the budget gate already buffers). |
| New: preserved thinking prefix check | A history edit between turns makes Claude reject the request (400, not retried). ADK keeps the system prompt and tools stable within one agent run. | Verify in the first paid pilot that no 400 of this kind occurs across a full session. |

## 9. Validation (09/12/2026, no paid calls)

All results below are offline: mocked SDK responses, fixtures and scripted
models. No Gemini or Claude request was sent.

| Check | Result |
|---|---|
| Gemini baseline differential: same inputs through `5412fd81` and this branch (requests sent to the provider by Planner, workers and decision proposer; worker settings; usage record; retry classification and wording) | identical; the only difference is the added `provider` / `model` fields in records and the session summary |
| Catalog validation, selection, no substitution, configuration-only model addition | `packages/plan-contracts/test/model-catalog.test.mjs`, pass |
| Claude adapter: request and response mapping, schema conversion, thinking round trip, tool ids, stop reasons, usage, refused settings, pinned host, zero SDK retries, cancellation, budget gate on truncated tool calls, ADK tool loop, schema rejection of invalid arguments | `packages/agent-runtime/test/anthropic-adk-model.test.mjs`, 10 tests, pass |
| Retry: Claude 529 only, `x-should-retry: false`, 429/401/400/500/504 not retried, partial answers never re-sent, Gemini unchanged | `engineer-console/test/provider-retry.test.mjs`, pass |
| Session selection: persisted before Planning, frozen, independent of the framework (4 combinations), missing key refused, Gemini-only installation | `engineer-console/test/model-selection.test.mjs`, pass |
| Telemetry: provider-tagged records per attempt, Claude thinking `null`, no Gemini rate for Claude, synthetic vs reported usage | `engineer-console/test/model-call-telemetry.test.mjs`, pass |
| Key isolation: keys only in the `app` service, never build arguments; `sk-ant` keys scrubbed in console text and diagnostics | compose and diagnostic tests, pass |
| Node suites | console 153, plan-contracts 46, orchestrator 81, mcp-shared 42, agent-runtime 255, orchestrator-runtime 436, gateway 310 (+3 opt-in skipped), runner 50: all pass |
| OPA, Solidity, CapAgent | OPA 52/52; Forge 24/24; CapAgent binding 4/4 and Gateway/Orchestrator CapAgent tests 30/30 |
| Rust | library tests 129/129 and security subset 25/25 locally; the service crates (unchanged in this phase) were left to CI because the local disk filled up |
| Docker image (isolated `capexp` project, `npm ci` with the new lockfile) | built |
| End-to-end scripted sessions, isolated stack, `campus-library` genre filter | DeleMAS and CapAgent: completed, Draft PR, 11 Gateway decisions, 0 denials. The same two through the Claude adapter and model stack (Sonnet 5.5), and DeleMAS with Haiku 5.5: completed, Draft PR, 11 decisions, 0 denials, 13 model calls each, all `STOP`, provider `anthropic`, thinking tokens `null`, cost `null`, 0 retries |
| Console API negative checks on the isolated stack (no keys) | Claude without key, Gemini without key, legacy Gemini mode without key, unknown model, unsupported effort, injected `max_calls` field, model for a scripted session: all refused before Planning with a specific message |

A first attempt of the end-to-end battery ran while the host disk was full:
the DeleMAS session stopped on a Gitea `create_branch` time-out and the
Claude sessions did not start. After freeing space the battery was rerun in
full; the results above are from the rerun.

## 10. Limitations

- No real Claude call was made: the adapter is validated with mocked SDK
  responses only. Preserved-thinking behaviour against the real API, actual
  latency, and real token counts are unverified.
- The Claude cost in the session usage record is still `null`; the experiment
  export estimates it from the price configuration ([`MEASUREMENT.md`](MEASUREMENT.md)).
- One non-streaming request per call: long answers are bounded by the
  existing 180 s per-call limit.
- The Gemini model ID and limits were not re-verified against Google's
  documentation in this phase (network policy); the validated configuration
  of earlier real sessions is kept.
