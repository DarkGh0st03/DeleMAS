# Port log from the experimental archive

Changes made on the private experimental archive (`DarkGh0st03/delegation`,
branches based on DeleMAS `f1e8ac80`) and brought into DeleMAS. Only general
improvements are ported. The CapAgent comparison variant, its measurement
instrumentation and the later experimental branches stay in the archive.

## Step 1: improvements found while implementing the CapAgent variant

Source: `experiment/capagent-variant` (15 commits, `f425e011`..`4016260b`).

| Ported | Archive commit | Change |
|---|---|---|
| Yes | `3e443425` (part), `a5a6607f` | Free scripted mode: after a verified Runner FAIL with atomic write-sets on, the scripted Orchestrator found no single-file test Task to repair. It now repairs the last updated file of the test write-set, with only that set's granted context reads and the file's read/update (`repairTarget`, `repairPermissions` in `scripted-execution-models.mjs`; the worker requeues the write-set by the target path). Single-file Tasks keep the previous rule. Scripted models only; no authorization semantics changed. Test: `console.test.mjs` "scripted repair: …". |
| Yes | `3e443425` (part) | Base images pinned by digest: `NODE_IMAGE`, `RUST_IMAGE` and `CHAIN_BASE_IMAGE` (Dockerfile ARGs, still overridable) and the default Gitea and OPA images in `compose.yaml`. The digests match the registry index on 07/12/2026 (checked through `mirror.gcr.io`). |
| No | `f425e011`, `bb60665e`, `05a21031`, `f97b2f08`, `d164f886`, `8216f5f5`, `b258e4e1` | CapAgent binding, encoder, verifier, verifier registry and `verifier_mode` plumbing, wallets, image stage, admission versus revalidation for the CapAgent verifier. |
| No | `672c5132`, `3e443425` (part) | Opt-in measurement instrumentation (`DELEMAS_AUTH_TIMING`, `core-node` timing decorators, level-1 benchmark). |
| No | `3e443425` (part), `66b5879b` | Opt-in secret probe of the scripted models; its markers include CapAgent formats. |
| No | `e6948018`, `a8bfb76e`, `f15c70ba`, `4016260b` | Variant documentation and status. |

Later archive branches (`did-resolver-optimization`, `evaluation-campaign`,
`evaluation-addendum`, `e4-*`) are not ported in this step.
