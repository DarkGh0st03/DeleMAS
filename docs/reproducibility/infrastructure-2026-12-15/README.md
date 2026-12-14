# Infrastructure before/after (15/12/2026)

`deploy/offline-bench/infra-sessions.sh OUT 2` on commit `e82675a` (app image
built from it), local Compose stack, scripted models only (no provider),
`DELEMAS_AUTH_TIMING=1`, `DELEMAS_EXPERIMENT_TIMING=1`; two DeleMAS sessions
of the account-suspension requirement per configuration; single host (4-core
VM): preliminary measurements, not the definitive campaign.

| Configuration | Resolver | Receipt polling | Verifier connections |
|---|---|---|---|
| original | process | 7000 | per-verification |
| d1 | persistent | 7000 | per-verification |
| d3 | process | 250 | per-verification |
| d5 | process | 7000 | reuse |
| combined | persistent | 250 | reuse |

`infra-summary.csv` (medians, p5, p95) and `infra-raw.csv` (every value) come
from `infra-sessions-summary.mjs`; `*.env.txt` is the effective environment of
each stack. All ten sessions completed with a Draft PR and identical Gateway
decision sequences (28 decisions, 0 denials). Cryptography is reported apart
and is the same in every configuration.
