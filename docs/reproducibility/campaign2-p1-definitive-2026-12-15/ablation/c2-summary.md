# Campaign 2 summary

campaign c2-p1-ablation, protocol P1, set ablation, commit b5ab515084eb743f85df7b79e33697bd9ca0d531

sessions analysed: 40; excluded: 0; probes not as expected: 0; audit incomplete: 0; equivalence failures: 0; hierarchical scope not exercised: 0

| set | workload | configuration | n | Draft PR | audit ok | total ms median [CI] | delegation overhead ms | share | presentation bytes |
|---|---|---|---|---|---|---|---|---|---|
| ablation | W1 | CapAgent per-permission | 10 | 10 | 10 | 14644 [14491–16556] | 2393 | 0.157 | 59496 |
| ablation | W1 | DeleMAS individual | 10 | 10 | 10 | 16998 [16907–17130] | 3332 | 0.196 | 40786 |
| ablation | W5 | CapAgent per-permission | 10 | 10 | 10 | 16419 [14630–16896] | 2514 | 0.157 | 54020 |
| ablation | W5 | DeleMAS individual | 10 | 10 | 10 | 17178 [17108–18956] | 3514 | 0.199 | 36563 |

## Security probes

| probe | configuration | verdict | console outcome class | evidence |
|---|---|---|---|---|

## Equivalence

- ablation-W1: approved identical=true, decisions identical=true
- ablation-W5: approved identical=true, decisions identical=true

## Excluded sessions

none
