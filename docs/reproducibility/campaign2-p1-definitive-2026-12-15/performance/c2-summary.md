# Campaign 2 summary

campaign c2-p1-definitive, protocol P1, set primary, commit ee94c08b8c4f80cef8b656b15d233b61ec4d695d

sessions analysed: 270; excluded: 0; probes not as expected: 0; audit incomplete: 0; equivalence failures: 0; hierarchical scope not exercised: 0

| set | workload | configuration | n | Draft PR | audit ok | total ms median [CI] | delegation overhead ms | share | presentation bytes |
|---|---|---|---|---|---|---|---|---|---|
| primary | W1 | CapAgent Grouped | 15 | 15 | 15 | 16545 [16507–16784] | 2595 | 0.159 | 20986 |
| primary | W1 | DeleMAS Batch | 15 | 15 | 15 | 17288 [17166–17339] | 3554 | 0.204 | 40786 |
| primary | W2 | CapAgent Grouped | 15 | 15 | 15 | 10535 [10405–10638] | 1969 | 0.187 | 14566 |
| primary | W2 | DeleMAS Batch | 15 | 15 | 15 | 11292 [11187–13025] | 2880 | 0.251 | 24623 |
| primary | W3 | CapAgent Grouped | 15 | 15 | 15 | 25540 [25402–25660] | 4341 | 0.171 | 46755 |
| primary | W3 | DeleMAS Batch | 15 | 15 | 15 | 26169 [26024–26366] | 5282 | 0.201 | 69508 |
| primary | W4 | CapAgent Grouped | 15 | 15 | 15 | 17575 [17499–17696] | 3336 | 0.189 | 23222 |
| primary | W4 | DeleMAS Batch | 15 | 15 | 15 | 19829 [18279–20110] | 4369 | 0.226 | 43051 |
| primary | W5 | CapAgent Grouped | 15 | 15 | 15 | 16722 [16599–16815] | 2713 | 0.163 | 54960 |
| primary | W5 | DeleMAS Batch | 15 | 15 | 15 | 19034 [17507–19086] | 3753 | 0.203 | 36563 |
| primary | W6 | CapAgent Grouped | 15 | 15 | 15 | 16619 [16481–16766] | 2600 | 0.158 | 37955 |
| primary | W6 | DeleMAS Batch | 15 | 15 | 15 | 17370 [17289–19073] | 3623 | 0.203 | 38661 |
| primary | W7 | CapAgent Grouped | 15 | 15 | 15 | 16661 [16613–16771] | 2695 | 0.159 | 38069 |
| primary | W7 | DeleMAS Batch | 15 | 15 | 15 | 17415 [17293–19036] | 3651 | 0.206 | 38042 |
| primary | W8 | CapAgent Grouped | 15 | 15 | 15 | 31461 [31121–31705] | 5241 | 0.169 | 53948 |
| primary | W8 | DeleMAS Batch | 15 | 15 | 15 | 32041 [31865–33402] | 6318 | 0.196 | 86604 |
| primary | W9 | CapAgent Grouped | 15 | 15 | 15 | 16533 [16440–18355] | 2515 | 0.145 | 26829 |
| primary | W9 | DeleMAS Batch | 15 | 15 | 15 | 18888 [18740–19081] | 3507 | 0.188 | 44510 |

## Security probes

| probe | configuration | verdict | console outcome class | evidence |
|---|---|---|---|---|

## Equivalence

- primary-W1: approved identical=true, decisions identical=true
- primary-W2: approved identical=true, decisions identical=true
- primary-W3: approved identical=true, decisions identical=true
- primary-W4: approved identical=true, decisions identical=true
- primary-W5: approved identical=true, decisions identical=true
- primary-W6: approved identical=true, decisions identical=true
- primary-W7: approved identical=true, decisions identical=true
- primary-W8: approved identical=true, decisions identical=true
- primary-W9: approved identical=true, decisions identical=true

## Excluded sessions

none
