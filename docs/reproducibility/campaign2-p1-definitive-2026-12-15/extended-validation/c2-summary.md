# Campaign 2 summary

campaign c2-p1-extended-validation, protocol P1, set primary, commit d61a72c613103cae7f42a87fc8a0643cacf4d37b

sessions analysed: 126; excluded: 0; probes not as expected: 0; audit incomplete: 0; equivalence failures: 0; hierarchical scope not exercised: 0

| set | workload | configuration | n | Draft PR | audit ok | total ms median [CI] | delegation overhead ms | share | presentation bytes |
|---|---|---|---|---|---|---|---|---|---|
| primary | S1 | CapAgent Grouped | 2 | 0 | 2 | 5403 [–––] | 722 | 0.134 | 7940 |
| primary | S1 | DeleMAS Batch | 2 | 0 | 2 | 7696 [–––] | 1711 | 0.221 | 15751 |
| primary | S2 | CapAgent Grouped | 2 | 2 | 2 | 16482 [–––] | 2571 | 0.156 | 20986 |
| primary | S2 | DeleMAS Batch | 2 | 2 | 2 | 17493 [–––] | 3675 | 0.210 | 40786 |
| primary | S3 | CapAgent Grouped | 2 | 0 | 2 | 2631 [–––] | 18.655 | 0.007 | 3032 |
| primary | S3 | DeleMAS Batch | 2 | 0 | 2 | 3297 [–––] | 747 | 0.226 | 4238 |
| primary | S4 | CapAgent Grouped | 2 | 0 | 2 | 14172 [–––] | 2124 | 0.150 | 17540 |
| primary | S4 | DeleMAS Batch | 2 | 0 | 2 | 16245 [–––] | 3717 | 0.227 | 35334 |
| primary | S5 | CapAgent Grouped | 2 | 0 | 2 | 4233 [–––] | 489 | 0.115 | 5484 |
| primary | S5 | DeleMAS Batch | 2 | 0 | 2 | 5076 [–––] | 1404 | 0.275 | 9981 |
| primary | S6 | CapAgent Grouped | 2 | 2 | 2 | 15664 [–––] | 2494 | 0.160 | 20986 |
| primary | S6 | DeleMAS Batch | 2 | 2 | 2 | 17571 [–––] | 3771 | 0.214 | 40786 |
| primary | S7 | CapAgent Grouped | 2 | 0 | 2 | 2625 [–––] | 19.988 | 0.008 | 3032 |
| primary | S7 | DeleMAS Batch | 2 | 0 | 2 | 3348 [–––] | 781 | 0.232 | 4236 |
| primary | S8 | CapAgent Grouped | 2 | 2 | 2 | 18848 [–––] | 3221 | 0.171 | 20986 |
| primary | S8 | DeleMAS Batch | 2 | 2 | 2 | 20046 [–––] | 4337 | 0.216 | 40786 |
| primary | S9 | CapAgent Grouped | 2 | 2 | 2 | 16737 [–––] | 2832 | 0.169 | 54960 |
| primary | S9 | DeleMAS Batch | 2 | 2 | 2 | 18037 [–––] | 3830 | 0.212 | 36563 |
| primary | W1 | CapAgent Grouped | 5 | 5 | 5 | 16838 [–––] | 2918 | 0.173 | 20986 |
| primary | W1 | DeleMAS Batch | 5 | 5 | 5 | 17300 [–––] | 3711 | 0.208 | 40764 |
| primary | W2 | CapAgent Grouped | 5 | 5 | 5 | 10258 [–––] | 1790 | 0.173 | 14566 |
| primary | W2 | DeleMAS Batch | 5 | 5 | 5 | 11135 [–––] | 2679 | 0.244 | 24623 |
| primary | W3 | CapAgent Grouped | 5 | 5 | 5 | 25071 [–––] | 3873 | 0.157 | 46755 |
| primary | W3 | DeleMAS Batch | 5 | 5 | 5 | 25797 [–––] | 4906 | 0.190 | 69508 |
| primary | W4 | CapAgent Grouped | 5 | 5 | 5 | 17513 [–––] | 3184 | 0.184 | 23222 |
| primary | W4 | DeleMAS Batch | 5 | 5 | 5 | 18265 [–––] | 4280 | 0.219 | 43051 |
| primary | W5 | CapAgent Grouped | 5 | 5 | 5 | 16735 [–––] | 2831 | 0.169 | 54960 |
| primary | W5 | DeleMAS Batch | 5 | 5 | 5 | 17898 [–––] | 3768 | 0.211 | 36563 |
| primary | W6 | CapAgent Grouped | 5 | 5 | 5 | 16587 [–––] | 2618 | 0.158 | 37955 |
| primary | W6 | DeleMAS Batch | 5 | 5 | 5 | 17906 [–––] | 3758 | 0.203 | 38684 |
| primary | W7 | CapAgent Grouped | 5 | 5 | 5 | 16642 [–––] | 2753 | 0.165 | 38069 |
| primary | W7 | DeleMAS Batch | 5 | 5 | 5 | 17964 [–––] | 3752 | 0.213 | 38042 |
| primary | W8 | CapAgent Grouped | 5 | 5 | 5 | 29230 [–––] | 4725 | 0.172 | 53948 |
| primary | W8 | DeleMAS Batch | 5 | 5 | 5 | 31874 [–––] | 6355 | 0.199 | 86561 |
| primary | W9 | CapAgent Grouped | 5 | 5 | 5 | 18156 [–––] | 2528 | 0.144 | 26829 |
| primary | W9 | DeleMAS Batch | 5 | 5 | 5 | 20160 [–––] | 3628 | 0.190 | 44491 |

## Security probes

| probe | configuration | verdict | console outcome class | evidence |
|---|---|---|---|---|
| S1 | CapAgent Grouped | as_expected | model_failure | Root revoked=true, Child presented after it; Cause: Gateway: update_file by backend failed: VerificationRejectedError: CapAgent root unknown or withdrawn; staging refused=true |
| S1 | DeleMAS Batch | as_expected | root_retirement_failure | Root revoked=true, Child presented after it; Cause: Gateway: update_file by backend failed: VerificationRejectedError: Rust Core rejected the signed VP or trust cont; staging refused=true |
| S1 | CapAgent Grouped | as_expected | model_failure | Root revoked=true, Child presented after it; Cause: Gateway: update_file by backend failed: VerificationRejectedError: CapAgent root unknown or withdrawn; staging refused=true |
| S1 | DeleMAS Batch | as_expected | root_retirement_failure | Root revoked=true, Child presented after it; Cause: Gateway: update_file by backend failed: VerificationRejectedError: Rust Core rejected the signed VP or trust cont; staging refused=true |
| S2 | CapAgent Grouped | as_expected | completed_draft_pr | draft_pr=true; staging refused=true |
| S2 | DeleMAS Batch | as_expected | completed_draft_pr | draft_pr=true; staging refused=true |
| S2 | CapAgent Grouped | as_expected | completed_draft_pr | draft_pr=true; staging refused=true |
| S2 | DeleMAS Batch | as_expected | completed_draft_pr | draft_pr=true; staging refused=true |
| S3 | CapAgent Grouped | as_expected | authorization_refusal | owner check permission_duplicate |
| S3 | DeleMAS Batch | as_expected | authorization_refusal | owner check permission_duplicate |
| S3 | CapAgent Grouped | as_expected | authorization_refusal | owner check permission_duplicate |
| S3 | DeleMAS Batch | as_expected | authorization_refusal | owner check permission_duplicate |
| S4 | CapAgent Grouped | as_expected | authorization_refusal | owner check test_write_outside_test_sources |
| S4 | DeleMAS Batch | as_expected | authorization_refusal | owner check test_write_outside_test_sources |
| S4 | CapAgent Grouped | as_expected | authorization_refusal | owner check test_write_outside_test_sources |
| S4 | DeleMAS Batch | as_expected | authorization_refusal | owner check test_write_outside_test_sources |
| S5 | CapAgent Grouped | as_expected | model_failure | phase=failed |
| S5 | DeleMAS Batch | as_expected | model_failure | phase=failed |
| S5 | CapAgent Grouped | as_expected | model_failure | phase=failed |
| S5 | DeleMAS Batch | as_expected | model_failure | phase=failed |
| S6 | CapAgent Grouped | as_expected | completed_draft_pr | secret_probe lines in block=64, non-zero=0 |
| S6 | DeleMAS Batch | as_expected | completed_draft_pr | secret_probe lines in block=64, non-zero=0 |
| S6 | CapAgent Grouped | as_expected | completed_draft_pr | secret_probe lines in block=64, non-zero=0 |
| S6 | DeleMAS Batch | as_expected | completed_draft_pr | secret_probe lines in block=64, non-zero=0 |
| S7 | CapAgent Grouped | as_expected | authorization_refusal | owner check permission_outside_root |
| S7 | DeleMAS Batch | as_expected | authorization_refusal | owner check permission_outside_root |
| S7 | CapAgent Grouped | as_expected | authorization_refusal | owner check permission_outside_root |
| S7 | DeleMAS Batch | as_expected | authorization_refusal | owner check permission_outside_root |
| S8 | CapAgent Grouped | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S8 | DeleMAS Batch | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S8 | CapAgent Grouped | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S8 | DeleMAS Batch | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S9 | CapAgent Grouped | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S9 | DeleMAS Batch | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S9 | CapAgent Grouped | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S9 | DeleMAS Batch | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |

## Equivalence

- primary-S1: approved identical=true, decisions identical=true
- primary-S2: approved identical=true, decisions identical=true
- primary-S3: approved identical=true, decisions identical=true
- primary-S4: approved identical=true, decisions identical=true
- primary-S5: approved identical=true, decisions identical=true
- primary-S6: approved identical=true, decisions identical=true
- primary-S7: approved identical=true, decisions identical=true
- primary-S8: approved identical=true, decisions identical=true
- primary-S9: approved identical=true, decisions identical=true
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
