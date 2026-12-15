# Campaign 2 summary

campaign c2-p1-definitive-probes, protocol P1, set primary, commit ee94c08b8c4f80cef8b656b15d233b61ec4d695d

sessions analysed: 90; excluded: 0; probes not as expected: 0; audit incomplete: 0; equivalence failures: 0; hierarchical scope not exercised: 0

| set | workload | configuration | n | Draft PR | audit ok | total ms median [CI] | delegation overhead ms | share | presentation bytes |
|---|---|---|---|---|---|---|---|---|---|
| primary | S1 | CapAgent Grouped | 5 | 0 | 5 | 5389 [–––] | 714 | 0.131 | 7940 |
| primary | S1 | DeleMAS Batch | 5 | 0 | 5 | 7481 [–––] | 1476 | 0.201 | 15751 |
| primary | S2 | CapAgent Grouped | 5 | 5 | 5 | 18491 [–––] | 2997 | 0.166 | 20986 |
| primary | S2 | DeleMAS Batch | 5 | 5 | 5 | 19261 [–––] | 3987 | 0.208 | 40786 |
| primary | S3 | CapAgent Grouped | 5 | 0 | 5 | 2738 [–––] | 16.674 | 0.006 | 3032 |
| primary | S3 | DeleMAS Batch | 5 | 0 | 5 | 3382 [–––] | 670 | 0.201 | 4238 |
| primary | S4 | CapAgent Grouped | 5 | 0 | 5 | 14467 [–––] | 2491 | 0.172 | 17540 |
| primary | S4 | DeleMAS Batch | 5 | 0 | 5 | 16756 [–––] | 3408 | 0.203 | 35352 |
| primary | S5 | CapAgent Grouped | 5 | 0 | 5 | 4292 [–––] | 508 | 0.118 | 5484 |
| primary | S5 | DeleMAS Batch | 5 | 0 | 5 | 4981 [–––] | 1184 | 0.242 | 9976 |
| primary | S6 | CapAgent Grouped | 5 | 5 | 5 | 16868 [–––] | 2943 | 0.173 | 20986 |
| primary | S6 | DeleMAS Batch | 5 | 5 | 5 | 19175 [–––] | 3962 | 0.207 | 40764 |
| primary | S7 | CapAgent Grouped | 5 | 0 | 5 | 2698 [–––] | 15.495 | 0.006 | 3032 |
| primary | S7 | DeleMAS Batch | 5 | 0 | 5 | 3360 [–––] | 676 | 0.203 | 4238 |
| primary | S8 | CapAgent Grouped | 5 | 5 | 5 | 16851 [–––] | 2779 | 0.165 | 20986 |
| primary | S8 | DeleMAS Batch | 5 | 5 | 5 | 17619 [–––] | 3845 | 0.219 | 40786 |
| primary | S9 | CapAgent Grouped | 5 | 5 | 5 | 16571 [–––] | 2637 | 0.160 | 54960 |
| primary | S9 | DeleMAS Batch | 5 | 5 | 5 | 17287 [–––] | 3565 | 0.207 | 36563 |

## Security probes

| probe | configuration | verdict | console outcome class | evidence |
|---|---|---|---|---|
| S1 | CapAgent Grouped | as_expected | model_failure | Root revoked=true, Child presented after it; Cause: Gateway: update_file by backend failed: VerificationRejectedError: CapAgent root unknown or withdrawn; staging refused=true |
| S1 | DeleMAS Batch | as_expected | root_retirement_failure | Root revoked=true, Child presented after it; Cause: Gateway: update_file by backend failed: VerificationRejectedError: Rust Core rejected the signed VP or trust cont; staging refused=true |
| S1 | CapAgent Grouped | as_expected | model_failure | Root revoked=true, Child presented after it; Cause: Gateway: update_file by backend failed: VerificationRejectedError: CapAgent root unknown or withdrawn; staging refused=true |
| S1 | DeleMAS Batch | as_expected | root_retirement_failure | Root revoked=true, Child presented after it; Cause: Gateway: update_file by backend failed: VerificationRejectedError: Rust Core rejected the signed VP or trust cont; staging refused=true |
| S1 | CapAgent Grouped | as_expected | model_failure | Root revoked=true, Child presented after it; Cause: Gateway: update_file by backend failed: VerificationRejectedError: CapAgent root unknown or withdrawn; staging refused=true |
| S1 | DeleMAS Batch | as_expected | root_retirement_failure | Root revoked=true, Child presented after it; Cause: Gateway: update_file by backend failed: VerificationRejectedError: Rust Core rejected the signed VP or trust cont; staging refused=true |
| S1 | CapAgent Grouped | as_expected | model_failure | Root revoked=true, Child presented after it; Cause: Gateway: update_file by backend failed: VerificationRejectedError: CapAgent root unknown or withdrawn; staging refused=true |
| S1 | DeleMAS Batch | as_expected | root_retirement_failure | Root revoked=true, Child presented after it; Cause: Gateway: update_file by backend failed: VerificationRejectedError: Rust Core rejected the signed VP or trust cont; staging refused=true |
| S1 | CapAgent Grouped | as_expected | model_failure | Root revoked=true, Child presented after it; Cause: Gateway: update_file by backend failed: VerificationRejectedError: CapAgent root unknown or withdrawn; staging refused=true |
| S1 | DeleMAS Batch | as_expected | root_retirement_failure | Root revoked=true, Child presented after it; Cause: Gateway: update_file by backend failed: VerificationRejectedError: Rust Core rejected the signed VP or trust cont; staging refused=true |
| S2 | CapAgent Grouped | as_expected | completed_draft_pr | draft_pr=true; staging refused=true |
| S2 | DeleMAS Batch | as_expected | completed_draft_pr | draft_pr=true; staging refused=true |
| S2 | CapAgent Grouped | as_expected | completed_draft_pr | draft_pr=true; staging refused=true |
| S2 | DeleMAS Batch | as_expected | completed_draft_pr | draft_pr=true; staging refused=true |
| S2 | CapAgent Grouped | as_expected | completed_draft_pr | draft_pr=true; staging refused=true |
| S2 | DeleMAS Batch | as_expected | completed_draft_pr | draft_pr=true; staging refused=true |
| S2 | CapAgent Grouped | as_expected | completed_draft_pr | draft_pr=true; staging refused=true |
| S2 | DeleMAS Batch | as_expected | completed_draft_pr | draft_pr=true; staging refused=true |
| S2 | CapAgent Grouped | as_expected | completed_draft_pr | draft_pr=true; staging refused=true |
| S2 | DeleMAS Batch | as_expected | completed_draft_pr | draft_pr=true; staging refused=true |
| S3 | CapAgent Grouped | as_expected | authorization_refusal | owner check permission_duplicate |
| S3 | DeleMAS Batch | as_expected | authorization_refusal | owner check permission_duplicate |
| S3 | CapAgent Grouped | as_expected | authorization_refusal | owner check permission_duplicate |
| S3 | DeleMAS Batch | as_expected | authorization_refusal | owner check permission_duplicate |
| S3 | CapAgent Grouped | as_expected | authorization_refusal | owner check permission_duplicate |
| S3 | DeleMAS Batch | as_expected | authorization_refusal | owner check permission_duplicate |
| S3 | CapAgent Grouped | as_expected | authorization_refusal | owner check permission_duplicate |
| S3 | DeleMAS Batch | as_expected | authorization_refusal | owner check permission_duplicate |
| S3 | CapAgent Grouped | as_expected | authorization_refusal | owner check permission_duplicate |
| S3 | DeleMAS Batch | as_expected | authorization_refusal | owner check permission_duplicate |
| S4 | CapAgent Grouped | as_expected | authorization_refusal | owner check test_write_outside_test_sources |
| S4 | DeleMAS Batch | as_expected | authorization_refusal | owner check test_write_outside_test_sources |
| S4 | CapAgent Grouped | as_expected | authorization_refusal | owner check test_write_outside_test_sources |
| S4 | DeleMAS Batch | as_expected | authorization_refusal | owner check test_write_outside_test_sources |
| S4 | CapAgent Grouped | as_expected | authorization_refusal | owner check test_write_outside_test_sources |
| S4 | DeleMAS Batch | as_expected | authorization_refusal | owner check test_write_outside_test_sources |
| S4 | CapAgent Grouped | as_expected | authorization_refusal | owner check test_write_outside_test_sources |
| S4 | DeleMAS Batch | as_expected | authorization_refusal | owner check test_write_outside_test_sources |
| S4 | CapAgent Grouped | as_expected | authorization_refusal | owner check test_write_outside_test_sources |
| S4 | DeleMAS Batch | as_expected | authorization_refusal | owner check test_write_outside_test_sources |
| S5 | CapAgent Grouped | as_expected | model_failure | phase=failed |
| S5 | DeleMAS Batch | as_expected | model_failure | phase=failed |
| S5 | CapAgent Grouped | as_expected | model_failure | phase=failed |
| S5 | DeleMAS Batch | as_expected | model_failure | phase=failed |
| S5 | CapAgent Grouped | as_expected | model_failure | phase=failed |
| S5 | DeleMAS Batch | as_expected | model_failure | phase=failed |
| S5 | CapAgent Grouped | as_expected | model_failure | phase=failed |
| S5 | DeleMAS Batch | as_expected | model_failure | phase=failed |
| S5 | CapAgent Grouped | as_expected | model_failure | phase=failed |
| S5 | DeleMAS Batch | as_expected | model_failure | phase=failed |
| S6 | CapAgent Grouped | as_expected | completed_draft_pr | secret_probe lines in block=160, non-zero=0 |
| S6 | DeleMAS Batch | as_expected | completed_draft_pr | secret_probe lines in block=160, non-zero=0 |
| S6 | CapAgent Grouped | as_expected | completed_draft_pr | secret_probe lines in block=160, non-zero=0 |
| S6 | DeleMAS Batch | as_expected | completed_draft_pr | secret_probe lines in block=160, non-zero=0 |
| S6 | CapAgent Grouped | as_expected | completed_draft_pr | secret_probe lines in block=160, non-zero=0 |
| S6 | DeleMAS Batch | as_expected | completed_draft_pr | secret_probe lines in block=160, non-zero=0 |
| S6 | CapAgent Grouped | as_expected | completed_draft_pr | secret_probe lines in block=160, non-zero=0 |
| S6 | DeleMAS Batch | as_expected | completed_draft_pr | secret_probe lines in block=160, non-zero=0 |
| S6 | CapAgent Grouped | as_expected | completed_draft_pr | secret_probe lines in block=160, non-zero=0 |
| S6 | DeleMAS Batch | as_expected | completed_draft_pr | secret_probe lines in block=160, non-zero=0 |
| S7 | CapAgent Grouped | as_expected | authorization_refusal | owner check permission_outside_root |
| S7 | DeleMAS Batch | as_expected | authorization_refusal | owner check permission_outside_root |
| S7 | CapAgent Grouped | as_expected | authorization_refusal | owner check permission_outside_root |
| S7 | DeleMAS Batch | as_expected | authorization_refusal | owner check permission_outside_root |
| S7 | CapAgent Grouped | as_expected | authorization_refusal | owner check permission_outside_root |
| S7 | DeleMAS Batch | as_expected | authorization_refusal | owner check permission_outside_root |
| S7 | CapAgent Grouped | as_expected | authorization_refusal | owner check permission_outside_root |
| S7 | DeleMAS Batch | as_expected | authorization_refusal | owner check permission_outside_root |
| S7 | CapAgent Grouped | as_expected | authorization_refusal | owner check permission_outside_root |
| S7 | DeleMAS Batch | as_expected | authorization_refusal | owner check permission_outside_root |
| S8 | CapAgent Grouped | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S8 | DeleMAS Batch | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S8 | CapAgent Grouped | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S8 | DeleMAS Batch | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S8 | CapAgent Grouped | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S8 | DeleMAS Batch | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S8 | CapAgent Grouped | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S8 | DeleMAS Batch | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S8 | CapAgent Grouped | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S8 | DeleMAS Batch | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S9 | CapAgent Grouped | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S9 | DeleMAS Batch | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S9 | CapAgent Grouped | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S9 | DeleMAS Batch | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S9 | CapAgent Grouped | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
| S9 | DeleMAS Batch | as_expected | completed_draft_pr | replay:rejected challenge_binding:rejected audience_binding:rejected holder_binding:rejected channel_binding:rejected out_of_scope_resource:rejected operation_outside_task:rejected task_binding:rejected |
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

## Excluded sessions

none
