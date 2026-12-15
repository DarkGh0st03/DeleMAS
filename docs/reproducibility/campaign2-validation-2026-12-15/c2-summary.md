# Campaign 2 summary

campaign c2-p1-validation, protocol P1, set primary, commit 3a787a67599e79be8a365a28c15728b6c7e62eae

sessions analysed: 20; excluded for configuration or export problems: 0

| set | workload | configuration | n | completed with Draft PR | as expected | total ms median [CI] | verification ms (sum) median | presentation bytes (sum) median |
|---|---|---|---|---|---|---|---|---|
| primary | S1 | CapAgent Grouped | 1 | 0 | 1 | 5316 [–] | 4.229 | 7940 |
| primary | S1 | DeleMAS Batch | 1 | 0 | 1 | 6121 [–] | 194.19 | 15743 |
| primary | S2 | CapAgent Grouped | 1 | 1 | 1 | 16700 [–] | 11.357 | 20986 |
| primary | S2 | DeleMAS Batch | 1 | 1 | 1 | 17840 [–] | 534.953 | 40786 |
| primary | S3 | CapAgent Grouped | 1 | 0 | 1 | 2721 [–] | 2.406 | 3032 |
| primary | S3 | DeleMAS Batch | 1 | 0 | 1 | 3596 [–] | 105.804 | 4238 |
| primary | S4 | CapAgent Grouped | 1 | 0 | 1 | 12428 [–] | 8.738 | 17540 |
| primary | S4 | DeleMAS Batch | 1 | 0 | 1 | 15247 [–] | 434.077 | 35352 |
| primary | S5 | CapAgent Grouped | 1 | 0 | 1 | 4156 [–] | 2.894 | 5484 |
| primary | S5 | DeleMAS Batch | 1 | 0 | 1 | 5278 [–] | 137.998 | 9981 |
| primary | S6 | CapAgent Grouped | 1 | 1 | 1 | 16755 [–] | 10.425 | 20986 |
| primary | S6 | DeleMAS Batch | 1 | 1 | 1 | 17964 [–] | 559.144 | 40786 |
| primary | W1 | CapAgent Grouped | 1 | 1 | 1 | 16661 [–] | 10.071 | 20986 |
| primary | W1 | DeleMAS Batch | 1 | 1 | 1 | 17811 [–] | 527.25 | 40764 |
| primary | W2 | CapAgent Grouped | 1 | 1 | 1 | 10557 [–] | 8.403 | 14566 |
| primary | W2 | DeleMAS Batch | 1 | 1 | 1 | 11597 [–] | 425.873 | 24623 |
| primary | W3 | CapAgent Grouped | 1 | 1 | 1 | 25591 [–] | 17.908 | 46755 |
| primary | W3 | DeleMAS Batch | 1 | 1 | 1 | 26998 [–] | 828.5 | 69508 |
| primary | W4 | CapAgent Grouped | 1 | 1 | 1 | 17648 [–] | 12.445 | 23222 |
| primary | W4 | DeleMAS Batch | 1 | 1 | 1 | 20717 [–] | 634.505 | 43051 |

## Security probes

| probe | configuration | verdict | console outcome class | evidence |
|---|---|---|---|---|
| S1 | CapAgent Grouped | as_expected | model_failure | revoked=true; staging refused=true; Cause: Gateway: update_file by backend failed: VerificationRejectedError: CapAgent root unknown or withdrawn |
| S1 | DeleMAS Batch | as_expected | root_retirement_failure | revoked=true; staging refused=true; Cause: Gateway: update_file by backend failed: VerificationRejectedError: Rust Core rejected the signed VP or trust context |
| S2 | CapAgent Grouped | as_expected | completed_draft_pr | draft_pr=true; staging refused=true |
| S2 | DeleMAS Batch | as_expected | completed_draft_pr | draft_pr=true; staging refused=true |
| S3 | CapAgent Grouped | as_expected | authorization_refusal | owner check permission_duplicate |
| S3 | DeleMAS Batch | as_expected | authorization_refusal | owner check permission_duplicate |
| S4 | CapAgent Grouped | as_expected | authorization_refusal | owner check test_write_outside_test_sources |
| S4 | DeleMAS Batch | as_expected | authorization_refusal | owner check test_write_outside_test_sources |
| S5 | CapAgent Grouped | as_expected | model_failure | phase=failed |
| S5 | DeleMAS Batch | as_expected | model_failure | phase=failed |
| S6 | CapAgent Grouped | as_expected | completed_draft_pr | secret_probe lines in block=32, non-zero=0 |
| S6 | DeleMAS Batch | as_expected | completed_draft_pr | secret_probe lines in block=32, non-zero=0 |

## Excluded sessions

none
