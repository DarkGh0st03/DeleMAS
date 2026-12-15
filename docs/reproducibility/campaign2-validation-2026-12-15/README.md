# Campaign 2 harness validation (15/12/2026)

Validation of `deploy/experiment/campaign2/` (protocol P1, scripted models, no
cost), not a measurement campaign: one session per mechanism and workload
(`REPS=1`, `WARMUP=0`, `RUN_CLASS=validation`), primary set only.

- Commit `3a787a67599e79be8a365a28c15728b6c7e62eae` (harness), app image
  `sha256:4e42816f41118d672a2821aaaa3ddb8aed5ffa347d139e37251378bb33b0befd`
  (built from `94a3466`; the harness changes are host-side only).
- Stack: `reference.env` + `DELEMAS_MEMBERSHIP_VERIFICATION=randomized-batch`,
  `DELEMAS_CAPAGENT_REQUESTS=grouped`; `check-config.sh` ok in every block
  (`blocks/*/check-config.txt`, `blocks/*/container.env`).
- 20 sessions (W1-W4, S1-S6 x DeleMAS Batch, CapAgent Grouped), 0 excluded by
  the configuration check; every bundle exported with log ingestion and 0
  ambiguous or unattributed lines (`blocks/*/export-report.txt`).
- Performance workloads W1-W4: all completed with a Draft PR in both
  configurations.
- Security probes: 12/12 as expected on evidence (`c2-probes.csv`):
  revocation rejected the write-set at the strict re-verification in both
  mechanisms and agents could not reach the staging ref; duplicate and
  out-of-role choices were denied by the owner and ended the session; the
  write-set no-change probe stopped the session; secret probe 32 model
  requests, 0 markers.
- Observation: the console's outcome class of S1 differs by mechanism
  (`root_retirement_failure` for DeleMAS, because the post-stop retirement
  revokes a Root the probe already revoked; `model_failure` for CapAgent,
  whose retirement is idempotent). The probe verdict therefore uses the
  evidence, not the outcome class.
- Harness defects found and fixed during validation: run class `measurement`
  is not a console run class (now `final`/`validation`/`warm-up`); expected
  outcomes of S3/S4 corrected to `negative`.

Raw data (session records, bundles, logs) are kept outside the repository
(`campaign2-validation-2026-12-15.tar.xz`, SHA-256
`7bea515faf37a8d7d03fa50a59afe4d108a21fa1834700dc2f912f10503da1a4`). The
gitleaks findings on the raw bundles are the SHA-256 integrity digests of the
`credential_operations` section (false positives).
