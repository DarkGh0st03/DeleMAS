# W3C VCDM alignment — validation records

Records of the validation of branch `feature/w3c-vcdm-alignment` against the
frozen baseline `2304d9238f735a9b7ea5e34d652b45025ad8573f`
(12/12/2026, Linux x86_64, 4 vCPU, 15 GiB RAM, Rust 1.97, Node 22).
Historical measurements of other checkpoints are not changed.

## 1. Cryptographic invariance

`tests/fixtures/w3c-alignment/baseline-2304d923-chain.json` is a real
Root → Child → Grandchild chain issued by the unmodified baseline code
(`tests/fixtures/w3c-alignment/w3c_baseline_capture.rs.txt`, run in a
worktree of `2304d923`), with the canonical inputs that code computed. Only
public material is stored. The Rust test
`src/delegation/verification/delegation_verifier/tests/w3c_alignment.rs`
re-expresses the same issued credentials in the aligned format and checks
that metadata elements, permission elements and their scalars, issuer
commitment messages, parent digests and issuer signatures are byte-identical,
and that the current verifier accepts the baseline-issued chain presented
with selective disclosure. Independently randomized issuances are never
compared.

## 2. Offline measurements (`multi_permission_benchmark`)

Same command on both checkpoints:
`cargo run --release --example multi_permission_benchmark -- --out <dir> --reps 30 --warmup 3 --neg-reps 3 --issuance-reps 30 --ks 1,2,5,10,15`
(128-permission credentials; configurations root, child, child_dirscope).
Raw CSVs: `bench-2304d923/`, `bench-feature/`; summary:
[`bench-comparison.txt`](bench-comparison.txt) (`tools/compare.py`).

- Presentation size: +510 B (Root, depth 0) and +546–547 B (Child, depth 1)
  per presentation, constant in k (fixed overhead of the nested credential:
  contexts, types, `validUntil`, `verifiableCredential`, base64url in the
  JWS).
- Credential size at issuance: +182 B (Root), +209 B (Child) on 21.3/42.4 kB.
- Verification time per presentation: −0.1% to +5.8% (median of medians
  about +1%), within run-to-run variation on this host; presentation
  generation unchanged. Accumulated elements: 129 on both.
- 306 negative cases per checkpoint: identical outcomes (all rejected,
  controls accepted).

## 3. Real-stack scripted sessions

Images built from each checkpoint with `deploy/Dockerfile`; same
installation volumes (repository, saved policy, keys) for both; free
scripted models (no AI). Repository `delemas-demo-iam-console` (commit
`44b865f`) imported with `tools/operator-import.sh` because the containers
of this host have no GitHub egress (same Gitea effects as the console
import: private repository, protected default branch, Gateway write and
Runner read collaborators). Test profile set through the console to one
offline phase (the Runner's test containers have no network for `npm ci`).
Sessions driven through the console API with `tools/e2e-driver.mjs`.

| Scenario | Baseline | Feature | Gateway decision sequence |
|---|---|---|---|
| Account Suspension | completed, Draft PR | completed, Draft PR | identical (28) |
| User Search | completed, Draft PR | completed, Draft PR | identical (39) |
| STOP during execution | stopped | stopped | identical (1) |
| Child revocation probe during a write-set (`DELEMAS_SCRIPTED_REVOCATION_PROBE=revoke`) | failed at the strict second verification, no publication | same, same message | identical (12) |

Every allowed decision of the feature runs carries a verified attribution
(80/80). Details: [`e2e-comparison.json`](e2e-comparison.json) (session
identifiers, batch identifiers and digests normalized). Two diagnostic
feature runs are also recorded: an OPA denial of `update_file` on the
protected `.github/test-profile.json` (verified attribution, policy
decision), and a Runner FAIL in `dependency_install` caused by the missing
network (before the offline profile was set).

Scripted sessions do not implement the requirement and say nothing about
real-model behaviour.
