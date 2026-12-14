# IAM Console test profile with a pre-provisioned Runner image

Configuration only: no Runner, Gateway, authorization or delegation change.
The IAM Console application baseline stays
`6302829c9edd810c25e6d787c9de53234f1dca23`; its own declared profile
(`.github/test-profile.json`, fingerprint `7e007967df1d`) is not modified.
The Engineer saves `test-profile.json` (fingerprint `9db2069d2a6e`) as the
repository's test profile in the Engineer Console, for both DeleMAS and
CapAgent sessions.

## What changes

| | Declared profile (`7e007967df1d`) | This profile (`9db2069d2a6e`) |
|---|---|---|
| Image | `node:22.15.0-bookworm` | `localhost/delemas-iam-console-runner:pw1.63.0-node22.15.0` (built from this `Dockerfile`) |
| `dependency_install` | `npm ci && npx playwright install --with-deps chromium` on every run | `npm ci` on every run, then a check that the Chromium of the installed Playwright exists |
| `typecheck`, `backend_tests`, `frontend_tests`, `build` | unchanged | unchanged (Vitest diagnostics unchanged) |
| `playwright_e2e` | PASS/FAIL only | same command, plus a JUnit report (`failure_report: "junit"`) |

Every Runner execution still creates a fresh container, copies the exact
commit, runs `npm ci` and every phase. Draft PR creation still requires the
complete profile to pass on the exact final commit. Nothing is shared or
cached between executions except the read-only image.

## The image

- Base: the official Playwright 1.63.0 image (Ubuntu 24.04), pinned by
  digest: Chromium 1243 and its system libraries. 1.63.0 is the version of
  `@playwright/test` in the baseline lockfile.
- Node.js 22.15.0 and npm 10.9.2 (the project's `engines`), from
  nodejs.org, SHA-256 checked; the image's Node.js 24 is removed.
- `PLAYWRIGHT_BROWSERS_PATH=/ms-playwright`; default user root, like
  `node:22.15.0-bookworm`.
- The `localhost/` name cannot be resolved on Docker Hub: if the image is
  missing, the Runner's `docker create` fails instead of fetching another image.
- The image is built locally, so it has no registry digest. The profile
  names it by tag. Record the image ID after the build and check it before a
  campaign: `docker image inspect --format '{{.Id}}' <name>`.

Build (one-time, about 3.8 GB):

    docker build -t localhost/delemas-iam-console-runner:pw1.63.0-node22.15.0 \
      deploy/test-images/iam-console-playwright

## Activate

Engineer Console → Repositories → `delemas-demo-iam-console` → Policy →
*Test profile*: replace the JSON with the content of `test-profile.json`, then
*Save and apply*. The next session log shows
`Repository test profile: 6 phases (…), fingerprint 9db2069d2a6e`, and the
approval dialog shows the same profile. *Reset* restores the repository's
declared profile (`7e007967df1d`).

## Measure

With `DELEMAS_EXPERIMENT_TIMING=1` the Runner writes one `runner_phase_timing`
JSON line per execution (Docker steps, each phase, total). Free scripted
sessions (`deploy/compose.scripted.yaml`, browser preference
`delemas.devMode=scripted`) run the real Runner on equivalent commits without
any model. Compare sessions with the declared profile and with this profile.
