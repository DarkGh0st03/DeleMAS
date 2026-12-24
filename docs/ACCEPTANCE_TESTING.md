# DeleMAS acceptance testing

A practical guide for testing DeleMAS on your own computer: install it from a
clean checkout, run free scripted sessions, inspect what the framework
decided and recorded, and report problems precisely. Real-model (Gemini)
sessions are optional and paid; run them only when you decide to.

## 0. Record your environment

Write these down before you start; include them in every problem report.

```bash
git rev-parse HEAD
docker version --format '{{.Server.Version}}'
docker compose version
```

Plus: operating system and version, CPU architecture, RAM, free disk space.

## 1. Prerequisites

| Need | Check |
|---|---|
| Docker with Compose v2 | `docker compose version` |
| Git | `git --version` |
| Free local ports 3000, 8181, 8545, 8700 (and 8801+, 8901+ for staged apps) | no other Gitea, OPA or app on them |
| About 10 GB of free disk space and 15–30 minutes for the first build | |
| A GitHub account with a fork of a demo repository (section 4) | public forks need no token |
| Optional: a Gemini API key (paid) | only for section 9 |

On Windows use Docker Desktop with the WSL 2 backend and run the commands in
a WSL terminal.

## 2. Install from a clean checkout

```bash
git clone https://github.com/DarkGh0st03/DeleMAS.git
cd DeleMAS
cp .env.example .env
```

Edit `.env`: set `ENGINEER_PASSWORD` (at least 8 characters) and
`GITHUB_OWNER` (your GitHub user name). Leave `GEMINI_API_KEY` empty for the
free tests.

Start with free scripted sessions enabled:

```bash
docker compose -f compose.yaml -f deploy/compose.scripted.yaml up -d --build
```

Use the same two `-f` options in every later `docker compose` command of this
guide. Abbreviation used below: `DC="docker compose -f compose.yaml -f deploy/compose.scripted.yaml"`.

If the build fails with certificate errors, your network inspects TLS: see
"Behind a TLS-intercepting proxy" in the [README](../README.md#2-start).

## 3. Check that everything is ready

```bash
$DC ps -a
```

Expected: `setup`, `gitea-users`, `gitea-bootstrap`, `trust-bootstrap` are
`Exited (0)`; `gitea`, `opa`, `anvil` are `healthy`; `app`, `runner`,
`staging` are `Up`. Then open **http://127.0.0.1:8700**, sign in with
`engineer` (or your `ENGINEER_USERNAME`) and your password, and open the gear
icon: every check must be green, including "Engineer Rust core (on-chain
identity)" and "Gateway verifier".

## 4. Import a repository and configure it

1. Fork one demo repository into your GitHub account, for example
   [delemas-demo-campus-library](https://github.com/DarkGh0st03/delemas-demo-campus-library).
2. In the console: **Import from GitHub**, choose the fork. If the list
   reports "GitHub is unreachable from the container", the containers cannot
   reach GitHub (for example behind a TLS-intercepting proxy, whose CA the
   build uses but the running containers do not): use another network.
3. **Configure policy**: keep the proposed test profile (or the repository's
   own `.github/test-profile.json`) and save. Expected: "Policy saved and
   enforced by OPA."

## 5. Free scripted session (required)

1. Select the repository, write a requirement, for example *"Add a genre
   filter to the book list: users can filter books by genre in the API and in
   the UI, with tests."*, choose **Simulated (no AI)** and **Start Planning**.
2. Planning: the console issues a read-only preliminary Root; the scripted
   Planner reads repository files through the Gateway and proposes
   permissions (operation + file).
3. **Approve these permissions?**: inspect the list; you may remove
   permissions, never add them. Enter your password and **Approve and sign**.
4. Execution: follow "Session progress" and "Session activity" (Tasks
   assigned to the specialists, Gateway decisions, the test run).
5. Expected outcome: the session ends **completed**, every modified file
   received a marker comment `[delegation <session-id>] Modifica SIMULATA: …`
   (JSON and CSV files only a trailing newline), the project tests pass, and
   a Draft PR exists (Gitea shows its title as `WIP: [SIMULATED] …`). The
   requirement itself is not implemented:
   scripted agents only exercise the authorization path.

## 6. Inspect decisions and records

**In the console.** The **Gateway decisions** table lists every decision:
agent, tool, resource, allow or deny, reason, verification and OPA times,
and the verified attribution (presenter DID, credential, issuer, Root) with
the execution outcome. Rows with tool `read_files` are composite Planning
reads (one request for several files).

**Durable records** (inside the `app` container; replace `<session-id>` with
the id shown in the console URL):

```bash
$DC exec app ls /state/sessions/<session-id>
$DC exec app tail -n 3 /state/sessions/<session-id>/execution/audit/gateway-audit.jsonl
$DC exec app tail -n 3 /state/sessions/<session-id>/planning-audit/gateway-audit.jsonl
```

Each line is one record with `seq`, `event` (`authorization_prepared`,
`authorization_granted` before every provider call,
`authorization_executed` with `execution_outcome`, `authorization_rejected`
for refused attempts), the verified identities and the resource. The records
never contain presentations, challenges or file content.

**Gitea.** Open **http://127.0.0.1:3000**. The repositories are private; the
local administrator account is generated at first start:

```bash
$DC exec app sh -c 'grep -E "^GITEA_ADMIN_(USER|PASSWORD)=" /config/local.env'
```

Keep these credentials on your computer. In the repository: the work branch
`feature/<session-id>`, its commits (one per Task; write-sets as one commit)
and the Draft PR. Merging remains your decision.

**Runner.** `$DC logs runner` shows the test runs (phases, exit codes); the
Gateway decision of `run_tests` records the tested commit and PASS or FAIL.

## 7. Expected failures and STOP (required)

| Check | How | Expected |
|---|---|---|
| STOP | Start another scripted session, approve, then press **Stop and revoke** while it executes | Session **stopped**, activity "Session closed: operational Root revoked, agents stopped"; no Draft PR |
| Tests fail | In **Configure policy**, set the command of the `tests` phase to `exit 1`, save, run a scripted session | Each Runner run reports FAIL, the session ends **failed** ("Execution stopped: the tests did not complete successfully, so the Draft PR was not created and the Root has been revoked"); restore `npm test` afterwards |
| Reject | At **Approve these permissions?** press **Reject the proposal** | Session **stopped**, activity "Proposal rejected: preliminary Root revoked, no operational Root issued"; nothing is executed |

## 8. Restart, shutdown, cleanup

| Action | Command | Expected |
|---|---|---|
| Restart | `$DC down` then `$DC up -d` | Same repositories, sessions and records; identities are registered again on the fresh local chain |
| Deleted repository stays deleted | Delete a repository from the console (also the one imported through `INITIAL_REPOSITORY_URL`), then `$DC down` and `$DC up -d` | It does not reappear; `$DC logs gitea-bootstrap` shows "Initial repository: handled once at installation (...)" or "existing installation, recorded without importing" |
| Stop | `$DC down` | Containers removed, data kept |
| Update to a new version | `git pull --ff-only`, then `$DC up -d --build` | Images rebuilt; repositories, sessions, records and keys kept (never add `-v`) |
| Reset everything | `$DC down -v` | All data deleted (repositories, keys, sessions): only when you want to start over |

Always restart the whole stack (the local chain starts empty at every
start). After a restart the console answers within a couple of minutes; the
Engineer core and the Gateway verifier turn green once the identities are
registered again, and new sessions wait for that. Open an earlier session:
its decisions and records must still be there.

## 9. Optional advanced scenarios

| Scenario | How |
|---|---|
| Real-model session (paid) | Set `GEMINI_API_KEY` (or, on the comparison branch, `ANTHROPIC_API_KEY`) in `.env`, `$DC up -d`, choose the model in the composer. Check the provider's spending limit first |
| Single reads instead of read batches | `DELEMAS_BATCH_READS=0` in `.env`, `$DC up -d` |
| Single writes instead of write-sets | `DELEMAS_BATCH_WRITES=0` |
| Persistent DID resolver, session MCP workers, fast receipt polling | `DELEMAS_DID_RESOLVER=persistent`, `DELEMAS_MCP_LIFECYCLE=session`, `DELEMAS_EVM_RECEIPT_POLL_MS=250` |
| Composite Planning reads with scripted models | `DELEMAS_SCRIPTED_PLANNER_READS=composite` (then a `read_files` row appears in the decisions) |
| Child revocation during a write-set | `DELEMAS_SCRIPTED_REVOCATION_PROBE=revoke`: the write-set is refused at the strict second verification and the session fails |
| A file that needs no change, scripted | `DELEMAS_SCRIPTED_NO_CHANGE_PROBE=single_file`: one file gets its own single-file Task, its specialist reports that no change is needed, the session continues to a Draft PR. `write_set`: the same report inside a write-set leaves that Task incomplete, with no commit; the session goes on and still needs a new passing Test before the Draft PR |
| Staged app and PR preview | After a merge in Gitea, **Open app**; for a Draft PR, the preview link in the session |

Change one option at a time and restart the stack after each change. Invalid
values of the performance options refuse to start (by design).

## 10. Checklist

Required:

- [ ] Clean clone builds and starts; every preparation service `Exited (0)`
- [ ] Console sign-in works; every component green
- [ ] Demo repository imported; policy saved and enforced by OPA
- [ ] Scripted session completed with a `[SIMULATED]` Draft PR
- [ ] Decisions table shows allow decisions with presenter, credential, issuer and Root
- [ ] Planning and execution audit files exist and contain no secrets or content
- [ ] Gitea shows the work branch, its commits and the Draft PR
- [ ] STOP revokes the Root and ends the session
- [ ] A failing test profile ends the session as failed, without a Draft PR
- [ ] Reject revokes the preliminary Root
- [ ] Restart keeps repositories, sessions and records
- [ ] A repository deleted from the console is not recreated at restart

Optional: each row of section 9.

## 11. Reporting a problem

Include: the environment of section 0, the exact step, what you expected and
what happened, the session id and the console messages. Useful diagnostics
that contain no secrets:

```bash
$DC ps -a
$DC logs --tail 200 app > app.log
$DC logs --tail 200 runner > runner.log
```

For real-model sessions, also keep the agents' structured events (tool
outcomes, local write refusals, Task outcomes; no file content, no keys).
Container logs are lost when the containers are recreated, so save them
before any `down`/`up`:

```bash
$DC logs app | grep -E '"event":"(adk_tool_timing|adk_task_outcome|adk_role_timing|adk_role_not_started|a2a_timing)"' > agent-events.log
```

A read-only summary of every session kept in the state volume (outcome,
repository revision, requirement, models, Tasks, published write-sets,
`write_files` calls, update Tasks that ended without a write, test results,
Draft PR) is printed by `deploy/diagnostics/session-history.mjs`. It reads
only the `session.json` files, from a read-only mount, and prints no keys,
approvals or file contents:

```bash
docker run --rm --entrypoint node -v delemas-state:/state:ro \
  -v "$PWD/deploy/diagnostics:/diag:ro" delemas-app:local /diag/session-history.mjs /state > session-history.txt
```

Add `--csv` for a table. The volume of a deployment created before the
rename is `delegation-state` (`docker volume ls`). Update Tasks that ended
without a write are inferred, not recorded: a single-file Task whose
specialist verified that no change was needed looks the same as an
incomplete one, so read them together with the session outcome.

Before sharing any file, check that it does not contain your `.env` values,
the Gitea administrator credentials, API keys or tokens. Do not share the
contents of `/config` or `.env`.
