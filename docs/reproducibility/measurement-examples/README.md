# Measurement examples: SYNTHETIC VALIDATION DATA

**Everything in this folder is synthetic validation data. It is not an
experimental result and must not be cited as one.** The sessions are scripted:
no model was called, token counts are fabricated by the scripted stand-ins, and
no cost is billable. Each session ran once on a shared development container,
so the durations say nothing about either mechanism. The folder only shows what
the export and aggregation tools produce ([`../../MEASUREMENT.md`](../../MEASUREMENT.md)).

Source: the Phase 5 scripted validation battery on an isolated local
installation (image built from `ac45c7c1`), repository fixtures
`campus-library`, `campus-library-repair` and `campus-library-fail`, the same
genre-filter requirement, labels `campaign_id=p5-validation`,
`run_class=validation`. The FAIL scenario is labelled
`expected_outcome=negative`. Exported with
`deploy/analysis/experiment-export.mjs` (container logs included) and
aggregated with `deploy/analysis/aggregate.mjs`.

| Path | Content |
|---|---|
| `session-labels.csv` | battery label → session id, mechanism, scenario, instrumentation, model path |
| `sessions/` | four complete bundles (`delemas-session-export/v1`): S1 DeleMAS and CapAgent (no model stack), FAIL CapAgent, S1 DeleMAS through the Claude adapter |
| `tables/` | the CSV tables of all 14 sessions and the export report |
| `aggregate/` | `sessions.csv`, `summary.csv` (per group and metric: count, missing, mean, median, SD, min, max), `pairing.csv`, `report.json` with warnings |
| `benchmarks/normalized.csv` | Level 0–2 microbenchmark rows (DeleMAS release benchmark with 10 repetitions; CapAgent Level 1 benchmark with 30 repetitions) normalized to one long table; one machine, one run |

Two timing-off sessions are marked `measurement_complete=false` on purpose:
fine-grained timing was not enabled for them.
