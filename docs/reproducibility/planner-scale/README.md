# Planner request and checkpoint size at repository scale

Deterministic offline measurement of the trusted read-only Planner before and
after the pre-pilot scalability refinement. No network and no model provider:
the real ADK Planner runs with a scripted model that reads one file and returns
a 40-permission proposal. The request ADK builds is measured in two shapes:

- **Gemini**: `contents`, system instruction and tool declarations as ADK hands
  them to the Gemini SDK;
- **Claude**: the Messages payload built by the real Claude adapter
  (`toClaudeRequest`).

Token figures are **offline estimates** (UTF-8 bytes / 4). They are not
provider-reported counts; real counts come from pilot sessions only.

Fixtures: N paths = files plus non-root directories (the console counts both),
about 15% directories, depth 2–4. "short" paths average 38 characters, "long"
paths 103 characters (deep package-style prefixes). They are technical
scalability fixtures, not the experimental repositories.

Reproduce (from `poc/packages/orchestrator-runtime`):

```bash
node --experimental-strip-types --disable-warning=ExperimentalWarning bench/planner-scale.ts after.json --reps 5
```

For the baseline, copy `src/trusted-adk-planner.ts` of `e252747d` next to the
current file and pass its relative path as the second argument.

| Fixture | First request before → after (bytes) | Tool declarations before → after | Estimated tokens before → after | Signed checkpoint (unchanged) |
|---|---|---|---|---|
| short 100 | 12,483 → 9,121 (−27%) | 4,475 → 1,113 | 3.1k → 2.3k | 10,289 |
| short 500 | 43,779 → 25,838 (−41%) | 19,054 → 1,113 | 10.9k → 6.5k | 26,424 |
| short 1,000 | 82,937 → 46,756 (−44%) | 37,295 → 1,114 | 20.7k → 11.7k | 46,384 |
| short 2,000 | 163,666 → 89,841 (−45%) | 74,939 → 1,114 | 40.9k → 22.5k | 87,469 |
| short 3,000 | 245,495 → 133,505 (−46%) | 113,104 → 1,114 | 61.4k → 33.4k | 129,133 |
| long 1,000 | 202,922 → 111,493 (−45%) | 92,543 → 1,114 | 50.7k → 27.9k | 113,721 |
| long 2,000 | 403,937 → 219,595 (−46%) | 185,456 → 1,114 | 101.0k → 54.9k | 219,823 |
| long 3,000 | 605,978 → 328,238 (−46%) | 278,854 → 1,114 | 151.5k → 82.1k | 326,466 (over 256 KiB: now refused before Planning) |

The Claude payload is within 100 bytes of the Gemini shape at every size
(3,000 short: 245,595 → 133,601 bytes; tools 113,085 → 1,091). The second
model turn grows by the same few hundred bytes before and after. Planner wall
time per scripted run is a few milliseconds to about 38 ms before and 22 ms
after at 3,000 long paths (one machine, 3–5 runs; indicative only).

`before.json` and `after.json` hold every figure, including the hypothetical
size of a directory-grouped file list (not implemented; see
`docs/SCALABILITY_LIMITS.md`).
