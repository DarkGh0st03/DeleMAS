# CapAgent request granularity: per-permission and grouped requests

Branch `experiment/capagent-comparison` only. An **integration choice of the
adapter**, not a CapAgent mechanism: the library, Alg. 2 (request) and Alg. 3
(verification) are the same in both configurations.

## 1. Facts from the paper and the artifact (pinned `b335d83`)

* A request carries the capability's description chain (Alg. 2: `L_v =
  L_n || D_n`); the parameters are **not** in the request: they are bound by
  `params_hash` (`core/capability.c:1157`) and supplied to the verifier
  separately (`:487-491`).
* Whitelist (Tab. 1, `p subset of a`): the parameter value is a
  comma-separated list and every element must be in the `;`-separated
  whitelist (`check_whitelist_restrict`, `:200-224`).
* Prefix: one `memcmp` on the whole parameter value (`:443-447`); a composite
  value is checked on its first element only.
* Parameters without a value are dropped by the parser (`core/params.c`), and
  a parameter that is absent is not checked (`:420-423`).
* The authors' MCP adapter sends one credential per tool call; no upstream
  component batches resources. Batching is therefore supported by the
  artifact's semantics but not shown by the authors.

The binding tests (`services/capagent-node/test/binding.test.mjs`, "artifact
semantics used by the grouped-request variant") execute each of these facts
against the original library.

## 2. Configurations

`DELEMAS_CAPAGENT_REQUESTS` (trusted owner configuration, read at start;
invalid values disable the CapAgent option; recorded in the session record
`delegation_mechanism_variant` and the manifest `mechanism.variant`):

| Value | Presentation |
|---|---|
| `per-permission` (Compose default; campaign sensitivity) | version 1: `requests[i]` is the request for required permission `i` |
| `grouped` (proposed campaign reference) | version 2: `requests: [{covers: [indices], request}]` |

The verifier accepts only the format of its configuration (no fallback).

## 3. When a grouped request is equivalent

A request covers 2-128 required permissions only if all of them

1. have the same operation (`op` is a lock with one value);
2. are exact resources covered by the **same** capability of the presenter's
   credential; and
3. that capability's chain is **exact-only** (Root: an exact group; Child:
   an exact group derived from an exact parent group).

Its parameters are `op`, `rid = u1,...,um` (canonical resource URIs in the
order of `covers`; 96-bit tokens before the adaptation of 21/12/2026,
[`CAPAGENT_RESOURCE_SIZE_ADAPTATION.md`](CAPAGENT_RESOURCE_SIZE_ADAPTATION.md)),
`res = -`, the four identification parameters and `aud`/`chal`. Every other
permission keeps the per-permission request and parameters.

**Equivalence.** On an exact-only chain the library evaluates, for the
grouped request, exactly the checks it evaluates for each per-permission
request with the same chain: chain validity and shrink, HKDF from C0, request
expiry and leaf expiry (correction), `op` lock, identification locks, the
parameter hash (audience, challenge) and, for each resource, membership in
the narrowest `rid` whitelist. There is no `res` restriction on such a chain, so
`res` is not evaluated in either form. Hence the grouped request is accepted
if and only if every per-permission request would be.

**Fail-closed on prefix chains.** `res = -` is not a scope form and is never
a prefix of one (prefix grants are `gitea://.../` values), so any grouped
request on a chain with a prefix restriction is rejected by the library. This
matters because the library does not relate a `rid` element to a prefix: a
dishonest delegator could add, under a directory grant, an exact resource
outside the directory; per-permission requests are then rejected through
`res`, and grouped requests through the sentinel (test "an out-of-scope
token under a prefix grant is refused in both granularities"; the forged
element is now a URI).

**Structure.** `covers` must partition the required permissions (every index
once, ascending inside a request, 1-128 per request); the parameter hash binds
the resource list, so a request presented for other permissions or in another
order fails. Replay protection (one uid per request), request expiry,
admission records, revalidation, OPA, audit and receipts are unchanged.

Tests: `poc/apps/gateway/test/capagent-request-granularity.test.ts`
(equivalence of the verified result on deterministic subsets; prefix chains;
out-of-scope tokens; malformed `covers`; parameter-hash binding; audience,
challenge and holder; replay and single revalidation; no fallback between
formats; withdrawn Root; mixed operations).

## 4. Effect

Fewer requests and therefore fewer copies of the chain and fewer
`cap_verify` calls when several exact permissions share a capability; no
effect when each permission lies on a different capability or under a prefix
grant (then the `covers` fields add a few bytes). Measured in the offline
campaign (E2, E7, E9) for both configurations, before the resource-size
adaptation; since 21/12/2026 all exact permissions of one operation share one
capability, so one grouped request covers them (up to 128).

## 5. Status

Implemented and validated offline. It is not the Compose default
(`per-permission`, the original adapter behaviour), but it is the proposed
**primary CapAgent reference** of the comparison campaign
(`deploy/experiment/reference.env`, 14/12/2026): it is the most efficient
validated configuration, and `per-permission` is reported as the sensitivity
configuration. The final choice remains a supervisor decision; both are
reported either way.
