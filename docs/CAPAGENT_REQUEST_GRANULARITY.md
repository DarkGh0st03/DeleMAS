# CapAgent request granularity: grouped and per-permission requests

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

| Value | Presentation | Use |
|---|---|---|
| `grouped` (reference configuration and default since 22/12/2026) | version 2: `requests: [{covers: [indices], request}]`, one request per capability used | all sessions and campaigns |
| `per-permission` | version 1: `requests[i]` is the request for required permission `i` | differential tests and reproduction of earlier measurements |

The verifier accepts only the format of its configuration (no fallback).

## 3. Grouped requests

One request covers 2-128 required permissions when they

1. have the same operation (`op` is a lock with one value); and
2. are covered by the **same** capability of the presenter's credential,
   whatever its kind: a list of exact resources, a directory, or an exact
   list derived from a directory.

Permissions of different capabilities, hence also of different operations,
stay in separate requests. `covers` must partition the required permissions:
every index once, ascending inside a request.

| Parameter | Value |
|---|---|
| `op` | the operation |
| `rid` | the canonical resource URIs `u1,...,um`, in the order of `covers` |
| `res` | the **common directory** of `u1,...,um` (§3.1) |
| `rcid`, `rsub`, `ccid`, `csub` | credential ids and holder names |
| `aud`, `chal` | audience and challenge |

A request for one permission keeps the per-permission parameters (`res` is
the scope form of the resource itself).

The Gateway verifier rebuilds this text from the permissions of the prepared
operation and computes the common directory itself. The presentation contains
neither the resources nor the directory, so the presenter cannot choose
them: a request built over another directory, another list or another order
has another parameter hash and is refused.

### 3.1 Common directory

CapAgent compares one prefix with one parameter value (§1). This rule is
kept as it is. **Grouping under a prefix restriction is an adaptation
developed for this platform**; the authors do not describe it. It supplies
the original rule with the one value on which it decides for all the
resources of the group.

Let `s(x)` be the scope form of a resource (`encoding.mjs` `scopeForm`): the
branch base `gitea://host/owner/repo/branches/branch/~/` followed by the
path, with a final `/` for a directory. Let `dir(x)` be the path segments of
the directory itself, or of the directory that contains the file. For a set
`X` with the same base, `commonScope(X)` is

    d(X) = base + (longest common leading segments of dir(x), x in X), each followed by "/"

If a resource has no hierarchical form (another kind of URI, an empty, `.`
or `..` segment, a percent-encoded path segment, a query), or the bases
differ (host, owner, repository or branch), the value is `-`. No prefix
restriction matches `-`. The value is never empty, because the library drops
an empty parameter and does not check an absent one.

**Equivalence.** Every prefix restriction issued by the adapter is the scope
form of a directory, so it ends with `/`. For such a prefix `P` and a set `X`
with a common base,

    P is a prefix of d(X)   if and only if   P is a prefix of s(x) for every x in X.

- (=>) `d(X)` is a prefix of `base + dir(x)/`, which is a prefix of `s(x)`,
  for every `x`.
- (<=) If `P` is a prefix of `s(x)` and ends with `/`, then `P` is `base`
  followed by whole segments (or a shorter prefix that ends inside `base`,
  which is also a prefix of `d(X)`). These segments are leading segments of
  `dir(x)`: a file name is not followed by `/`, so it cannot be one of them.
  They are common to all `x`, hence leading segments of `d(X)`.

If one resource has no hierarchical form or the bases differ, no `P` with a
complete base is a prefix of every `s(x)`, and `-` is refused as well.

The other restrictions of the chain are evaluated on the group as on the
single requests: chain validity, attenuation, HKDF from C0, expiry and the
two conformance checks do not depend on the resources; `op`, the
identification locks, `aud` and `chal` have the same values; every element of
`rid` must be in every `rid` whitelist of the chain. A grouped request is
therefore accepted if and only if every single request would be.

**Assumptions.**

1. The resources are the canonical URIs of the prepared operation. The
   Gateway produces them; the presenter does not.
2. Every prefix restriction of an honest chain is a scope form of a
   directory (`groupPermissions`). For a dishonest delegator's prefix that
   ends inside a segment only (=>) holds: the group can be refused where
   single requests would be accepted, never the opposite.
3. The decision depends on the correctness of `scopeForm` and `commonScope`,
   which are adapter code, not library code. A shorter directory than the
   correct one causes only refusals; a longer one could accept a resource
   outside the prefix. For this reason the function works on whole path
   segments, and it is tested against an independent containment oracle.

The common directory is used for the prefix predicate only. It is not a
grant, and it does not replace the resources: an accepted request
authorizes the exact files listed in `rid`, which the parameter hash binds
with their order, operation, audience and challenge.

The library does not relate a `rid` element to a prefix. A dishonest
delegator could list, under a directory grant, a file outside the directory;
the common directory of a group that contains that file is then outside the
granted directory, and the request is refused, as the single request is.

Replay protection (one uid per request), request expiry, admission records,
revalidation, OPA, audit and receipts are unchanged.

## 4. Validation

- `poc/apps/gateway/test/capagent-common-directory.test.ts`: the function;
  the decision on directory, inherited, exact-under-directory and mixed
  chains; the binding of files, order, operation, audience, challenge and
  holder under one unchanged common directory; a directory chosen by the
  presenter; replay, revalidation, withdrawal; the maximum group.
- `poc/apps/gateway/test/capagent-request-granularity.test.ts`: same
  verified result as single requests, malformed `covers`, no fallback.
- Seeded comparison of grouped requests, single requests and an independent
  oracle: 36000 groups, no undue acceptance and no difference on chains the
  adapter can issue
  ([evidence](reproducibility/capagent-common-directory-2026-12-22/README.md)).

## 5. Effect

One request, hence one copy of the capability chain and one `cap_verify` per
verification, for each capability used, instead of one per file under a
directory restriction. Requests for exact files, including the operational
Root of the reference scenario, are unchanged. Sizes, counts and times before
and after: [evidence](reproducibility/capagent-common-directory-2026-12-22/README.md).

## 6. Status and earlier measurements

Until 22/12/2026 grouping applied only to exact-only chains (`res = -`), each
file under a directory restriction had its own request, and the Compose default was
`per-permission`. Sessions recorded since then carry
`mechanism.capagent_grouped_encoding = common-directory-v1` in the manifest;
its absence identifies the earlier rule. Earlier results are not modified.
Those affected are listed in the evidence folder.
