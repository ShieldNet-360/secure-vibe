# Verifying a GraphQL finding

Read this when a scan or review has flagged a `/graphql` endpoint — introspection
left on, a missing depth or complexity limit, a field returning data it should
not — and you need to know whether it is real.

## Why this class is worth the trouble

GraphQL hands clients a query language. Depth, aliasing, fragments, and unions
combine into near-arbitrary computation against the resolver graph, so treating
`/graphql` as a single endpoint behind a WAF and a rate limit is inadequate.

The 2022–2024 run of GraphQL incidents — Hyatt, Slack research out of Apollo,
several account-takeover-via-batching cases — all hinged on one of two things:
missing field-level authorization, or missing cost analysis.

## 1. Confirm it's real — POST straight to the endpoint

**Probe the server, not your client.** Send raw POSTs to `/graphql`; that is
what an attacker does. Anything your own client enforces — codegen, a persisted
operation hash, an SDK-side depth check — is not a server control and will hide
the finding from you.

| Class | Probe | Real hit | False positive |
|---|---|---|---|
| **Introspection** | `{ __schema { types { name } } }` | Full type list returns; GraphiQL / Apollo Sandbox loads | Generic error, or `400` |
| **Depth** | Recursive nesting past the limit — `user { friends { friends { friends … } } }` | Hangs, or spikes DB load | Rejected with a depth error |
| **Aliasing** | One operation carrying 50+ aliases | Amplifies — the work multiplies per alias | Rejected with an alias error |
| **Batching** | A batch of many operations in one request | Same amplification | Rejected with a batch-limit error |
| **Field authz** | Request a sensitive field as a low-privilege user | The data comes back | `UNAUTHORIZED` |

**An error in the response does not prove the limit works.** Depth, complexity,
and alias checks only help if the query is rejected *before* execution. If the
resolvers ran and the server returned an error afterwards, the database load has
already happened and the amplification is real — the client just never saw the
result. Watch the timing and the DB, not only the response body.

> Amplification probes are resource-exhaustion attempts by construction. Run
> them against staging or a local instance: a successful DoS probe against
> production is a successful DoS.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call. Assert both halves:

| Attack input | Expected | Paired benign case |
|---|---|---|
| `{ __schema { types { name } } }` against the production config | An error, not the schema | The app's own operations still resolve |
| Query past the depth or complexity limit | Rejected **before execution** | A normal shallow query returns data |
| 50+ aliases, or an oversized batch | Rejected | A request inside the limits succeeds |
| Sensitive field, low-privilege caller | `UNAUTHORIZED` | An authorized caller reads the same field |

The benign column is what stops the fix over-correcting. A depth limit tuned low
enough to kill the probe can also kill a legitimate nested query, and a test
that only checks the deny path passes just as well against an endpoint that has
become useless to everyone.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
