# Deriving limits, and where each server configures them

## Depth is a property of your schema, not a number to copy

A published figure like "max depth 7" says nothing without the schema it was measured
against. Derive yours:

1. Find the **deepest legitimate operation** your own clients send. Every real client
   query is in your bundle, so this is a measurement, not a guess.
2. Add one or two levels of headroom for future fields.
3. That is the cap. Anything deeper is not a client you have.

Depth alone is weak, because breadth costs as much as depth. Two levels of a
many-to-many edge with a page size of 100 is 10,000 nodes without ever looking deep.
That is what complexity scoring is for.

## Complexity scoring

Assign each field a cost and multiply list fields by the page size they can request:

```
query {                                  # cost
  users(first: 100) {                    # 100
    posts(first: 100) {                  # 100 × 100      = 10,000
      comments(first: 100) {             # 100 × 100 × 100 = 1,000,000
        author { name }                  # × 1,000,000
      }
    }
  }
}
```

Two practical consequences:

- **A missing pagination argument is the bug.** A list field with no `first`/`last`
  and no server-side default cannot be scored — its multiplier is "however many rows
  exist". Give every list field a bounded default and a maximum.
- **Score before executing.** Complexity is computed from the parsed document, so the
  rejection happens before a single resolver runs. A limit enforced during execution
  has already paid for the work.

Calibrate the threshold against the measured cost of your real client operations, the
same way as depth.

## Where the limit lives, per server

| Server | Mechanism |
|---|---|
| Apollo Server (JS) | validation rules — `graphql-depth-limit`, `graphql-query-complexity`, or `graphql-armor` as a bundle |
| GraphQL Yoga (JS) | `@escape.tech/graphql-armor` plugin |
| graphql-java | `MaxQueryDepthInstrumentation`, `MaxQueryComplexityInstrumentation` |
| Hot Chocolate (.NET) | `AddMaxExecutionDepthRule`, cost options in the request executor |
| Strawberry / Graphene (Python) | validation rules on the schema; `graphene-validator`-style extensions |
| gqlgen (Go) | `extension.ComplexityLimit`, `extension.FixedComplexityLimit` |

The names differ; the phase does not. All of these hook the **validation** phase,
which is where a limit belongs.

## Aliases and batching are separate counters

```graphql
# one operation, one hundred attempts
mutation {
  a1: login(user: "admin", password: "p1") { token }
  a2: login(user: "admin", password: "p2") { token }
  # … a100
}
```

An alias limit caps repeats of a field **inside** one operation. A batch limit caps
operations **per HTTP request** (the array-bodied form Apollo and Relay support).
They are different countermeasures and a server can have one without the other.

Critically, both bypass a rate limiter that increments once per HTTP request. If any
field behind the endpoint is rate-limited — login, password reset, OTP verification,
a paid API call — the counter has to increment per *field resolution*, not per
request.

## APQ is not an allowlist

| | Automatic Persisted Queries | Trusted documents / pre-registered operations |
|---|---|---|
| Who registers | Any client, at runtime | The build, ahead of time |
| Unknown hash | Server asks for the full query, then stores it | Rejected |
| Purpose | Bandwidth — send a hash instead of a document | Restrict the API to known operations |
| Security value | None on its own | The control |

APQ's registration handshake is the whole difference: a client that sends an unknown
hash is invited to supply the document, and the server accepts it. Anything the
schema permits is still reachable.

To get the control, extract the operations from the client bundle at build time,
publish that manifest to the server, and reject any hash that is not in it. Most
GraphQL toolchains ship a persisted-operations codegen step for exactly this.

## Introspection off, and what still leaks

Disabling introspection removes `__schema` and `__type`. It does not remove:

- **Field suggestions.** A typo'd field often returns `Did you mean "emailAddress"?`,
  which enumerates the schema one guess at a time. Disable suggestions separately —
  most servers have a flag, and `graphql-armor` includes a block for it.
- **Error shapes.** Type-mismatch and argument errors describe the expected type.
- **Reachability.** Every field remains callable by anyone who guesses the name.

So treat introspection as reconnaissance cost. The authorization has to hold whether
or not the attacker knows the schema — which is the assumption to test against, since
for any public client bundle they already do.
