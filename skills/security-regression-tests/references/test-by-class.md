# Regression test by finding class

Read this when you have a confirmed, fixed finding and need to know what the test
should send and what it should assert. The invariant is the same for every class —
**attack input denied, legitimate input still succeeds, and the dangerous effect did
not happen** — only the three values change.

The third column is the one most often skipped. A status code proves the request was
refused; it does not prove nothing happened.

## The mapping

| Finding class | Attack input | Assert refused | Assert the effect did not land |
|---|---|---|---|
| **IDOR / BOLA** | Authenticate as A, request B's resource id | `403` / `404` | B's record is unchanged and absent from the response body |
| **Broken auth** | A forged, expired, or `alg:none` token | `401` | No session was created; no privileged action recorded |
| **Function-level authz** | A low-privilege principal calling an admin route | `403` | The admin-only state is unchanged |
| **Mass assignment** | `POST` an extra privileged field (`role`, `is_admin`, `balance`) | `2xx` is fine | Re-read the record: the field holds its previous value |
| **SQL / NoSQL injection** | `' OR 1=1--`, `{"$ne": null}` in the reaching field | Normal response | Assert on the *query object* — parameters bound, no string-built SQL. This fails the moment someone reintroduces concatenation, which a result-based assertion does not |
| **XSS** | `<script>alert(1)</script>`, `"><img onerror=…>` | Normal response | The payload appears **escaped** in the body. Reflection alone is not the bug; unescaped reflection is |
| **SSTI** | `{{7*7}}`, `${7*7}`, `<%= 7*7 %>` | Normal response | The body contains the expression, not `49`. Match the product as a standalone value — "contains 49" also matches a price or an id |
| **Path traversal** | `../../etc/passwd`, an encoded separator, an absolute path | `400` / `404` | No read outside the base directory — assert on the resolved path, or stub the filesystem |
| **Command injection** | `; id`, `$(id)`, `` `id` ``, a newline | Normal or rejected | Assert the subprocess was invoked with an **argv array** and the metacharacters arrived as one literal argument |
| **SSRF** | `http://169.254.169.254/latest/meta-data/`, `http://127.0.0.1:6379/` | `400` | Stub the dialer or transport and assert **no outbound connection was attempted**. A `4xx` alone does not tell you the fetch was never made |
| **XXE** | A document declaring an external entity or external DTD | Parse error or entity ignored | The entity's content is absent from the parsed result, and no outbound fetch was attempted |
| **Open redirect** | `?next=https://evil.example`, `//evil.example`, `/\evil.example` | Redirect refused or rewritten | The `Location` header points at your own origin |
| **Deserialization** | A payload naming a class outside the allowlist | Rejected | No object of that type was constructed; no side-effecting method ran |
| **Secret** | — | — | The value is absent from the built artifact and from the repository, and is read from the environment at runtime |

## The control half

Every row needs a paired assertion that a legitimate input still works. Without it the
test passes just as well against a feature that is broken for everyone — it will hold
the line forever and tell you nothing when someone disables the feature entirely.

| Class | Control case |
|---|---|
| IDOR / BOLA, function-level authz | The rightful owner reading their own resource still gets `200` with the data |
| Broken auth | A valid, unexpired, correctly-signed token is still accepted |
| Mass assignment | The fields the user *is* allowed to set still persist |
| Injection classes (SQL, XSS, SSTI, command, path) | A benign value still returns its correct result, rendered or executed as intended |
| SSRF | An allowlisted URL is still fetched successfully |
| Open redirect | A legitimate internal `next` still redirects |
| Secret | The application still starts and reads the value from the environment |

## Fixtures the assertion depends on

An authorization test is only as good as its setup, and this is where these tests are
most often quietly wrong.

- **Two principals in two tenants**, created deterministically, with distinct
  credentials. If both end up in the same tenant, the deny assertion is untestable and
  passes for the wrong reason.
- **A resource owned by each**, so "A cannot read B's" has a real B's to fail on.
- **The role or permission under test explicitly assigned**, not inherited from a
  fixture default that a later change might alter.

Assert the setup itself where it is cheap — that the two users really are in different
tenants — so a broken fixture fails loudly rather than making the security assertion
vacuous.

## Choosing the tier

Unit or integration is the developer's call, and the library takes no position beyond
this: the test must exercise the code path the finding was in. A unit test on a guard
proves the guard rejects; it proves nothing about whether the route reaches the guard.
Where the bug lived in routing, middleware ordering, an ORM's query construction, or a
framework default, only the higher tier sees it.

## Naming

Name the test so a reviewer sees what it guards, and reference the finding in the body
or the commit so the next person to see it fail knows what it protects:

```
test_idor_orders_cross_tenant_403
```

## Proving it fails without the fix

Before committing: revert the fix, run the test, confirm red, restore. Where reverting
is awkward, mutate the guard instead — invert its condition, or make it return early.

A test that stays green with the fix removed is not testing the fix. This is a
mechanical check that takes a minute and is the only thing that distinguishes a
regression test from a comment.
