# Verifying a CORS finding

Read this when a scan or review has flagged a cross-origin endpoint and you need
to know whether it is real. The rules in SKILL.md apply while you are writing the
middleware; this applies once something is already flagged.

CORS is widely misunderstood as a security control. It is not — it is a
*relaxation* of the same-origin policy, and the security control is
authentication. A misconfiguration matters because, combined with cookies or an
`Authorization` header, it lets an untrusted origin make credentialed
cross-origin requests and read the response.

## 1. Confirm it's real — replay with a forged Origin

Replay a request to the endpoint with an `Origin` the allowlist should reject,
and send credentials — a cookie or an `Authorization` header. The finding is in
the response headers, and it only means anything on the *credentialed* replay:
run each probe below with the credential attached, then read what came back.

| Class | Probe | Real hit | False positive |
|---|---|---|---|
| **Reflected origin** | `Origin: https://evil.example` | The response echoes `Access-Control-Allow-Origin: https://evil.example` **together with** `Access-Control-Allow-Credentials: true` | No ACAO header, or a fixed trusted origin returned regardless of input |
| **Null origin** | `Origin: null` | `Access-Control-Allow-Origin: null` plus `Allow-Credentials: true` | `null` is not reflected |
| **Wildcard** | Any origin | `*` returned on an endpoint that serves credentials | `*` with **no** credentials on a genuinely public endpoint |
| **Subdomain regex** | An origin matching a broad `.*\.example\.com$` rule but not an owned subdomain | Reflected — the allowlist trusts anything the regex matches, including a taken-over subdomain | Specific subdomains pinned |
| **Cache poisoning** | Inspect a cacheable cross-origin response | No `Vary: Origin` on a response whose body depends on `Origin` | `Vary: Origin` present |

**Your probe will get the response body every time, and that is not the finding.**
CORS is a browser policy; it does not stop curl, server-to-server callers, or any
other non-browser client. Read the two headers as a pair — a reflected origin
without credentials is not the bug, and `*` on a public unauthenticated endpoint
is not the bug either. The hit is the pairing.

The same logic cuts the other way on the wildcard case. Browsers refuse `*` with
`Allow-Credentials: true`, so the request appearing to fail in a browser proves
nothing: an upstream proxy or cache may already have stored and served the
credentialed response. That is why a missing `Vary: Origin` is a real finding on
its own.

> Use your own session cookie or token for the credentialed replay, never a
> colleague's and never a customer's.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call. Assert both directions:

| Input | Expected |
|---|---|
| `Origin: https://evil.example` with credentials | No reflected ACAO |
| `Origin: null` with credentials | No reflected ACAO |
| Any origin | Never `*` paired with `Allow-Credentials: true` |
| A known-good origin from the allowlist | Reflected as a single specific origin string, with `Vary: Origin` present |

That last row is the one to keep. A test that only checks the rejections passes
just as well against middleware that has stopped sending CORS headers at all,
which is broken for every legitimate frontend you have. Assert `Vary: Origin` in
the same test rather than in a separate one — it is the header that stops a cache
from handing one origin's response to another, and it is the easiest of the four
to drop in a refactor without anything visibly breaking.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
