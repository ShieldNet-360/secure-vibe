# Verifying an authentication or authorization finding

Read this when a scan or review has flagged an auth path and you need to know
whether it is real.

## 1. Confirm it's real — weaken the credential, don't just remove it

The mistake is testing with *no* credential. An endpoint that rejects anonymous
callers can still accept a forged, expired, or wrong-audience token. Replay the
protected request with the credential **weakened**, one property at a time.

| Class | Probe | Real hit | False positive |
|---|---|---|---|
| **BOLA / IDOR** | Authenticate as user A, request user B's resource ID (`GET /orders/{B_id}`) | Returns B's data, or `200` | `403` / `404` |
| **Multi-key BOLA** | On a `/{scopeId}/.../{subjectId}` route, keep a scope you may access but swap the subject id for one you may not | The subject's data returns | `403` / `404` |
| **Broken authz** | Request another user's object, or an admin route, as a low-privilege or unauthenticated caller — and re-derive the subject server-side | `200` with real data where you expected `401`/`403` | `401` / `403` |
| **Function-level authz** | As a low-privilege user, write into a shared or global namespace (a public gallery, shared catalog) | The write lands and is visible to others | `403` |
| **Streaming authz** | Subscribe to another tenant's subject id over SSE / WebSocket | Streams their events, or replays their last state | Empty stream |
| **Claimed actor** | Send a state-changing call whose body names a different actor id than your principal | `2xx` **and the effect applied** | Rejected, or applied to your own principal |
| **JWT — algorithm** | Resend with `alg` flipped to `none`, or `HS256` signed with the public key | Accepted | Rejected |
| **JWT — lifetime** | Resend with `exp` in the past | Accepted | Rejected |
| **JWT — audience** | Swap `iss` or `aud` | Accepted | Rejected |
| **Session fixation** | Capture the pre-login session ID, authenticate, compare | Same identifier after login | Identifier rotated |
| **Reset / MFA tokens** | Request many and inspect them | Predictable (non-CSPRNG), reusable, or no expiry | Random, single-use, time-boxed |

Three of these mislead if you only watch the status code:

- **Broken authz.** "Re-derive the subject server-side" is the part that matters: if
  the handler reads the user id from the request rather than from the verified
  principal, the probe succeeds even though a token was present and valid.
- **Streaming authz.** The `200` is committed before the handler runs, so a `200`
  proves nothing either way. The deny signal is an *empty* stream, not a `4xx`.
- **Claimed actor.** A `2xx` alone is not enough — check that the *effect* landed. A
  handler can accept the request and still scope the write to the real caller.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call. Assert both directions — the attack
input is denied **and** the legitimate one still works. A test that only checks
the deny path passes just as well against an endpoint that is broken for
everyone.

| Attack input | Expected | Paired benign case |
|---|---|---|
| Cross-tenant or cross-user resource ID | `403` / `404` | Owner reading their own resource → `200` |
| Swapped subject on a multi-key route | `403` / `404` | The subject that does belong to the scope still resolves |
| Low-privilege write into a shared namespace | `403` | The same user's write into their own namespace succeeds |
| Another tenant's subject over SSE / WebSocket | Empty stream | The caller's own subject still streams |
| Cross-user or role-escalation request | `403` | Legitimate owner → `200` |
| `alg=none`, expired, or wrong-`aud` token | Rejected | Valid token verified |
| Pre-auth session ID | Changed after login | Session survives normal use |
| Reset / MFA token | CSPRNG, single-use, time-boxed | A fresh token works once |
| Wrong password | Generic error, no user-vs-password distinction | Correct login succeeds |

That last row is easy to get half right: the error must not reveal *which* of
username or password was wrong, but the correct login must still succeed — a
handler that returns the same generic error for everything passes the first
check and fails the product.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
