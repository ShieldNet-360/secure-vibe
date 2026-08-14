# Verifying an API-security finding

Read this when a scan or review has flagged something and you need to know
whether it is real — not while you are writing the endpoint. The rules in
SKILL.md are what you apply at generation time; this is what you apply at
triage time, which is why it lives here and loads only when you ask for it.

A scanner or review hit is a *candidate*, not a confirmed bug. Confirm it, fix
it, then lock it so it cannot come back.

## 1. Confirm it's real — probe the suspect input

Replay the endpoint the way an attacker would. Each class has a signature that
separates a real hit from a false positive:

| Class | Probe | Real hit | False positive |
|---|---|---|---|
| **Mass assignment** | `POST`/`PATCH` an extra privileged field (`{"role":"admin","is_verified":true}`), then re-read the object | The field stuck | Ignored or rejected |
| **Rate limit** | Fire N rapid auth / reset requests | No `429` past the threshold | `429` appears |
| **Perimeter trust** | Hit the backend service directly, bypassing the gateway | `200` without auth | Auth enforced |

Anything about **who the caller is or what they may touch** — BOLA/IDOR, multi-key
routes, streaming subjects, function-level role gating, token verification — is in
`auth-security/references/verifying-findings.md`, which carries the probes for all
of them plus the three cases where the status code misleads.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call. What matters is that the test
asserts both directions:

**The attack input now yields the secure outcome**

| Input | Expected |
|---|---|
| Unknown privileged field | Ignored or rejected — never persisted |
| Over-threshold burst | `429` |
| Rotated `X-Forwarded-For` | Same bucket — the limit still applies |
| Direct-to-service call | Auth enforced |

**And a legitimate request still succeeds** — owner reading their own resource,
valid token, allowed fields. A test that only checks the deny path passes just
as well against an endpoint that is broken for everyone.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
See the `security-regression-tests` skill for the general shape of this step.
