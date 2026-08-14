# Verifying a SaaS-security finding

Read this when a scan or review has flagged a SaaS token, a connector, a webhook
handler, or a SCIM bridge. The rules in SKILL.md apply while you are wiring the
integration; this applies once something is flagged.

## Why this class is worth the trouble

SaaS is now the dominant data-egress vector, and the 2023-2025 incident record —
Snowflake and OAuth-token theft, Okta HAR-file leakage, GitHub-to-Slack token
replay, Salesforce-via-Atlassian lateral movement, scheduling-link phishing —
keeps landing on the same three failure modes:

1. **Token sprawl.** Person-bound tokens and OAuth refresh tokens accumulate
   across vendors. Every one of them is a credential.
2. **Misconfigured sharing.** Platforms default to convenience. Customer data
   leaks through "anyone with the link" more often than through code bugs.
3. **Admin-action blindspots.** Bulk exports, mass permission grants, key
   rotations and SCIM write spikes are diagnostic of takeover — but only if
   somebody is watching.

## 1. Confirm it's real — pick the probe that matches the class

| Class | Probe | Real hit | False positive |
|---|---|---|---|
| **Cross-tenant IDOR** | Authenticate as tenant A, request tenant B's resource id | B's data comes back — tenant isolation is broken | The response is scoped to the caller's tenant |
| **Unverified webhook** | Replay a forged Slack / HubSpot / Calendly payload with an absent or bad signature, or a stale timestamp | Accepted | Rejected *before* the body is parsed |
| **Over-broad scope** | Diff the granted OAuth or API-key scopes against the calls the code actually makes | It holds `admin.directory.*` write, or Salesforce `full`, and only ever reads | Scopes match the calls |
| **Trusted body identity** | Check whether the handler resolves the user from a payload `email` / `From` field rather than a canonical server-side id | Identity comes out of the body | Looked up by canonical id |
| **Hard-coded token** | Confirm the matched secret is live | A live vendor token | A docs placeholder (`EXAMPLE`, `XXX`, `sk_test_…`), a public OAuth client id, or a published service-account email |

> These probes touch live customer tenants. Use a **sandbox or dedicated test
> tenant** wherever the vendor offers one.
>
> Replay forged webhooks against your own local or staging deployment of the
> handler, never the production endpoint — an accepted forgery is a real write.
>
> To check whether a token is live, use the vendor's **read-only** introspection
> or whoami call. Never probe a credential with a write, and never with a
> destructive one.

**A valid signature is not an identity.** It proves the *vendor* sent the
payload; it says nothing about the fields inside, which can still be
attacker-supplied — a spoofed invitee, an attacker-set custom field. A handler
that verifies the HMAC correctly and then trusts the payload's `email` passes the
signature probe and still hands out someone else's account. That is why the
signature row and the identity row are separate probes: passing one tells you
nothing about the other.

Note the false positive in the webhook row too. Rejection is only meaningful if
it happens *before* the body is parsed — a `401` returned after the handler has
already acted on the payload is not a verified webhook.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call. Assert both directions:

| Attack input | Expected | Paired benign case |
|---|---|---|
| Tenant A requests tenant B's id | `403` / `404`, zero leaked rows | A same-tenant request still succeeds |
| Forged or stale-signature webhook | Rejected before the body is parsed | A validly signed, in-window payload is accepted and processed |
| Payload naming another user in its body | Identity resolved by canonical id, ignoring the field | The legitimate user's own event still resolves |
| The integration's requested scopes | Only the least-privilege set the code calls | The calls the code does make still succeed |
| The credential in source | Loaded from the secrets manager, never inline | The integration still authenticates |

A webhook endpoint that rejects everything passes the forgery assertion and
silently drops every real event; a scope reduction that breaks the connector
passes the scope assertion and takes the integration down. Both halves belong in
the test.

While you are there, make sure the privileged actions — bulk export, SCIM write
— land in a tamper-evident audit sink, so the third failure mode above stops
being a blindspot.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
See the `security-regression-tests` skill for the general shape of this step.
