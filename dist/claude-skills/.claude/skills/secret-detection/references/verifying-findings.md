# Verifying a secret-detection finding

Read this when a scan has flagged a string and you need to decide whether it is
a live credential. Most hits are not.

## 1. Confirm it's real — placeholder, or live secret?

Start by ruling out the fixtures. These are the usual false positives:

| Kind | Examples |
|---|---|
| Documented samples | `AKIAIOSFODNN7EXAMPLE`, RFC JWT samples |
| Marked placeholders | anything containing `example`, `test`, `placeholder`, `changeme`, `XXX` |
| Not a secret at all | CSS hex (`#deadbeef`), commit SHAs |

A real secret does two things at once: it **matches the provider's prefix and
format**, and it **clears the entropy floor**. One without the other is usually
a fixture.

To confirm a real-looking secret is still *live* rather than already rotated,
use a **read-only** check where the provider offers one — token introspection,
or a whoami-style call:

| Provider | Read-only check |
|---|---|
| GitHub | `GET /user` |
| AWS | `sts get-caller-identity` |

> **Never make a write or destructive call to test a credential.** You are
> holding someone's key; the only acceptable probe is one that cannot change
> anything.

Real if the provider says the credential is valid. False positive if it is a
fixture, or the provider rejects it.

Genuine false positives belong in the `exclusions:` block of
`secret_detection.yaml` so the pattern stops re-flagging them — otherwise the
next scan reports it again and the team learns to ignore the scanner.

## 2. Fix — rotate first, because git history keeps it

This is the step people get wrong. **Deleting the line does not remediate it.**
Neither does `git rm`. The secret is in the history, it has already been
pushed, and you have to assume it is compromised.

In order:

1. **Rotate or revoke** the credential at the provider. Do this first;
   everything else is cleanup.
2. Move the new value to an environment variable or a secret manager.
3. Purge the history if the exposure warrants it — public repo, long-lived
   credential, high blast radius.

## 3. Lock it

- A **pre-commit hook** so the same pattern cannot be committed again.
- A **CI secret-scan gate** — `secure-vibe gate`, or gitleaks over both the
  working tree and git history — that fails the build on that pattern.
- **Mask values in CI logs** (`::add-mask::`), so the gate itself does not print
  the thing it caught.

Assert that a clean file passes and a planted fake secret is caught, then commit
the gate so it cannot be reintroduced.
