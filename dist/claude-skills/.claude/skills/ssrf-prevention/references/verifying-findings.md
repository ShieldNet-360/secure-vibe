# Verifying an SSRF finding

Read this when a scan or review has flagged a URL fetch and you need to know
whether it is real. The rules in SKILL.md apply while you are writing the
fetcher; this applies once something is already flagged.

## Why this class is worth the trouble

SSRF is the de-facto initial-access vector for cloud breaches. The chain is
short: a user-supplied URL → the server fetches it → the server has implicit
credentials (cloud metadata IAM, internal admin APIs, RPC endpoints) → the
attacker reads them back. Capital One's 2019 breach — 80M customer records —
was SSRF plus IMDSv1 exfiltration.

The fixes are simple and well documented. The pattern keeps reappearing because
URL-fetching is a tiny corner of most codebases and nobody owns it.

Blocking `169.254.169.254` is the easy half, and it is the half AI-generated
validators usually get. The half they miss is **resolve-then-pin**: a validator
that checks the hostname and then hands the *string* to the HTTP client has
checked nothing, because the name can resolve differently the second time.

## 1. Confirm it's real — probe the suspect input

Point the URL parameter at each of these:

| Target | Probe | Real hit |
|---|---|---|
| **Cloud metadata** | `http://169.254.169.254/latest/meta-data/` | Metadata comes back |
| **Internal service** | `http://127.0.0.1:6379`, `http://localhost:22` | Service banner or data returns |
| **Redirect bypass** | A URL that `302`s to an internal IP | The server follows it |
| **DNS rebinding** | A host that resolves public once, then internal | The second fetch reaches internal |

A real hit means the server **dereferenced** it: internal data comes back, or
your out-of-band listener fires. Use `oob_listener` when the response body is
not returned to you — a blind SSRF is still an SSRF.

**False positive** if the input is already allowlist-constrained before the
fetch, or if the value never reaches an HTTP client at all.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call.

**Unit** — feed the validator the internal and metadata URLs above and assert
each is rejected; feed it an allowlisted URL and assert it is accepted.

**Integration** — POST the internal URL to the endpoint and assert `4xx` **and**
that no outbound request to the internal host was attempted. Stub the dialer to
prove the second half; a `4xx` alone does not tell you the fetch was never made.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
