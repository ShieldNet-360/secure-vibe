# Verifying a code-review finding

Read this when a review or a SAST run has produced a list of hits and you need to
work out which of them are real. The rules in SKILL.md are what you apply while
the code is being written; this is what you apply at triage time, which is why it
lives here and loads only when you ask for it.

Most findings in this skill trace back to a handful of root causes — unvalidated
input, the wrong cryptographic primitive, missing least privilege, a framework
defence that was bypassed. That is why one checklist spans so many classes, and
why the confirmation step has to be delegated rather than generic.

## 1. Confirm it's real — route to the probe, don't invent one

An OWASP or CWE pattern match tells you **where to look**, not **what is true**.
This skill is the cross-cutting triage discipline: it routes each finding to the
domain skill that owns the exact probe rather than re-deriving one here.

Check the finding against that skill's KNOWN FALSE POSITIVES first. Some patterns
are pre-cleared — an internal admin tool shelling out to fixed arguments, an MD5
test vector kept for documented legacy interop — and probing them is wasted work.

| Finding class | Kind of proof | Skill that owns the probe |
|---|---|---|
| Injection — SQL, NoSQL, command | Runtime / DAST | `database-security` |
| XSS and output encoding | Runtime / DAST | `frontend-security` |
| Authentication and authorization | Runtime | `auth-security` |
| SSRF | Runtime | `ssrf-prevention` |
| Deserialization | Runtime | `deserialization-security` |
| Container image | Config / behavioural | `container-security` |
| Infrastructure as code | Config / behavioural | `iac-security` |
| IAM policy | Config / behavioural | `iam-best-practices` |
| Secrets | Config / behavioural | `secret-detection` |

For the runtime half, the proof is the payload landing. For the config and
behavioural half, the proof is the deployed state or the observed behaviour — not
a second reading of the same file the rule matched on.

**A rule firing is not evidence.** A finding is real only once a probe has
reproduced it. Anything that will not reproduce is a false positive, and it needs
a one-line written rationale attached — otherwise the same pattern is raised at
the next review and triaged from scratch by someone who does not know it was
already cleared.

Stay framework-agnostic. The proof is the probe and the test, never the match.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call. For every confirmed finding, add a
test that does both of these:

- feeds the **attack input** and asserts the secure outcome — rejected, escaped,
  parameterized, or denied;
- feeds a **legitimate input of the same shape** and asserts it still succeeds.

Both halves are required. A test that only asserts the deny path passes just as
well against code that is broken for everyone: a handler that rejects every
request, an encoder that mangles all output, a policy that grants nothing. The
benign case is what separates a fix from an outage.

A confirmed finding without a regression test comes back. Commit the test to CI
so the guard cannot be silently dropped in a later refactor. See the
`security-regression-tests` skill for the general shape of this step.
