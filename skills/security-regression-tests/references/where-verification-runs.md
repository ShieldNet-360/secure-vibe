# Where verification runs: live probe vs regression test

Read this when deciding how a confirmed finding should be verified from now on —
or when someone proposes putting attack traffic in CI.

## The split

Verification divides by *where* it runs, and the two halves are not
interchangeable.

| | Interactive session | CI |
|---|---|---|
| Who runs it | An agent, against a running target | Nobody — there is no agent |
| What it does | Sends a real probe and reads a deterministic oracle | Replays the attack **input** against the code |
| Skill | `dynamic-verification` | this one |
| Runs when | Once, during triage | **Every build** |

> **CI must never send attack traffic.** There is no human in the loop to
> authorise a target, no way to confirm scope, and a scheduled build that probes a
> live host is an unattended attack against whatever the URL happens to point at
> that week.

## What a regression test is for

When you fix a finding you also write a deterministic test that:

1. **Replays the attack input** and asserts the secure outcome.
2. **Includes a control** asserting the feature still works for a legitimate
   input.

That second half is not optional. A test that only checks the deny path passes
just as well against an endpoint that is broken for everyone — it will hold the
line and tell you nothing when someone disables the feature entirely.

## Why this is what "VERIFY" means in a pipeline

A live probe confirms a bug *once*. A regression test turns that one-time
confirmation into a **permanent guard**: it runs on every build, and it fails the
moment a later refactor quietly removes the fix.

That is how verification shows up in a pipeline — not as a probe, but as a
committed test your normal suite runs on every build. Note what the scanner gate does *not* do: `secure-vibe audit` fans out scanners over source and configuration, so it can fail a build on a pattern it recognises, but it neither runs your test suite nor notices that a regression test is missing. The gate and the test fail on different things and neither substitutes for the other.

**A confirmed bug that ships without one is a bug waiting to come back.**
