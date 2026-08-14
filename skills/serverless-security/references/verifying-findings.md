# Verifying a serverless finding

Read this when a scan or review has flagged a function — its role, its config, or
the events it accepts — and you need to know whether it is real. The rules in
SKILL.md apply while you are writing the function; this applies once something is
already flagged.

## Why this class is worth the trouble

OWASP's Serverless Top 10 names the same families as the regular Top 10 plus two
that only exist here:

- **Event injection** — the event itself carries untrusted input, an SQS message
  body or an S3 object key, that downstream code treats as trusted.
- **Denial of wallet** — an attacker exhausts your concurrency to run up the bill.

AI assistants tend to generate Lambdas with `*:*` IAM, environment-variable
secrets and no event validation, so these tend to arrive together rather than one
at a time.

## 1. Confirm it's real — probe or inspect, per class

| Class | Check | Real hit | False positive |
|---|---|---|---|
| **Event injection** | Invoke the handler with a crafted event: a poison SQS message, a hostile S3 object key, an attacker-shaped API Gateway body | The untrusted field reaches a sink — DB query, shell, downstream call — unvalidated | A schema rejects it before any handler code touches it |
| **Over-privileged role** | Read the function's execution-role policy, or run the IAM simulator against it | `*:*`, `iam:*`, or a wildcard `PassRole` | Already scoped to the exact actions and resources the function uses |
| **Secrets in env** | Dump the function configuration | A credential sits in a plaintext environment variable | The value is a Secrets Manager or Key Vault reference |
| **Egress, concurrency, function URL** | Inspect for no VPC plus an open security group, missing reserved concurrency, or `AUTH_TYPE=NONE` | The setting is present and the exposure was not intended | The exposure is deliberate |

**For event injection, the signal is at the sink, not at the invocation.** A
handler can return success and still have passed the hostile object key into a
query, a shell argument, or a downstream call — and with an asynchronous trigger
there is often no response to read at all. Instrument the sink, then invoke.

Two more places where the obvious reading misleads:

- **A policy read tells you what the role grants, not what it uses.** Clearing
  this finding means showing the scope matches actual usage, which the policy
  document alone cannot tell you. That is what the IAM simulator, or the
  function's real call history, is for.
- **The last row has no attack signal.** It is a configuration observation, so
  whether it is real turns entirely on intent. Get that answer from whoever owns
  the function before filing it, rather than inferring it from the template.

> Do not confirm denial of wallet by driving load at a live function. The damage
> in that class *is* the bill, so the probe is the attack. Confirm it from the
> reserved-concurrency configuration instead.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call. Two shapes cover the classes above,
and both have to assert in both directions.

**Handler test** — invoke with the malicious event and assert it is rejected or
sanitized before it reaches the sink; then invoke with a well-formed event from
the same trigger and assert it is still processed. Asserting only the rejection
passes equally well against a handler that drops every message, which is a broken
consumer rather than a fix.

**Policy test** — assert the execution role carries no wildcard action, resource,
or `PassRole`, and that secrets resolve from the manager rather than from `env`,
while the permissions the function genuinely needs are still present and the
function still runs end to end.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
