# Verifying a CI/CD pipeline finding

Read this when a scan or review has flagged a workflow file and you need to know
whether it is real. The rules in SKILL.md apply while you are writing the YAML;
this applies once something is already flagged.

## Why this class is worth the trouble

A pipeline runs trusted code against trusted credentials and trusted registries.
Compromise it once and you reach every downstream consumer of every artifact it
produces. The 2021 Codecov compromise, the 2021 SolarWinds incident, the 2024
Ultralytics PyPI release-pipeline poisoning and the 2025 tj-actions/changed-files
mass exfiltration all hinged on an unauthenticated change to a CI-consumed script
or action.

Most of the defences are mechanical — pin by SHA, minimise permissions, use OIDC,
sign artifacts, verify provenance. The design-pattern weaknesses below are the
ones that survive review, and the ones AI-generated workflow YAML reinvents most
often.

## 1. Confirm it's real — inspect the config, then reproduce the behaviour

This is config- and run-level triage, not a browser.

| Class | Probe | Real hit | False positive |
|---|---|---|---|
| **Unpinned action** | `git ls-remote` the referenced repo and see what `@v1` / `@main` resolves to | A mutable, re-pushable tag | Already a full 40-char SHA |
| **Pwn request** | Open a test PR from a throwaway fork against the `pull_request_target` / `workflow_run` job | Fork-supplied code runs in the trusted context with a secret or write token in scope | No secrets and no write token, or the PR head is never checked out |
| **Script injection** | Trace a `${{ github.event.* }}` value into a `run:` body and echo a marker to prove it executes | The marker executes | The value is passed through an environment variable first |
| **Default-write permissions** | Inspect the run's `GITHUB_TOKEN` scopes | `write-all` | A top-level `permissions:` block scoped to `contents: read` |
| **curl \| bash** | Read the installer step | A remote script piped straight to a shell | Downloaded, checksummed, then executed |
| **Long-lived cloud key** | Look for AWS / GCP / Azure keys in repository Secrets | A static key where OIDC should be | `id-token: write` plus a provider trust policy |

**Two of these hide in what the file does not say.** There is no offending line
to point at for default-write permissions: a workflow with no top-level
`permissions:` block gets `write-all`, so the finding is an *absence*, and
grepping the YAML for a bad string will never surface it. And `git ls-remote`
showing that `@v1` currently resolves to a reasonable commit is not reassurance —
the entire problem with a tag is that it can be re-pushed tomorrow.

> The pwn-request probe deliberately runs fork-supplied code in a context that
> holds real secrets. Prove execution with an inert marker. Never let the probe
> read, print, or send the secret itself.

## 2. Fix, then lock it with a policy gate

Unit or integration is the developer's call; for pipelines the natural form is a
CI policy gate — actionlint plus a `secure-vibe` step, or OpenSSF Scorecard —
with Renovate or Dependabot keeping the SHA pins fresh. Assert both directions:

| Input | Expected |
|---|---|
| A workflow using a floating tag (`@v1`, `@main`, `@latest`) | Gate fails |
| A workflow with no top-level `permissions: contents: read` | Gate fails |
| `curl \| bash` in a `run:` step | Gate fails |
| A `pull_request_target` job that checks out the PR head with secrets in scope | Gate fails |
| A benign workflow — SHA-pinned, read-scoped, no piped installer | Gate passes |

That last row is not optional. A gate that only proves it can fail passes just as
well when it has been misconfigured to reject everything, and the first person it
blocks will simply switch it off.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
