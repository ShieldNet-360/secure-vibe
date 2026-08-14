# Verifying an IAM finding

Read this when a scan or review has flagged a policy, a trust document, or a
credential and you need to know whether it is real — not while you are writing
the policy.

## Why this class is worth the trouble

The recurring failure modes are few and they repeat: over-permissive policies
(`*:*`), long-lived access keys checked into git, missing MFA on privileged
accounts, and `AssumeRole` trust policies with no `ExternalId`. These are the
same root causes documented in the Capital One (2019), Verkada (2021), and Uber
(2022) breaches.

## 1. Confirm it's real — simulate, don't eyeball

**A wildcard in the JSON is not proof.** What matters is what the *effective*
policy resolves to once permission boundaries, SCPs, and conditions are applied.
Run the provider's policy evaluator against a concrete resource:

| Provider | Evaluator |
|---|---|
| AWS | `aws iam simulate-principal-policy` |
| GCP | Policy Troubleshooter |
| Azure | `az role assignment list` |

Then read the result for the flagged action:

| Flagged | Action to simulate | Real hit | False positive |
|---|---|---|---|
| **Privilege escalation** | `iam:PassRole`, `iam:CreateAccessKey`, `iam:AttachUserPolicy` | ALLOWED | Denied by a permission boundary, SCP, or `Condition` |
| **Wildcard grant** | `*:*`, or `s3:*` on `*` | ALLOWED | Denied — or an account-scoped read such as `ec2:DescribeRegions` that accepts no resource ARN |
| **Cross-account trust** | `sts:AssumeRole` as the external principal | ALLOWED with no `ExternalId` required | The `ExternalId` condition is enforced |

The alternative probe is to assume the role and attempt the dangerous action for
real.

> Do that only in a sandbox account. Simulation is the default probe precisely
> because it answers the question without performing the action.

For credentials and MFA, check the live fact rather than the document:

- Key age and last use — `aws iam get-access-key-last-used`.
- Whether `aws:MultiFactorAuthPresent` is **actually enforced by a policy
  condition**, not merely toggled on in the directory. This is the trap in the
  credential half of this class: a directory setting that no policy condition
  references stops nothing, and it looks green in every screenshot.

## 2. Fix, then lock it with a regression test

Fix first: pin the action and the `Resource` ARN, add the missing `ExternalId`,
MFA, or session-expiry condition, or swap the long-lived key for a workload
identity.

Then lock it. Unit or integration is the developer's call, but the assertion has
two halves:

| Simulator input | Expected |
|---|---|
| The dangerous action on the flagged resource | DENIED |
| The workload's own legitimate action | ALLOWED |

A policy that denies everything satisfies the first row and takes the service
down. The ALLOW row is what tells you the fix was a narrowing rather than a
blanket deny.

Add a lint over the policy JSON alongside it, failing the build on:

- `Action: "*"` together with `Resource: "*"`
- `iam:PassRole` with `Resource: "*"`
- A cross-account trust policy with no `ExternalId`

Commit it to CI so the guard cannot be silently dropped in a later refactor.
