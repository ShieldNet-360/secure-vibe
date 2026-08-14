# Verifying an infrastructure-as-code finding

Read this when a scan or review has flagged a Terraform, Pulumi, or
CloudFormation change and you need to know whether it is real. The rules in
SKILL.md apply while you are writing the module; this applies once something is
already flagged.

## Why this class is worth the trouble

IaC mistakes scale. One bad module gets `terraform apply`'d into hundreds of
accounts, and the classes covered here — state-secret leaks, unbounded network
exposure, wildcard IAM, drift — are exactly what CIS and the cloud providers'
own well-architected reviews flag most often.

AI assistants are particularly prone to generating "works on my machine"
Terraform: nothing pinned, local state.

## 1. Confirm it's real — read the resolved plan, not the source

**The source file is not the verdict.** A variable, a module default, or a
default-tags block can flip it in either direction. Run `terraform plan`,
`pulumi preview`, or a CloudFormation change set, and inspect the *resolved*
resource.

> Confirm with a plan, a preview, or `--no-execute-changeset`. Never `apply` to
> find out whether a finding is real.

| Flagged as | What to read in the plan | Real hit | False positive |
|---|---|---|---|
| **Open ingress** | The resolved CIDR on 22 / 3389 / 3306 / 5432 / 1433 / 6379 / 27017 / 9200 / 11211 | Literal `0.0.0.0/0` | Already narrowed — e.g. a documented, hardened bastion on 22 |
| **Public storage** | Bucket ACL and bucket policy | Public ACL or policy | Private, or a genuinely internet-facing CloudFront / ALB / API Gateway / Lambda URL |
| **Unencrypted at rest** | `kms_key_id` on the volume, bucket, or RDS instance | Absent | Present, customer-managed key |
| **Wildcard IAM** | The resolved policy document | `*:*` action on resource | Concrete action and resource ARN |
| **Unpinned provider** | The resolved version constraint | `>= 0`, or unpinned `latest` | Exact, or `~> 5.42` |
| **State** | Backend configuration | Local, or unencrypted | Remote, encrypted, locked, versioned |

**Secrets live in the state file, not the code.** This is the one that reads
clean and is not. Referencing a variable instead of a literal makes the source
look fine while the plaintext value still lands in state — and state is
queryable plaintext to anyone with backend read access. Grep the plan *and* the
state file, not just the `.tf`.

## 2. Fix, then lock it with a policy check in CI

For infrastructure the regression test is policy-as-code: conftest/OPA, checkov,
`trivy config`, or `terraform test`. Assert both directions — the bad config
fails, and a correct one still passes:

| Attack config | Expected | Paired benign fixture |
|---|---|---|
| `0.0.0.0/0` on an admin port | Build fails | A security group scoped to the VPC CIDR passes |
| Volume or bucket with no `kms_key_id` | Fails | CMK-encrypted resource passes |
| Public bucket ACL or policy | Fails | Private bucket passes |
| `Action: "*"` with `Resource: "*"` | Fails | A scoped policy passes |
| Unpinned provider | Fails | `~> 5.42` passes |
| Local or unencrypted state | Fails | Remote encrypted backend passes |

The passing fixture is what proves the rule is exercised rather than merely
broken. A policy that rejects everything, including a correctly hardened
resource, satisfies the deny half and blocks every deploy after it.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
