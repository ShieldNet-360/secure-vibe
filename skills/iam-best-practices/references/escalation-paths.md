# Grants that are administrative without containing a wildcard

Each of these reads as a narrow permission in a policy review and is equivalent to
full control. They are the reason "no `*:*` in the policy" is not a sufficient check.

## Self-granting: the principal can edit its own permissions

| Permission | Why it is admin |
|---|---|
| `iam:PutRolePolicy` / `iam:PutUserPolicy` | Writes an inline policy on itself — including one that allows everything |
| `iam:AttachRolePolicy` / `iam:AttachUserPolicy` | Attaches `AdministratorAccess` |
| `iam:CreatePolicyVersion` | Publishes a new default version of a policy already attached to it |
| `iam:SetDefaultPolicyVersion` | Rolls a customer-managed policy to a permissive earlier version |
| `iam:UpdateAssumeRolePolicy` | Rewrites the trust document so a principal it controls may assume the role |

The tell: any `iam:` write action whose resource is, or can include, the caller's own
role. Scoping the resource to *other* roles does not fix it either — see below.

## Pass-and-run: the principal borrows another role's privileges

`iam:PassRole` alone does nothing. Combined with a service that runs code, it becomes
that role:

| Pairing | Effect |
|---|---|
| `iam:PassRole` + `lambda:CreateFunction` + `lambda:InvokeFunction` | Runs arbitrary code as the passed role |
| `iam:PassRole` + `ec2:RunInstances` | Boots an instance with the passed role's profile, reads its credentials from the metadata service |
| `iam:PassRole` + `glue:CreateJob` / `sagemaker:CreateNotebookInstance` / `datapipeline:*` | Same shape, different compute service |
| `iam:PassRole` + `cloudformation:CreateStack` | Deploys anything the passed role can create |

This is why `iam:PassRole` with `Resource: "*"` is called out separately in the rules:
it converts "can create a Lambda" into "can be any role in the account".

## Delegated creation without a boundary

| Permission | Effect |
|---|---|
| `iam:CreateRole` + `iam:AttachRolePolicy` | Creates a new admin role and assumes it |
| `iam:CreateUser` + `iam:CreateAccessKey` | Mints a fresh identity outside the SSO path |
| `iam:AddUserToGroup` | Joins a group that already has the permissions |

This is exactly the case a **permissions boundary** exists for. Attach a boundary
policy to the delegating role and require, via a condition, that any role it creates
carries the same boundary:

```json
{
  "Effect": "Allow",
  "Action": ["iam:CreateRole", "iam:PutRolePolicy"],
  "Resource": "arn:aws:iam::123456789012:role/team-*",
  "Condition": {
    "StringEquals": {
      "iam:PermissionsBoundary":
        "arn:aws:iam::123456789012:policy/team-boundary"
    }
  }
}
```

The created role's effective permissions become the intersection of its own policy
and the boundary. Without the condition, the delegate can create a role with no
boundary at all — and the delegation is an escalation path.

## Adjacent services that reach IAM indirectly

- **Secrets and parameter stores.** Read access to a secret holding a credential is
  the privilege that credential carries. A tight IAM policy plus a readable secret
  containing an admin key is not tight.
- **CI/CD.** A pipeline that can modify its own workflow definition, and runs with a
  deploy role, can grant itself whatever that role can grant. `cicd-security` covers
  the workflow side.
- **Compute metadata.** Anything that can reach a machine's metadata service reads
  that machine's role credentials — the Capital One shape. `ssrf-prevention` covers
  the reachability half.
- **KMS.** `kms:Decrypt` on the key that protects a datastore is read access to the
  datastore, whatever the datastore's own policy says.

## Kubernetes equivalents

| Permission | Effect |
|---|---|
| `create pods` in a namespace | Runs as any service account in that namespace |
| `escalate` verb on roles | Explicitly permits granting beyond one's own rights |
| `bind` verb on roles | Binds an existing higher-privileged role to a subject |
| `create` on `serviceaccounts/token` | Mints a token for another service account |
| Write access to a mutating webhook config | Intercepts and rewrites every admission request |

`create pods` is the one most often mis-read as a workload permission rather than a
privilege one.

## How to review

1. List the IAM write actions. Any of them, on any resource, is a candidate.
2. List `PassRole` targets and cross-reference the compute services the principal can
   call.
3. Ask whether the principal can create or modify an identity — and if so, whether a
   boundary constrains what that identity may hold.
4. Ask what the principal can read that contains a credential.

A policy passes only if the answer to all four is bounded by something other than
the reviewer's attention.
