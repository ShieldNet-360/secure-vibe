# State, backends, and the ports worth failing on

## What is actually in state

Everything the tool manages, in plaintext. Not a subset, not the non-sensitive parts:

- a `random_password` you generated
- an RDS or Redis master credential, even when it came from a variable
- a private key produced by a `tls_private_key` resource
- the full body of any `data` source you read, including a secret you fetched "just
  to reference it"
- every attribute of every resource, including ones the provider marks sensitive

`sensitive = true` marks a value so the CLI prints `(sensitive value)` instead of the
string. It is an **output redaction flag**. It does not encrypt, omit, or otherwise
change what is written to the state file.

The consequence is the access model: whoever can read the backend can read those
secrets. Write the bucket or workspace policy as if it were a secrets vault, because
it is one.

### Reducing what lands there

- Do not create secrets in Terraform. Create the secret in the secret manager and
  have the resource reference it by ARN or name, so the value never enters the graph.
- Prefer a provider that takes a reference (`secret_arn`) over one that takes a
  literal.
- Where a value must be generated, generate it in the secret manager's own rotation
  mechanism rather than in a `random_password` resource.
- Split state so the workspace that holds sensitive resources has a narrower reader
  set than the one holding networking or tagging.

## Backends and locking

| Tool / backend | Locking | Notes |
|---|---|---|
| Terraform `s3` | **S3-native lockfile** (`use_lockfile = true`) on recent versions; DynamoDB table on older ones | Native locking removes the separate table. New stacks should not need `dynamodb_table`. |
| Terraform `azurerm` | Blob lease | Built in. |
| Terraform `gcs` | Object generation | Built in. |
| Terraform Cloud / Enterprise | Managed | Also gives run history and policy checks. |
| Pulumi managed backend | Managed | |
| Pulumi `s3://` | Object-store backed | Pass a KMS key in the URL for encryption at rest. |
| CloudFormation | Managed by AWS | State is service-side; the analogous concern is who may update the stack. |

Whatever the backend: encryption at rest, versioning (so a corrupted or truncated
state can be rolled back), and an access policy that treats reads as sensitive.

### Bootstrap

The bucket and lock mechanism the backend uses cannot themselves live in the state
they provide. The normal resolution is a one-time local backend that is migrated
immediately afterwards, or a small separately-managed bootstrap stack. Either is
fine; leaving the bootstrap state on a laptop is not.

## Ports worth failing a build over when open to `0.0.0.0/0`

| Port | Service |
|---|---|
| 22 | SSH |
| 3389 | RDP |
| 3306 | MySQL / MariaDB |
| 5432 | PostgreSQL |
| 1433 | MSSQL |
| 1521 | Oracle |
| 6379 | Redis |
| 27017 | MongoDB |
| 9200 / 9300 | Elasticsearch / OpenSearch |
| 11211 | Memcached |
| 2375 / 2376 | Docker daemon |
| 5601 | Kibana |

These are worth hard-coding because they are facts about the services, not
organizational policy — a managed database on 5432 open to the internet is the same
finding in every company.

Two of them deserve a note. Redis and Memcached commonly ship with **no
authentication at all**, so exposure is not "weak credentials" but "no credentials".
The Docker daemon ports are root-on-host; `container-security` covers why.

## Module sources

```hcl
# pinned to an immutable commit — the module cannot change under you
module "vpc" {
  source = "git::https://github.com/org/modules.git//vpc?ref=a1b2c3d4e5f6…"
}

# a tag can be moved; a branch changes on every push
module "vpc" {
  source = "git::https://github.com/org/modules.git//vpc?ref=v1.4.0"   # weaker
  source = "git::https://github.com/org/modules.git//vpc?ref=main"     # unpinned
}
```

A module runs with the apply credential. Sourcing one from a repository you do not
control, on a mutable ref, is handing that credential to whoever can push to it —
the same class of exposure `supply-chain-security` covers for package registries,
except no lockfile records what you actually got.

Registry modules (`source = "org/name/aws"`) take a `version` constraint; pin it the
same way you pin a provider.
