# Platform settings

Setting names and platform limits move. Check any key here against the documentation
for the provider and IaC provider version you are on before relying on it; the
invariants in `SKILL.md` are what does not change.

## HTTP trigger authentication

| Platform | Where | Unauthenticated setting | Notes |
|---|---|---|---|
| Lambda Function URL | `AWS::Lambda::Url` → `AuthType`; Terraform `aws_lambda_function_url` → `authorization_type`; CLI `--auth-type` | `NONE` | The two values are `AWS_IAM` and `NONE`. A Function URL takes **no** Cognito or Lambda authorizer — those are API Gateway features. To authenticate any other way, front the URL with API Gateway or CloudFront, or authenticate inside the handler. |
| API Gateway | Method authorization / route authorizer | No authorizer attached | Where the Cognito, JWT and Lambda-authorizer options actually live |
| GCP Cloud Functions / Cloud Run | `--allow-unauthenticated`, or an IAM binding granting the invoker role to `allUsers` | either of those | The invoker role differs between the 1st-gen product and the 2nd-gen one that runs on Cloud Run — check which generation you are deploying |
| Azure Functions | HTTP trigger `authLevel` | `anonymous` | The other levels are function-key and admin-key based, which is shared-secret authentication rather than caller identity |

Two consequences worth stating. A Function URL set to `AWS_IAM` still needs the
matching resource-policy grant to the caller — the auth type says *how* to
authenticate, not *who* may invoke. And a resource policy granting
`lambda:InvokeFunction` or `lambda:InvokeFunctionUrl` to `Principal: "*"` makes the
function world-invokable regardless of the auth type; that grant is what an
`aws lambda add-permission` in a deploy script produces.

## Environment variables and secrets

Lambda encrypts environment variables at rest, and `kms_key_arn` on
`aws_lambda_function` selects a customer-managed key for that encryption. What it does
**not** do is hide the value: the runtime receives the variables in cleartext, and any
principal able to read the function's configuration through the control-plane API gets
them back in cleartext too. The value is also cleartext in the rendered template and in
Terraform state, which `iac-security` treats as a secret store for exactly this reason.

So `kms_key_arn` answers "who can read the stored bytes", not "who can read the
secret". The two mechanisms that answer the second question:

- Fetch from a secret manager during initialisation and cache in a module global with
  a TTL. This is the common case and it is why the caching rule exists — an
  uncached fetch runs on every invocation and costs both latency and API quota.
- Store ciphertext in the variable and decrypt in the handler with a KMS call. The
  environment then holds nothing usable.

Note that a CloudFormation dynamic reference such as `{{resolve:secretsmanager:...}}`
resolves at **deploy** time and writes the resolved plaintext into the function's
configuration — it produces precisely the finding it looks like it avoids. Lambda has
no native "reference a secret at runtime" syntax for environment variables the way ECS
task definitions do.

A VPC-attached function reaching a secret manager needs a route: a NAT gateway, or an
interface VPC endpoint for the service (`com.amazonaws.<region>.secretsmanager`, and
gateway endpoints for S3 and DynamoDB). Without one the initialisation hangs until the
timeout, which is the usual reason a working function breaks the moment it is put in a
subnet.

## Concurrency

| Setting | What it does | Cost direction |
|---|---|---|
| **Reserved** concurrency | Caps parallel executions for this function, and carves that share out of the account's shared pool | Bounds spend — the denial-of-wallet control |
| **Provisioned** concurrency | Pre-initialises N environments so they are warm | *Increases* spend; you pay for the environments whether or not they are invoked |

Reserved concurrency is zero-sum across the account: the platform refuses to let the
unreserved pool drop below a floor, so applying a reservation uniformly across many
functions eventually fails, and it can throttle functions that have no reservation of
their own. Setting reserved concurrency to `0` is also the documented way to disable a
function without deleting it — useful during an incident.

## Retries, failure destinations, and idempotency

Asynchronous invocation (the default for S3, EventBridge and SNS triggers) is retried
by the platform on failure. The knobs:

- `MaximumRetryAttempts` and `MaximumEventAgeInSeconds` on the event-invoke config
- An on-failure **destination**, or a dead-letter queue, so the exhausted event lands
  somewhere a person can look
- For SQS event sources, `ReportBatchItemFailures` so one bad message does not force
  the whole batch to be redelivered

Because retries are automatic, the handler must be idempotent for any side effect that
matters — a charge, an email, a write. The message id or an event id makes a
deduplication key.

## Ephemeral storage

`/tmp` is the writable path. Its size is configurable per function above a default
floor, and — the part that matters for security rather than capacity — it belongs to
the execution environment, not the invocation. Everything written there persists until
the environment is recycled, and is visible to every subsequent invocation the
environment serves.

The pattern that follows:

```python
import tempfile, shutil

def handler(event, context):
    workdir = tempfile.mkdtemp(dir="/tmp")     # unique per invocation
    try:
        ...
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
```

Unbounded writes exhaust the volume and fail every later invocation in that
environment, which presents as intermittent failures on a subset of traffic.

## Package type determines what applies

Several controls exist for one package type and not the other:

| Control | Zip package | Container image |
|---|---|---|
| **Code signing** (AWS Signer / `CodeSigningConfig`, `code_signing_config_arn`) | Yes | **No** — code signing covers `.zip` deployment packages only. Container images use registry-side signing and digest pinning instead |
| **Digest pinning** | n/a | Pin `image_uri` by digest rather than a mutable tag. Note that Lambda resolves the image to a digest at function create/update and pins it thereafter, so the exposure window is at deploy time rather than continuous |
| **Layers** | Yes | n/a — a layer is arbitrary code attached by ARN, often from an account you do not control, executing inside your function's role. Treat a third-party layer ARN as a dependency |

## Runtime lifecycle

Managed runtimes reach end of support, after which the provider first blocks updates
and eventually blocks invocations. A function generated onto a runtime that is already
past support is a finding at the moment it is written, not later.

## Tracing

Distributed tracing is worth enabling, with one caveat the observability guidance
usually omits: trace segments and annotations capture request metadata, and
instrumented SDK calls can record parameters. Turning tracing on adds a place for
secrets and personal data to land, under `logging-security`'s redaction policy rather
than outside it.

The one trace metric with a direct security reading is the **throttle count** — it is
the denial-of-wallet signal, and it is the alarm worth wiring first.
