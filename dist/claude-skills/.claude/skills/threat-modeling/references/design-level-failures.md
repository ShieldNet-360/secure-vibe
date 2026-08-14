# Design-level failures and a worked model

## Why a scanner cannot find these

| The design decision | What the code looks like | Why nothing flags it |
|---|---|---|
| Every tenant's rows in one table, isolation enforced by a `WHERE tenant_id = ?` each query must remember | Correct, parameterized queries | Each query is individually right. The finding is the one that forgets, and it looks like every other query until it runs. |
| Authorization at the gateway, while the service is also directly reachable | A clean handler with no auth code — "the gateway does it" | The handler is not missing a check by its own design. The defect is a network fact stated somewhere else entirely. |
| A credential with no decided lifecycle | `os.environ["API_KEY"]` — textbook | Reading from the environment is the recommended pattern. Nobody decided who issues the value, how it rotates, or what its compromise reaches. |
| A shared queue whose producers are not authenticated | A consumer that trusts `msg.user_id` | The consumer is well-written. Whether that field can be forged is a property of the producer side. |
| A model's output routed into a tool that acts | Ordinary function-call plumbing | The dangerous property is that the caller is a model influenced by untrusted text, which is nowhere in this file. |

The common shape: each artifact is locally correct, and the defect lives in the
relationship between artifacts. That relationship is the design, and the design is what
this skill asks you to write down.

## A worked list

Feature: *a shared team workspace where members upload documents, and a background
worker renders previews.*

**Assets** — document contents (customer data), the workspace membership list, the
storage credentials the worker holds, the render worker's compute.

**Actors** — a workspace member, a member of a *different* workspace, an
unauthenticated visitor, the render worker itself, an administrator.

| Asset | Boundary | Threat | Control | Owner |
|---|---|---|---|---|
| Document contents | Browser → upload API | A member of workspace B reads a document in workspace A by guessing its id | Object-level authorization on every read: the document's workspace must match the caller's session, checked server-side | `auth-security` |
| Document contents | Upload API → object storage | Uploaded file is served back and executes in another member's browser | Store outside the app origin, serve with a non-renderable content type and `Content-Disposition` | `file-upload-security` |
| Storage credentials | Render worker → storage | A malicious document makes the renderer fetch a URL, reaching cloud metadata and stealing the worker's role | Renderer runs with no egress route; renderer identity is scoped to one bucket prefix | `ssrf-prevention`, `iam-best-practices` |
| Render worker compute | Queue → worker | A crafted document makes rendering consume unbounded CPU or memory | Per-job wall-clock and memory limits; the job is killed, not retried forever | `file-upload-security` |
| Membership list | Any authenticated caller → membership API | A member escalates by adding themselves to another workspace | Function-level check that the caller is an admin *of that workspace* | `auth-security` |
| Document contents | Worker → logs | Preview failures log the document body to help debugging | Log a document id and an error class, never content | `logging-security` |

**Assumptions this design rests on** — the upload API is the only writer to the bucket;
the render worker is the only reader of that queue; workspace membership is checked at
the API and never re-derived from a request field; the object-storage bucket is not
public. Each of those is true today and is the kind of statement that quietly stops
being true.

**Blocking versus not** — the cross-workspace read and the credential theft block the
design; they change the data model and the worker's identity, and both are expensive to
retrofit. The log-content row does not block: it is a one-line fix at any point.

Note what the list does *not* contain: how to write the authorization check, which
storage class to use, what the log format is. Those belong to the owner skills. The
list says a control must exist at that crossing and who states it.

## Division of labour

This skill decides **which** controls a design requires. It never says what a control
is — that is the owner's job, and a thinner restatement here would be the version an
agent acts on:

| Decision | Owner |
|---|---|
| Who the caller is; what they may touch; object- and function-level checks | `auth-security` |
| Endpoint controls: schema validation, rate limits, direct reachability | `api-security` |
| How tenant isolation is actually enforced — RLS, schema-per-tenant, partition key | `database-security` |
| What privileges a workload runs with, and escalation paths between them | `iam-best-practices` |
| Where a server-side fetch is allowed to land | `ssrf-prevention` |
| What a model's output may reach, and what a tool call is authorized against | `llm-app-security` |
| What a credential is, and where it may not appear | `secret-detection` |
| What a log record may contain, and what an audit record must | `logging-security` |
| Transport, and the identity mTLS establishes | `protocol-security` |

If a control the design needs has no owner in this table, that is itself a finding
worth stating in the row — it means the design depends on something nobody in the
library will tell the implementer how to build.

## The model-in-the-flow boundary

A component that calls a language model is a trust boundary of the same kind as an
internet-facing endpoint, and it is the one most often left out of a diagram because it
sits in the middle of a system rather than at its edge.

The reason it qualifies: content the model consumes — a retrieved document, a tool
result, a user message — can carry instructions, and the model has no mechanism to
distinguish those from yours. So the model's *output* is attacker-influenced input to
whatever consumes it next. Draw the boundary on the output side, and treat every sink
past it as receiving untrusted data. `llm-app-security` owns what follows from that.
