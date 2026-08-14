# Verifying an error-handling finding

Read this when a scan or review has flagged an error path and you need to know
whether it is real. The rules in SKILL.md apply while you are writing the
handler; this applies once something is already flagged.

## Why this class is worth the trouble

CWE-209 is small text with big impact: it is how an attacker goes from "this
service exists" to "this service runs Spring 5.2 on Tomcat 9 with a PostgreSQL
table called `users` and a column called `email_normalized`". Every extra detail
in an error message lowers the cost of the next attack.

## 1. Confirm it's real — force an error and read the whole response

Send input that throws, then inspect the raw HTTP body *and* the status *and*
the headers.

| Class | Probe | Real hit | False positive |
|---|---|---|---|
| **Stack trace / debug page** | Malformed JSON, or a field of the wrong type | A traceback or the framework debug page in the body | Generic message, stable error code, correlation ID |
| **SQL leakage** | A `'` in a field that reaches the database layer | Constraint text naming the table and column (`…unique constraint "users_email_key"`) | Generic message |
| **Path / host leakage** | A route that 500s | A filesystem path or an internal hostname in the body | Neither appears |
| **Version banner** | Read the response headers | `X-Powered-By`, or a framework version banner | Absent |
| **Schema probing** | An oversized field, then a missing required field | The response varies case by case | Uniform `400` plus a correlation ID, identical across cases |
| **Account enumeration** | Log in with an unknown user, then a known user with the wrong password | Message, status, or response time differs between the two | Identical message, status and timing |

**A generic message in the body is not proof.** Two responses can carry
byte-identical text and still leak, because the difference lives in the status
code or the response time. For the enumeration and schema-probing classes, the
finding is the *difference between* responses, not anything either response says
on its own — so compare them, rather than reading one and calling it clean.

## 2. Fix, then lock it with a regression test

The fix returns a generic body with a stable error code and a correlation ID,
and keeps the detail server-side. Unit or integration is the developer's call.
Assert both directions:

| Case | Expected |
|---|---|
| The forced error | Correct uniform status (`400` / `500`), generic body, correlation ID present |
| The same response, inspected for content | No stack trace, SQL text, filesystem path, hostname or version string |
| Unknown user vs. wrong password | Same message, same status |
| The server-side log or error tracker | **Still receives the full detail**, with secrets and PII redacted |

That last row is the direction people drop, and dropping it is how this fix
overshoots. A handler that returns a bare `500` and records nothing passes every
leak assertion above it and leaves operators unable to debug anything. The
external response gets less; the internal record must keep everything.

Commit it to CI so the sanitiser cannot be silently dropped in a later refactor.
