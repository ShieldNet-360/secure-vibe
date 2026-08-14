# Verifying a logging-security finding

Read this when a scan or review has flagged a logger call, a redactor, or a log
sink and you need to know whether it is real. The rules in SKILL.md apply while
you are writing the logging code; this applies once something is flagged.

## Why this class is worth the trouble

Logs are the most common place secrets end up in plain text — request dumps,
exception traces, debug prints, third-party SDK telemetry. This skill sits
between `secret-detection` (which scans source) and `error-handling-security`
(which sanitises the external response), and logs bleed in both directions.

The audit-trail half carries its own weight: SOC 2 CC7.2, PCI-DSS 10,
HIPAA §164.312(b) and ISO 27001 A.12.4 all require those records, so a missing
audit event is a compliance finding as well as a security one.

## 1. Confirm it's real — exercise the path, then read the emitted log

Drive the code path with marked sensitive input, then inspect what actually
reached the sink.

| Class | Probe | Real hit | False positive |
|---|---|---|---|
| **Secret / PII leak** | Send a marked password, bearer token, API key, SSN-like or full-PAN value, or an email through the path, then grep the sink output | The value appears verbatim | Already redacted (`***` or hashed), or a known-safe ID such as a `req_` correlation ID that only looks like a token |
| **Log injection (CWE-117)** | Send a value carrying `\n`, `\r`, CRLF, or ANSI escapes | A forged second log line lands, or fields are spoofed | Escaped and collapsed onto one line |
| **Error path** | Trigger an exception and read the error / stack log | Sensitive data in the trace | The trace is redacted like everything else |
| **Audit coverage** | Perform a login failure, password or role change, or a data export | No record is written | The event lands with its expected fields |

> Probe with **marked test values, never a live credential.** If the path leaks,
> your probe has just written a real secret into the log you are investigating
> — and into whatever shipper and central store sit behind it.

**Grep the sink, not the source.** A redactor that is configured is not a
redactor that ran. The only evidence is the bytes that reached the file, stdout,
or shipper — a rendered or assembled string can carry PII straight past a
field-name matcher, and a happy-path line that looks clean says nothing about
what the exception handler dumps.

**Audit coverage inverts the signal.** For every other row above, a real hit is
something appearing in the log. Here the finding is an *absence*: you performed
the security-relevant action and no record exists.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call. Capture the logger output in the
test and assert both directions:

| Attack input | Expected | Paired benign case |
|---|---|---|
| Message carrying a password / token / API key field | Absent or redacted from the captured output | An ordinary message still logs, with its fields intact |
| CRLF- or ANSI-laced user string | Collapses to a single escaped line | A multi-line-free normal value still renders readably |
| Login failure, role change, data export | The audit record is emitted, with its expected fields | Routine traffic does not flood the audit sink |
| A `req_` correlation ID | Not over-redacted | Still present and usable for tracing |

The benign column is not padding. A redactor that drops every message passes the
leak assertions perfectly and destroys your observability; a sanitiser that
strips all punctuation passes the injection assertion and mangles legitimate
user input. Assert that normal logging still works.

Commit it to CI so the redactor, the sanitiser, and the audit call cannot be
silently dropped in a later refactor. See the `security-regression-tests` skill
for the general shape of this step.
