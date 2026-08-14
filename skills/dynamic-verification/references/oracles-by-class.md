# Oracles by vulnerability class

Read this when you have a candidate and need to know which probe proves it. The
rules in SKILL.md tell you how to judge a result; this tells you what to send and
what counts as proof for each class.

## Before anything else

Active probing *is* attack traffic. The rules in SKILL.md are binding, and two of
them decide whether you send at all:

> **Authorization first.** Only probe a target the user has explicitly authorized
> you to test. If you are not sure it is in scope, ask before firing — never probe
> production, a shared environment, or a third party on your own initiative.

> **Stay in scope, prefer dry-run.** Confine probes to the exact hosts and
> endpoints the user named. Do not pivot, escalate, or exfiltrate. When in doubt,
> build the payload and show the *plan* rather than sending it.

SecureVibe gives you the candidate and the oracle knowledge. **You run the probe**,
with your own tools. The binary never sends attack traffic — so the request is
yours, and the safety is yours too.

## The two primitives

| Primitive | What it does | Covers |
|---|---|---|
| **`http_probe`** | Sends one request you crafted (`url`, `method`, `headers`, `body`, `follow_redirects`) and returns `status` / `headers` / `body` / `elapsed_ms` | Response and timing oracles |
| **`oob_listener`** | `allocate` returns a callback URL + token; `poll` returns the hits it received | Blind / out-of-band oracles |

`http_probe` is scope-gated. Out of scope or unconfigured, it returns a `plan` with
`sent: false` and sends nothing.

> A dry-run plan is **not** a refutation. Nothing was sent, so nothing was tested.

## Oracle by class

| Class | Probe | Confirmed when |
|---|---|---|
| **ssrf** | `oob_listener.allocate` → put the callback URL in the parameter → `http_probe` the endpoint → `poll` | The listener receives a hit |
| **ssrf** (reflected variant) | Point at a cloud-metadata address | An internal signature appears in the body |
| **sqli** | `http_probe` a time-based payload (`SLEEP` / `pg_sleep` / `WAITFOR`) — send a baseline request first | A re-confirmed `elapsed_ms` delta over baseline |
| **xss** (reflected) | `http_probe` a marker | It returns **unescaped in an executable context** AND no `Content-Security-Policy` blocks it |
| **xss** (execution-proof or DOM) | Your **own headless browser**, or read the client-side JS and trace source → sink | The JS actually fires |
| **redirect** | `http_probe` with `follow_redirects: false` and an attacker URL | A `3xx` whose `Location` leaves for the attacker host — not same-origin, not relative |
| **path-traversal** | `http_probe` climbing to `/etc/passwd` or `win.ini`, with encoding bypasses | A system-file **content signature** (`root:…:0:0:`, `[fonts]`) |
| **command-injection** | Blind: `oob_listener` + an out-of-band `curl` callback in the payload. Otherwise a time-based `sleep` via `http_probe` | A listener hit, or a re-confirmed latency delta |
| **ssti** | `http_probe` template arithmetic in each engine's delimiters (`{{7*7}}`, `${7*7}`, `<%= 7*7 %>`) | The body shows the **product** as a standalone number and the raw expression is gone |
| **xxe** | `oob_listener` + an XML body whose external entity points at the callback URL → `http_probe` → `poll` | The listener receives a hit |

## Three signals that look like proof and are not

**A bare `200` or `404` on path traversal.** Status tells you the request was
handled, not that a file was read. Pin the verdict to a content signature.

**Reflection on XSS.** `http_probe` proves the marker came back. It does not prove
it executed. A marker returned **HTML-escaped** means output encoding is working —
that is a refutation, not a finding. DOM XSS never reaches the server response at
all; it flows client-side through `location.hash` → `innerHTML`, so a probe of the
response cannot see it.

**A single slow response on a timing oracle.** One slow request is noise. Send a
baseline, then re-confirm the delta, before you call it.

## What a verdict is for

A **confirmed** verdict is reproducible evidence to attach to the fix. A **refuted**
verdict lets you drop a candidate without spending review time on a non-issue. Both
are worth recording; a candidate left in "maybe" costs the most.

When a verdict turns out wrong — a "confirmed" that is actually benign, or a
refutation that later proves exploitable — that is knowledge the skill is missing.
Record it with `propose_skill_update`, with the evidence.
