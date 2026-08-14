# Verifying a frontend-security finding

Read this when a scan or review has flagged a template, a DOM sink, or a
response header and you need to know whether it is real. The rules in SKILL.md
are what you apply while writing the markup; this is what you apply at triage
time, which is why it loads only when you ask for it.

## Why this class is worth the trouble

Escaping is the control. CSP is the defence-in-depth layer that turns one missed
escape into a logged report rather than a stolen session, and Trusted Types goes
further — it moves "did this go through a sanitizer?" from a runtime audit
question to one the browser enforces at the sink.

AI-generated frontends reach for `innerHTML` and `dangerouslySetInnerHTML`
because they are shorter. That habit is where most of these findings come from.

## 1. Confirm it's real — drive the value into the sink

There are two kinds of finding here, and they need different probes.

### Execution findings

Reflected, stored, or DOM XSS: `dangerouslySetInnerHTML`, `v-html`,
`innerHTML =`, `document.write`. Load the page in a headless browser and feed a
live payload through the input the finding names.

| Probe | Real hit | False positive |
|---|---|---|
| `<img src=x onerror=...>` | A callback fires — alert, DOM mutation, network beacon | Output comes back HTML-escaped |
| `"><script>...` | Same | Stripped by the sanitizer |
| `javascript:` in an `href` or `src` | The scheme executes on navigation | Scheme rejected |

**Execution is the signal, not reflection.** Finding your payload in the
response body proves nothing on its own — escaped output looks near-identical in
a grep and is completely inert in a browser.

### Header and attribute findings

A CSP carrying `'unsafe-inline'`, an absent `frame-ancestors`, a missing `integrity=`
on a CDN asset, an `<iframe>` with no `sandbox`, `target="_blank"` without `rel`.

**Fetch the live response; do not read the config.** A header your application
never sets may be added by a proxy or CDN one layer up — and one you can see in
your own code may be stripped there. Real hit only if the *served* response
genuinely lacks the header, or carries a permissive value.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call, but the two levels prove different
things:

| Level | What it asserts |
|---|---|
| Unit | The payload appears **escaped** in the rendered output |
| Integration / headless browser | The payload **never executes** |

For a live XSS finding only the second closes it. Escaped-in-the-DOM and
did-not-execute are separate claims.

Assert both directions:

| Attack input | Expected | Paired benign case |
|---|---|---|
| XSS payload in the flagged field | Escaped in the DOM, no script execution | A normal value still renders |
| Response headers | No `'unsafe-inline'`; `frame-ancestors 'none'` | The app's own scripts still load under the nonce |
| CDN `<script>` / `<link>` | `integrity=` present | The asset still loads |
| `<iframe>` | `sandbox=` present, minimal flags | The frame still does its job |

The benign column is not decoration. A CSP strict enough to block the payload
and strict enough to block your own application's scripts passes the deny check
and breaks the page for every user.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
