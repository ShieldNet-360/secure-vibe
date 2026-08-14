# Browser controls — syntax, header matrix, and what each one actually buys

## Safe text binding, per framework

Every one of these escapes for the HTML text context. The raw-HTML sibling next to it
does not.

| Framework | Escaped | Raw HTML (the finding) |
|---|---|---|
| React / JSX | `{value}` | `dangerouslySetInnerHTML={{ __html: … }}` |
| Vue | `{{ value }}` or `v-bind` | `v-html` |
| Svelte | `{value}` | `{@html value}` |
| Angular | `{{ value }}` | `[innerHTML]` without a sanitizer |
| Handlebars / Mustache | `{{ value }}` | `{{{ value }}}` |
| Jinja / Django / Twig | `{{ value }}` | `|safe`, `|raw` |
| Plain DOM | `el.textContent = …` | `el.innerHTML = …` |

Vue uses `{{ }}` for interpolation, not `{ }` — the single-brace form is JSX and
Svelte. Getting this wrong produces a template that renders the literal braces.

## CSP: strict versus host-allowlist

```
# host-allowlist policy — every same-origin script is trusted
script-src 'self' https://cdn.example.com

# host-allowlist wearing a nonce — 'self' still trusts every same-origin script
script-src 'self' 'nonce-r4nd0m'

# strict — the nonce is the only trust root
script-src 'nonce-r4nd0m' 'strict-dynamic'; object-src 'none'; base-uri 'none'
```

`'strict-dynamic'` lets a nonce-trusted script load further scripts, which is what
makes the pattern workable with bundlers and third-party loaders. When it is present,
host expressions and `'self'` are *ignored* by supporting browsers — keep them only
as a fallback for very old ones, and know they are not doing anything on modern ones.

The nonce must be a fresh unpredictable value per **HTTP response**, generated with a
CSPRNG. A value baked into a template, cached with the page, or reused across
requests provides no protection at all: an injected script can simply carry it.

`upgrade-insecure-requests` is a migration aid for a site with legacy `http://`
references, not a baseline directive. It rewrites those requests to HTTPS, which
silently breaks any resource that genuinely only exists over HTTP. Fix the URLs
instead where you can.

## Response headers

| Header | Value | Notes |
|---|---|---|
| `X-Content-Type-Options` | `nosniff` | Narrows type sniffing, mainly for script-like and style destinations. Not a general "untrusted bytes cannot execute" switch. |
| `Referrer-Policy` | `strict-origin-when-cross-origin` or stricter | This **is** the modern browser default. `no-referrer-when-downgrade` is weaker than doing nothing. |
| `Permissions-Policy` | deny unused features | `camera=(), microphone=(), geolocation=()` |
| `Strict-Transport-Security` | `max-age=63072000` | See below before adding tokens. |
| `Cross-Origin-Opener-Policy` | `same-origin` | Severs the opener relationship, including for `window.open()` where `rel=noopener` does not apply. |
| `Cross-Origin-Resource-Policy` | `same-origin` / `same-site` | On **your** resources, declaring who may embed them. |
| `Cross-Origin-Embedder-Policy` | `require-corp` | Conditional — see below. |

### HSTS tokens are not free

`includeSubDomains` applies HSTS to every subdomain, including ones you forgot about.
A subdomain that does not serve HTTPS becomes unreachable, and the browser will keep
enforcing it for `max-age` regardless of what you change server-side.

`preload` does **not** enrol the domain in anything. It marks the domain as eligible
for the HSTS preload list, which is a separate submission process with its own
criteria — and removal from that list is slow. Emit it only when the organization has
made that commitment for the registrable domain deliberately.

### COOP, COEP and CORP are not one decision

- **COOP** is the one to reach for by default. `same-origin` prevents a cross-origin
  opener from keeping a handle on your window, which covers XS-Leaks and the
  `window.open()` case that a per-link `rel=noopener` cannot.
- **CORP** goes on resources you serve, saying who may embed them. Low risk to add.
- **COEP: require-corp** is the conditional one. It requires every cross-origin
  subresource to opt in via CORP or CORS, so enabling it breaks third-party
  resources that have not. Turn it on when you actually need cross-origin isolation
  (`SharedArrayBuffer`, high-resolution timers), not as general hardening.

## `target="_blank"`

Modern browsers apply `noopener` implicitly to `target="_blank"`, so the historical
rule is largely obsolete. Adding `rel="noopener"` explicitly is still reasonable for
older engines. `noreferrer` is a *different* control — it suppresses the `Referer`
header — and is not required for opener isolation; add it when you also want referrer
suppression.

For anything stronger, `Cross-Origin-Opener-Policy` is the document-level answer.

## Trusted Types

Two directives, and only using both gives the guarantee:

```
Content-Security-Policy:
  require-trusted-types-for 'script';
  trusted-types app-sanitizer;
```

`require-trusted-types-for 'script'` makes DOM sinks — `innerHTML`, `script.src`,
`eval` and their relatives — refuse a plain string. `trusted-types` names which
policies may be created. Without the second directive, code under pressure to make
violations go away can create a policy that returns its input unchanged, and the
enforcement becomes decorative. The specification calls out exactly this: a
pass-through default policy defeats the mechanism.

Support is now broad enough that "where browser support allows" understates it, but
the enforcement is still per-browser — treat it as defence in depth on top of
escaping, not a replacement for it.

## Browser-extension CSP

Manifest V3 does **not** permit `'unsafe-eval'` in `extension_pages`; Chrome rejects
the manifest. WebAssembly is separately gated behind `'wasm-unsafe-eval'`.

The real escape hatch is a **sandboxed page**: declared in the manifest's `sandbox`
section, given its own CSP, and isolated from the extension APIs. Code needing
eval-like behaviour goes there and communicates with the extension by `postMessage` —
with the origin and schema checks that implies.
