# Verifying an Electron finding

Read this when a scan or review has flagged something in an Electron app — an
electronegativity result, a `webPreferences` line, a raw `exec` or
`openExternal` call — and you need to know whether it is real. The rules in
SKILL.md apply while you are writing the main process or the preload; this
applies once something is already flagged.

## Why this class is worth the trouble

Electron ships a Chromium renderer and a Node main process in one application.
The most dangerous misconfiguration is `nodeIntegration: true` with no
navigation guards: it turns any renderer-side bug — XSS in a report or
telemetry view, an open redirect, a deep link — into full host RCE. Every IPC
handler the preload exposes (file write, process exec, `openExternal`, token
access) is then reachable by attacker-controlled renderer code.

AI assistants reach for exactly these shapes: `nodeIntegration: true` because it
makes `require` "just work" in the page, `child_process.exec` with a template
string, `shell.openExternal(url)` with no validation, and hand-rolled token
crypto instead of `safeStorage`.

The renderer is the first untrusted boundary but not the only one. A desktop app
also trusts every server it connects to, and in multi-tenant or cloud-compute
deployments a co-tenant who compromises that server becomes an attacker feeding
your privileged renderer. The worst chain runs the opposite way to the obvious
one: server-controlled content → a navigable preload-bearing window →
`electronAPI` → local RCE.

## 1. Confirm it's real — drive the release build

| Class | Probe | Real hit | False positive |
|---|---|---|---|
| **Renderer → Node** | Load a test page and evaluate `window.require`, `window.process`, `require('child_process').exec(…)` | Any of them resolve — `nodeIntegration: true`, or `contextIsolation` / `sandbox` off | Isolation and sandbox on; the Node calls throw |
| **IPC — path** | Call the exposed `electronAPI` function with `../../etc/passwd` | The main process traverses out of the base directory | Handler resolves and confines the path, then rejects |
| **IPC — shell** | The same function, with `a; id` | The main process spawns it | Handler allowlists the argument and rejects |
| **IPC — openExternal** | The same, with `file:///…` | The main process opens it | Rejected, or the call site is a hard-coded `https:` constant |
| **Token attach** | Have the app call a foreign host | The session token goes out with the request | Host allowlist rejects it |
| **Navigation** | Attempt a `will-navigate` or `window.open` to an external origin | It lands | The nav guard denies by default |

**Probe the release build, not the dev build.** Dev builds legitimately load over
`http://localhost:<port>` with relaxed settings, so a probe against the dev
renderer tells you nothing about what ships. Nor does reading a `webPreferences`
literal in the source: that is a config check, not an exercise of the boundary,
and it says nothing about the window that actually opened. Load a page in the
packaged renderer and call `window.require`.

> Use an inert command for the shell probe (`a; id`). You are proving that the
> argument reaches a shell; it does not need to do anything.

One more false positive worth naming: an intentional `myapp://` OAuth callback.
The control there is `state` / PKCE validation, not the absence of a custom
scheme.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call. Lock the boundary, not the one
constructor that got flagged:

| Assertion | Expected |
|---|---|
| Renderer reaching for `require` / Node | Unavailable |
| Every `BrowserWindow` | `nodeIntegration: false`, `contextIsolation: true`, `sandbox: true`, `webSecurity: true` |
| IPC handlers given traversal, injection, or foreign-host arguments | Rejected |
| Navigation to an external origin | Denied; `setWindowOpenHandler` returns deny |
| Token storage | `safeStorage`, with no `PLAINTEXT:` fallback path |
| One benign in-app action — a valid IPC call, an allowed `https:` open | Still works |

That last row is what keeps the app usable. Every assertion above it passes
cleanly against a build whose IPC surface has been broken for everyone.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
