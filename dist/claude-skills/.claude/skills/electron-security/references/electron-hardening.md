# Electron hardening — version gates and exact settings

Check the app's Electron major before applying any of this. The defaults moved, and
a rule written against an old default reads as a finding on a modern app.

## Window options: what is already the default

| Option | Safe value | Default since |
|---|---|---|
| `nodeIntegration` | `false` | long-standing |
| `contextIsolation` | `true` | Electron 12 |
| `sandbox` | `true` | Electron 20 |
| `webviewTag` | `false` | long-standing |
| `webSecurity` | `true` | always |
| `allowRunningInsecureContent` | `false` | always |

So on a current Electron, the finding is a line that sets one of these to the unsafe
value — not the absence of a line setting it to the safe one. Writing them
explicitly is still reasonable as documentation and as protection against a future
default change; it is just not what makes the app safe.

### The sandbox / preload coupling

With `sandbox: true`, the preload runs in a sandboxed context with a polyfilled
module subset — `require` resolves only a small set (`electron`, `events`, `timers`,
`url`). A preload that needs `fs`, `child_process` or an npm package will throw.

The correct fix is to move that work into the main process behind a narrow IPC
handler, not to set `sandbox: false`. A `sandbox: false` introduced "so the preload
works" is one of the most common ways an app loses this boundary.

## Fuses

Fuses are flipped at **package time**, in the binary, not at runtime. They cannot be
changed by configuration in the shipped app, which is what makes them worth setting.

| Fuse | Set to | Why |
|---|---|---|
| `RunAsNode` | **disabled** | Otherwise `ELECTRON_RUN_AS_NODE=1 ./YourApp` runs your signed binary as a plain Node process. Every renderer control is bypassed; the attacker inherits your code signature. |
| `EnableNodeCliInspectArguments` | **disabled** | Otherwise `--inspect` attaches a debugger to the main process. |
| `EnableNodeOptionsEnvironmentVariable` | **disabled** | Otherwise `NODE_OPTIONS=--require ./evil.js` injects code at startup. |
| `EnableCookieEncryption` | enabled | Encrypts the cookie store at rest. |
| `OnlyLoadAppFromAsar` | enabled | Forces load from the packaged asar, closing the "drop a loose file next to the binary" path. |
| `EnableEmbeddedAsarIntegrityValidation` | enabled | Validates the asar has not been modified. **macOS and Windows only.** |

Set them with `@electron/fuses` in the packaging step, or through the equivalent
electron-builder / Forge configuration. `electronegativity` will not see them — they
live in the binary, not the source — so check the packaging config separately.

## `safeStorage` backends

`safeStorage.encryptString` delegates to the OS:

| Platform | Backend |
|---|---|
| macOS | Keychain |
| Windows | DPAPI |
| Linux | `kwallet` / `gnome-libsecret` **if a keyring is available** |

On Linux with no keyring, it falls back to a **`basic_text`** backend that uses a
fixed, well-known key. Encryption still "succeeds" and the ciphertext is not
confidential.

```js
if (!safeStorage.isEncryptionAvailable()) {
  // do not store the token; prompt, or degrade to session-only memory
}
// Electron ≥ 29 also exposes the backend name on Linux:
safeStorage.getSelectedStorageBackend()   // 'basic_text' means no real protection
```

Handle the unavailable case explicitly. Silently writing a `basic_text`-"encrypted"
refresh token to disk is worse than not persisting it, because the code reads as if
it were protected.

## `<webview>` when it cannot be avoided

`webviewTag: false` is the default and the right answer. Where a `<webview>` is
genuinely required, harden it at attach time — the tag's own attributes are set by
whatever rendered it, so the main process has to overwrite them:

```js
app.on('web-contents-created', (_e, contents) => {
  contents.on('will-attach-webview', (event, webPreferences, params) => {
    delete webPreferences.preload          // strip any preload the tag asked for
    webPreferences.nodeIntegration = false
    webPreferences.contextIsolation = true
    if (!isAllowedOrigin(params.src)) event.preventDefault()
  })
})
```

## `@electron/remote`

The `remote` module was removed from Electron core in v14. The `@electron/remote`
package restores it as an add-on. It works by proxying main-process objects into the
renderer, which is precisely the boundary the rest of this skill exists to keep — a
renderer holding a remote `BrowserWindow` or `app` object has main-process reach.

Treat its presence in `package.json` as a finding, and replace each use with a
narrow, validated IPC handler.
