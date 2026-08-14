# Verifying a mobile-security finding

Read this when a scan or review has flagged a manifest entry, a stored
credential, a TLS path, or an exported component in an Android or iOS app. The
rules in SKILL.md apply while you are writing the code; this applies once
something is flagged.

## Why this class is worth the trouble

Mobile findings split cleanly into **what is in the binary** — secrets, debug
flags, exported components, pinning — and **what happens at runtime** — TLS
trust, keychain access, biometric binding. Each half needs a different probe,
which is why triage here is more than reading a diff. OWASP MASVS v2 gives the
testable controls; the MASTG is the procedural test guide.

AI assistants generate the same handful of defects here with some regularity:
`allowBackup=true`, no ProGuard, API keys parked in `strings.xml`, and iOS code
that calls `SecCertificateCreateWithData` and then verifies nothing. Expect the
flagged line to be one of those.

## 1. Confirm it's real — probe the built app, not the source tree

| Class | Probe | Real hit | False positive |
|---|---|---|---|
| **Hard-coded secret** | `strings` or `grep -r` the built `.apk` / `.ipa`, plus `strings.xml`, `BuildConfig`, `Info.plist` | A live API, signing, or backend key is present | A public read-only ID — analytics key, public DSN — which is meant to be in the binary |
| **Plaintext storage** | On-device, pull `SharedPreferences` and app files (Android) or read `UserDefaults` / plist / a Keychain dump (iOS) | The token or PII is readable in clear | The value is ciphertext, or held in the Keystore / Keychain |
| **Missing pinning / cleartext** | Run the app through an intercepting proxy presenting an untrusted CA | Traffic decrypts anyway, or `NSAllowsArbitraryLoads` / cleartext-to-arbitrary-host is set | Pinning rejects the proxy and the connection fails |
| **Exported component / deep link** | Fire the intent from another app (`am start`), or open `myapp://…` | It performs an action without the caller holding a permission, or without a scheme / `state` check | The component is `exported="false"`, or the intent filter is restricted and `state` is verified |

> Probe a build you control on a test device. A `SharedPreferences` pull or a
> Keychain dump reads real credentials — never run one against a colleague's or
> a customer's handset.

**Reading the manifest tells you a component is declared exported; firing the
intent tells you what it does.** The same gap runs through every row: a pinning
module present in code proves nothing until the proxy fails to decrypt, and an
ATS exception in `Info.plist` is a claim about configuration, not about traffic.

**Confirm against the release build.** Debug variants are legitimately
debuggable and legitimately chatty, so a finding reproduced only on a debug
build is a false positive by definition.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call. Assert both directions:

| Attack input or check | Expected | Paired benign case |
|---|---|---|
| Search the built bundle for the key | Absent | A public analytics ID or DSN is still allowed through |
| Read the stored credential back | Ciphertext, or a Keystore / Keychain handle — never plaintext | The app still reads its own value correctly |
| Config assertion on ATS / cleartext | `NSAllowsArbitraryLoads` and cleartext-to-arbitrary-host disabled | A scoped `NSExceptionDomains` host, if one is documented, still passes |
| Config assertion on components | Flagged component is `exported="false"`, or its scheme and `state` are validated | A legitimately exported activity with a guarded intent filter still passes |
| Pinning configured for the operator's own backend | Present | A normal request to that backend still completes |

The benign column is what stops the fix from shipping a broken app: a build
that rejects every certificate, or an activity locked down until the deep link
no longer opens, passes every deny assertion and fails the product.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
See the `security-regression-tests` skill for the general shape of this step.
