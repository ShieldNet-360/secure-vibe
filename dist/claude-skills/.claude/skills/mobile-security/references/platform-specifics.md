# Platform specifics

## Credential storage

### Android

```kotlin
val masterKey = MasterKey.Builder(context)
    .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
    .setUserAuthenticationRequired(true)      // gate on biometric/device credential
    .build()

EncryptedSharedPreferences.create(
    context, "secure_prefs", masterKey,
    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM,
)
```

Keys land in the Keystore, and on devices with a StrongBox or TEE the private key
material never enters app memory. That is the property worth having: the app can
*use* the key without being able to *export* it.

### iOS accessibility classes

| Class | Available | Use when |
|---|---|---|
| `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` | Device unlocked, this device only | Default. The value is never needed while the screen is locked. |
| `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` | After first unlock since boot | Background refresh, push handling, anything that runs while locked. |
| `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly` | Only with a passcode set | Strongest; the item is deleted if the user removes the passcode. |

Always the `ThisDeviceOnly` variant for credentials — the others migrate through
encrypted backups to a new device.

Biometric binding:

```swift
let access = SecAccessControlCreateWithFlags(
    nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
    .biometryCurrentSet, nil)      // invalidated when the enrolled set changes
```

`.biometryCurrentSet` rather than `.biometryAny`: adding a fingerprint or face
invalidates the item, so an attacker who enrols their own biometric on an unlocked
device cannot reach it.

## Manifest attributes worth failing a review over

| Attribute | Safe value | Note |
|---|---|---|
| `android:exported` | `false` unless deliberate | Mandatory with an intent filter since API 31 |
| `android:allowBackup` | `false` for apps holding credentials | Or exclude paths via `android:dataExtractionRules` (API 31+) / `fullBackupContent` |
| `android:debuggable` | absent in release | Present means `run-as` and a debugger attach on any device |
| `android:networkSecurityConfig` | present, cleartext denied | Per-domain exceptions only |
| `android:usesCleartextTraffic` | `false` | Superseded by the network security config where both appear |
| `android:autoVerify` on an App Link filter | `true` | Without it the link is a claimable custom scheme |

`dataExtractionRules` replaced `fullBackupContent` for API 31+ and covers both cloud
backup and device-to-device transfer; older projects often still declare only the
latter.

## Certificate pinning, and its rotation cost

```kotlin
// OkHttp — note two pins: current and next
val pinner = CertificatePinner.Builder()
    .add("api.example.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
    .add("api.example.com", "sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=")
    .build()
```

Pin the **public key** (SPKI hash), not the certificate: the key survives certificate
renewal, so a routine renewal does not brick the app.

Before shipping a pin, decide all four:

1. Which backup pin covers the next certificate or CA.
2. What the pin's expiry is and who is reminded before it.
3. How a bad pin is disabled without a store release — a server-driven config the app
   reads *before* pinning applies, or a versioned pin set fetched over a separately
   trusted channel.
4. What the app does when pinning fails: fail closed, or degrade to a limited mode.

A pin with none of these is an outage waiting on a certificate renewal, and the
recovery path is a store review.

## Deep links

**Android App Link** — the `autoVerify` attribute plus a hosted
`/.well-known/assetlinks.json` naming the package and signing-certificate
fingerprint. Without both halves the filter degrades to a normal scheme any app may
also claim.

**iOS Universal Link** — the `applinks` associated-domains entitlement plus a hosted
`/.well-known/apple-app-site-association`. Same shape: the domain proves the
association.

A custom scheme has no ownership proof at all. It is fine as a fallback and never as
the security boundary — an auth callback arriving over one still needs its `state` or
PKCE check verified against a value the app generated.

## Screen capture

```kotlin
window.setFlags(WindowManager.LayoutParams.FLAG_SECURE,
                WindowManager.LayoutParams.FLAG_SECURE)
```

Excludes the window from screenshots, screen recording, and the recents thumbnail.

iOS has no equivalent flag. The system snapshots the screen when the app moves to the
background, so cover it in `sceneWillResignActive` and remove the overlay in
`sceneDidBecomeActive`.

## React Native and Flutter

The wrapper does not change what is in the package.

- A **React Native** JS bundle ships inside the APK/IPA and is readable; Hermes
  bytecode is a decoding step, not encryption. A key in JS is a key in the package.
- A **Flutter** AOT binary keeps its string literals. `String.fromEnvironment` values
  passed at build time are compiled in and extractable.
- Storage plugins vary: some map to Keystore and Keychain, some fall back to a
  file or plain preferences on one platform. Read the plugin's platform
  implementation before treating it as hardware-backed.
- Pinning usually has to be configured in the native layer or a networking plugin —
  the Dart or JS HTTP client may not honour a platform-level configuration.

The rule that follows: for anything that must be hardware-backed or pinned, verify at
the native layer rather than trusting the cross-platform API's name.
