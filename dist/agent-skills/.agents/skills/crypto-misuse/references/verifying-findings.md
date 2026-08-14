# Verifying a cryptographic-misuse finding

Read this when a scan or review has flagged a hash, cipher, key, or comparison
and you need to know whether it is real. The rules in SKILL.md apply while you
are writing the code; this applies once something is already flagged.

## Why this class is worth the trouble

The recurring failure modes are few and well documented: a fast hash used for
passwords (CWE-916), a predictable RNG used for tokens (CWE-338), a broken cipher
or mode (CWE-327), and a non-constant-time comparison of secrets (CWE-208). NIST
SP 800-131A is the authoritative deprecation roadmap; the OWASP Cryptographic
Storage Cheat Sheet is the practical companion.

## Which revision of a standard to enforce

Cryptographic guidance moves, and it moves through drafts before it lands.
**Enforce minimums from the latest *final* publication.** Check the newer drafts
and transition notices too, but report what they change as a separate,
non-blocking note — unless organizational policy has adopted them early.

A finding must not become blocking because a draft appeared. The reverse also
holds: a parameter that a final publication has already retired is a real finding
even if the code matched the guidance on the day it was written.

AI assistants tend to mirror whatever crypto example was popular on Stack
Overflow circa 2014, which means a great deal of `sha256(password)` and AES-CBC
with manual padding.

## 1. Confirm it's real — inspect the values, not the behaviour

Rule out the known false positives first: MD5 or SHA-1 used for ETags,
deduplication, cache keys or fixture fingerprints; known-answer test vectors,
which hardcode keys and IVs on purpose and belong in `tests/`; and documented,
flagged legacy interop. Then read the primitive at the call site and prove the
weakness.

| Class | Probe | Real hit | False positive |
|---|---|---|---|
| **Cipher mode** | Encrypt a repeated plaintext and compare ciphertext blocks | Identical blocks repeat — ECB | AEAD (AES-GCM, ChaCha20-Poly1305), output differs |
| **IV / nonce / salt** | Trace the value across successive calls | Static, hardcoded, or reused under the same key | Freshly generated per operation |
| **Digest choice** | Read the algorithm at the call site | MD5 or SHA-1 for a signature, certificate, password, or MAC | The same digest in an annotated non-security use |
| **Password storage** | Follow what actually gets stored | A fast hash such as `sha256(pw)`, no per-user salt, or a bcrypt call taking unbounded input (silent truncation past 72 bytes) | A password-specific KDF — Argon2id, scrypt, bcrypt, PBKDF2 — with a per-password random salt |
| **Key / RNG source** | Trace where the key or token bytes come from | A literal key, `Math.random()` / `random` / `rand()` / `math/rand`, or a key below the current floor | A CSPRNG, a key from a secret store, sizes at or above the floor |
| **Secret comparison** | Read the comparison of the secret, MAC, or token | `==`, `===`, `strcmp`, `bytes.Equal` | A constant-time helper |

**Broken crypto produces correct-looking output, which is why no functional test
will ever catch it.** ECB encrypts and decrypts perfectly. A hardcoded IV
round-trips perfectly. `sha256(password)` accepts the right password and rejects
the wrong one. `==` on a MAC returns exactly the right boolean. Every one of
these passes its unit tests while providing none of the property it was chosen
for — so the probe has to look at the values the primitive produces, not at
whether the feature works.

> These probes need only a scratch key and a repeated plaintext. Do not decrypt
> production ciphertext or exercise a live key to demonstrate a mode weakness;
> the signal is a repeated ciphertext block or a static nonce, and neither
> requires real data.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call. Assert both directions — the weak
construction is gone **and** the correct input still verifies:

| Assertion | Expected |
|---|---|
| Encrypt the same plaintext twice | Different ciphertext each time — a fresh random IV or nonce |
| Algorithm and mode | Resolved from an allowlist: AEAD, no ECB, no DES or RC4 |
| Password verification | Routed through the slow KDF with a per-user salt |
| Key loading | From a secret store, never a literal, and meeting the size floor |
| Secret comparison | Routed through the constant-time helper |
| The benign case | The correct key, password, MAC and signature still verify |

That final row is not padding. A crypto fix is very easy to land in a state where
nothing verifies at all, and a test suite that only asserts the weak path is gone
will report green on an authentication path that now rejects every valid user.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
