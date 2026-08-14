# Verifying a supply-chain finding

Read this when a scan or review has flagged a dependency — or your own release
channel — and you need to know whether it is real. The rules in SKILL.md apply
while you are adding the dependency; this applies once something is flagged.

## Why this class is worth the trouble

Dependency confusion works because most package managers prefer the
highest-version package across every configured registry. Publish
`@yourco/internal-tool@99.9.9` to the public registry and every `npm install` in
that team's project pulls the attacker's code instead of the internal package.

Typosquats are just as effective but exploit human attention rather than a
registry default. AI tools are especially prone to them: they generate
plausible-looking package names without checking which ones actually exist.

The same trust model covers the software you ship. An application's auto-update
channel is a supply chain in miniature — if the publish endpoint has no auth and
role gate, or the client executes the downloaded artifact without verifying a
signature or pinned checksum, one poisoned release is code execution on every
client at once.

## 1. Confirm it's real — resolve, don't guess

> **Never install or run the suspect package to find out what it does.** Install
> scripts — `postinstall`, `preinstall`, `setup.py`, `build.rs` — execute
> arbitrary code at install time, so running the install *is* the payload firing,
> on your machine, with your credentials in the environment. Inspect the package
> contents and its install scripts in a sandbox.

| Class | Check | Real hit | False positive |
|---|---|---|---|
| **Known-CVE dependency** | Read the **resolved lockfile**, not the manifest range | The installed version falls inside the vulnerable range | The lockfile already resolves to a patched version |
| **Typosquat** | Diff the name against the package that was intended — Levenshtein ≤ 2, `axois` against `axios` — and compare the registry page's repository URL with the real source repo | Near-miss name whose repo URL does not match, or hostile install scripts | A legitimate `-fork` / `-community` republish, or a known canary or beta release |
| **Dependency confusion** | Confirm which registry the internal-namespace package (`@yourco/*`) actually resolved from | It resolved from the public registry | It resolved from the internal registry — the scope is configured correctly |
| **Reachability** | Trace whether the vulnerable package or function sits on a path that actually ships | It is on a runtime or otherwise shipped path | A transitive dev-only dependency — test or build tooling that never reaches production |
| **Malicious package** | Check the name, registry, and repository URL against the bundled malicious-package data | The name matches a live malicious entry | A legacy name re-registered by its original maintainer, or an owned `@yourco/*` namespace |
| **Embedded runtime** | Read the *engine* version the wrapper bundles, not the wrapper's own version, and check it against the upstream EOL and security releases | The bundled engine is EOL or missing published fixes | The wrapper is pinned to a supported major and the engine is patched |
| **Own release channel** | Check whether the publish endpoint requires auth *and* a release-manager role, and whether the client verifies a signature or pinned checksum before executing the artifact | Either gate missing | Both present |

**The manifest range is not evidence.** `^1.2.3` says nothing about what is
installed — the same range resolves differently at different times, so a hit read
off the manifest may already be patched in practice. The resolved lockfile is the
artifact that answers the question, and patched-in-the-lockfile closes it.

The mirror of that: a name that *looks* wrong is not proof either. The repository
URL on the registry page, checked against the real source repo, is what separates
a typosquat from a legitimate fork.

The embedded-runtime row is the one scanners get backwards. `npm audit`, Trivy and
Dependabot all match the *wrapper* package version — `electron`, `pywebview` — and
report clean, because the engine's CVEs were filed against Chromium or the JRE
upstream, not against the wrapper. A clean scanner report is not evidence here; the
bundled engine version is.

> Do not test your own publish path against the production channel. Clients
> auto-download from it, so a test release is a real release to every one of
> them. Use a staging feed that never serves production clients.

## Why each screen is only a screen

**Name similarity.** Levenshtein distance ≤ 2 against the ecosystem's top-1000 catches
`axois`/`axios` and `urlib3`/`urllib3`. It misses homoglyphs (a Cyrillic `а` inside a
Latin name), separator swaps (`python-dateutil` / `python_dateutil`), scope confusion
(`@types/foo` against `types-foo`), and prefix or suffix padding (`node-fetch` against
`nodefetch`). It also fires on legitimate packages that genuinely sit inside distance
2 of a popular one. Treat a hit as a reason to check identity, never as the verdict.

**Provenance.** npm provenance links a release to a source commit and a build
workflow; a Sigstore signature proves someone signed it. Neither says the package is
safe, and neither is verified until you check the signer identity and issuer against
the values you *expected*. A well-formed signature from an identity you did not expect
is a finding. Same for provenance that points at a repository you did not intend.

**The 30 / 90-day windows.** These are policy defaults, not security facts. A
91-day-old package does not become trustworthy on its birthday, and a 10-day-old
release from an established project is not thereby dangerous. What the windows
approximate is how long the ecosystem has had to notice a compromise — 90 days before
a maintainer signal is merely expected, 30 days before a written reason is also
required, because that is where typosquats concentrate. An organization may set its
own; what matters is that age is an input to review, never an acceptance criterion.

**Reachability.** It is not uniformly available and the differences matter.
`govulncheck` performs static reachability analysis down to the function level, with
limitations its own documentation lists. `pip-audit` audits the dependency tree and
states plainly that it is not a static analyzer. `cargo audit` audits `Cargo.lock`
against RustSec; function-level reachability lives in a separate experimental
companion. So "not reachable" is a defensible triage input in Go and a much weaker one
elsewhere — and it never applies to a suspected malicious package, where the install
hook has already executed.

**Checksum versus signature.** A SHA-256 digest published on the same server as the
artifact is replaced at the same moment the artifact is. It proves the file arrived
intact, nothing more. A checksum becomes a trust anchor only when the expected digest
reaches you over an independently authenticated path. An update signature verified
against a public key already pinned in the client answers a different question — who
produced this — and that is the one that matters for an update channel.

**Freshness and rollback.** A signature does not expire on its own. An attacker who
can serve an older, correctly signed release with a known vulnerability passes every
authenticity check. This is why The Update Framework separates snapshot and timestamp
metadata and gives them expirations: authenticity, freshness and consistent
repository state are three requirements, and verifying only the first leaves the
downgrade open.

## 2. Fix, then lock it with a regression test

Pin the exact version **and** the registry URL in the lockfile, then add a CI
gate that fails the build if the bad package or version reappears — a deny-list
or allow-list, a scoped `.npmrc` / `pip.conf` install check, or a
`secure-vibe gate` step.

Assert both directions: the flagged package or version fails the build, **and** a
clean lockfile still passes. A gate that fails everything looks identical to a
working one right up until it blocks a release nobody can unblock.

For your own release channel the equivalent pair is: a publish attempt without
auth, or without the release-manager role, is refused and an artifact whose
signature or checksum does not match is not executed by the client — while a
properly signed release from an authorized publisher still installs.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
