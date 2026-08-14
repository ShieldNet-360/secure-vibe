# Source routing and resolution locking, per ecosystem

The mechanisms differ enough that a portable rule would be wrong everywhere. SKILL.md
states the control; this states the form it takes.

## There is no portable "pin the registry in the lockfile"

npm's `package-lock.json` records a `resolved` URL, but npm documents a special case:
when the entry points at the *default* registry, it means whichever registry is
configured at install time — not a permanent binding. Go, Cargo and Python place
source policy outside the lock artifact entirely. Restrict sources with the
ecosystem's own routing mechanism instead.

## Restricting where a package may resolve from

| Ecosystem | Mechanism | Isolation strength |
|---|---|---|
| **npm / yarn / pnpm** | Scope-to-registry mapping in `.npmrc`: `@yourco:registry=https://npm.internal/` | Strong — the scope resolves from that registry only |
| **Gradle / Maven** | `exclusiveContent { forRepository { … } filter { includeGroup("com.yourco") } }` | Strong — that group is never looked up elsewhere |
| **Python / pip** | A single curated index or proxy as the authoritative source (`index-url`, not `extra-index-url`) | **Weak by default — see below** |
| **Go** | `GOPRIVATE` / `GONOSUMDB` / `GONOSUMCHECK` to keep private modules off the public proxy and checksum DB | Moderate — controls proxy and sumdb, not name collision |
| **Cargo** | Source replacement in `.cargo/config.toml`, or a vendored `[source]` mapping | Moderate |

### Python needs particular care

pip has **no** scope-to-index isolation. `--extra-index-url` adds an index that is
searched *in addition to* PyPI, and the resolver may select a same-named package from
either — which is the documented path into dependency confusion. Prefer one
authoritative index (a proxy that mirrors PyPI and hosts internal packages) over a
private index sitting beside the public one.

`--index-url` replaces the default index; `--extra-index-url` adds to it. Only the
first gives you a single source of truth.

## Locking the resolution graph

| Ecosystem | Lock artifact | Frozen install |
|---|---|---|
| npm | `package-lock.json` | `npm ci` |
| yarn / pnpm | `yarn.lock` / `pnpm-lock.yaml` | `--frozen-lockfile` |
| Python | `poetry.lock`, `Pipfile.lock`, or a hash-pinned `requirements.txt` | `pip install --require-hashes -r` |
| Rust | `Cargo.lock` | `--locked` |
| Go | **not lockfile-shaped — see below** | `go build -mod=readonly` |

### Go is not lockfile-shaped

`go.mod` holds the module requirements that minimal version selection resolves
against. `go.sum` holds **cryptographic hashes used to authenticate module content** —
it is an integrity record, not a resolution lock, and it retains hashes for versions
that are no longer in the active graph. Listing `go.sum` beside `package-lock.json` as
though they did the same job is a category error: the version selection lives in
`go.mod`, the content authentication lives in `go.sum`.

## Application versus published library

Exact pinning is right for anything you deploy. For a **published library** it is
usually wrong: the dependency metadata you publish needs compatibility ranges so a
downstream resolver can find a single satisfying graph, and Python packaging
documentation calls exact pins in library dependency metadata overly restrictive. npm
does not publish an ordinary `package-lock.json` to consumers, and a library's
`Cargo.lock` does not constrain a downstream consumer's graph.

The distinction that matters: **lock what you deploy, range what you publish.**

## Three controls people conflate

They fail differently and are disabled by different flags.

| Control | What it protects | Turned off by |
|---|---|---|
| **Artifact integrity** | The bytes you received are the bytes the registry published | Bypassing hash/signature verification; ignoring `integrity` mismatches |
| **Reproducible resolution** | The same graph resolves on every machine and every build | `npm install` instead of `npm ci`; `--no-package-lock` |
| **Vulnerability scanning** | You learn about known advisories against that graph | `npm config set audit false`; skipping `pip-audit` / `cargo audit` |

`--no-package-lock` is a reproducibility switch, not an integrity switch.
`npm config set audit false` is a scanning switch. Neither one disables integrity
verification, and calling any of them "the integrity check" loses whichever control
was actually needed.
