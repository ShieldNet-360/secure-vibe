# End-of-life base images — dated snapshot

> **Snapshot taken mid-2026. It goes stale by design.**
>
> This file is a convenience, not an authority. A runtime that is supported
> today will appear here as supported forever unless someone updates it, which
> is exactly the failure mode the rule in SKILL.md warns about. Check
> `endoflife.date/<runtime>` for the current answer before acting on anything
> below.

## Why this is not in the skill body

The rule — *do not build on an image past its vendor's EOL date* — is timeless.
The list of which versions those are is not: it changes every few months, and a
version list embedded in a signed skill is a claim that quietly becomes false
between releases. Keeping the two apart means the rule stays correct even when
this file is out of date.

## Snapshot — mid-2026

| Runtime | EOL as of this snapshot |
|---|---|
| Node | `< 18` |
| Python | `< 3.10` |
| Alpine | `< 3.17` |
| Debian | `< 11` (bullseye) |
| Ubuntu | `< 20.04` |
| CentOS | all versions |
| Ruby | `< 3.1` |

Plus **any non-LTS release** of a runtime that ships an LTS line — a current
non-LTS version is supported for months, not years, and will age out of support
well inside the life of most images built on it.

## Checking a runtime that is not listed

`endoflife.date` publishes a machine-readable feed per product:

```
https://endoflife.date/api/<product>.json
```

Compare the image tag against the `eol` field for that release cycle. If the
runtime is unfamiliar and not on endoflife.date, treat the vendor's own support
policy page as the authority — and prefer a runtime that publishes one at all.
