# Verifying a file-upload finding

Read this when a scan or review has flagged an upload path and you need to know
whether it is real. The rules in SKILL.md apply while you are writing the
endpoint; this applies once something is already flagged.

## Why this class is worth the trouble

Upload forms are a permanent rich target because the path from upload to RCE is
short: an HTML file carrying a credential stealer, a PHP or JSP shell dropped
into a misconfigured document root, an SVG with a `<script>` in it, an
EXIF-payloaded image handed to a vulnerable ImageMagick service.

The individual defences are well understood and cheap. The bug is that they only
work in combination — each one is a layer, and missing a single layer turns an
upload store from "stored data" into "stored RCE".

## 1. Confirm it's real — POST what the allowlist should reject

| Class | Probe | Real hit | False positive |
|---|---|---|---|
| **Type spoofing** | `shell.php` / `shell.jsp` whose magic bytes do not match the claimed type | Accepted **and** the stored object is reachable from an executable or same-origin path | Magic bytes verified server-side; rejected |
| **Active content** | An `image/png` `Content-Type` wrapping HTML, or an SVG containing `<script>` | Script runs when the stored object is fetched | Served inert from a separate sandboxed domain as `attachment` |
| **Path traversal** | A filename of `../../shell.php` | The write escapes the upload directory | The filename is discarded; the object is stored under a UUID |

Acceptance on its own is not the finding. The upload has to be accepted *and*
the result has to be reachable, escape the directory, or actually execute when
fetched. An endpoint that stores an inert blob nobody can reach has not handed
the attacker anything.

**A passing magic-byte check does not clear the finding.** A polyglot is
simultaneously a valid PNG and a valid HTML page, so it satisfies the sniffer by
construction. What neutralises it is the next layer: serving from a separate
domain, as `attachment`. Rule the finding a false positive only when the whole
chain holds — magic bytes verified server-side, the filename replaced with a
UUID, and the object served inert from a sandboxed domain.

> The probe payloads are working web shells, and a successful probe leaves one
> sitting in the upload store. Run this only against a system you are authorised
> to test, and delete the stored objects afterwards.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call. Feed the validator each disallowed
case and assert it is rejected, then assert a benign upload still works end to
end.

| Input | Expected |
|---|---|
| `.php`, `.jsp`, `.svg`, `.html` extension | Rejected |
| Spoofed `Content-Type` whose magic bytes disagree | Rejected |
| Body past the size limit | Rejected |
| Filename with `../../`, a NUL byte, or a reserved Windows name | Rejected — and the on-disk key is a sanitised UUID, never the input |
| A benign `image/png` with valid magic bytes | Uploads **and** serves |

Assert the stored key, not just the response code. The key is where a traversal
would land, so checking it fails at the moment someone reintroduces
user-controlled filenames, instead of waiting for a payload that happens to slip
through.

The benign row is the half that keeps the feature working: a validator that
rejects everything passes every row above it.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
