# Per-format handling

## What a content check can and cannot tell you

| Format | Reliable signature? | What still has to be checked |
|---|---|---|
| JPEG / PNG / GIF | Yes | Decoder safety; re-encode if the bytes will be processed |
| PDF | Yes (`%PDF-`) | Everything that matters. A valid PDF can carry JavaScript, embedded files, XFA |
| DOCX / XLSX / PPTX | Only as **ZIP** | The container is a ZIP: entry paths, expansion, and the OOXML parts inside |
| ZIP / TAR / GZ | Yes | Expansion limits and entry paths — see below |
| SVG | **No** — it is XML text | Element / attribute / URL / CSS policy, or rasterise |
| CSV | **No** — it is text | Formula-injection on the consuming spreadsheet, delimiter handling |

The pattern: a signature answers "does this begin like the format I expect". For
container and text formats it answers almost nothing, which is why "verify magic
bytes" is not a sufficient rule on its own.

## SVG

An SVG is a document with scripting, external references and CSS. Two acceptable
answers:

1. **Rasterise it** — render server-side to PNG/WebP and store that. Correct
   whenever the SVG's vector semantics are not actually needed downstream.
2. **Sanitize with an SVG-aware sanitizer** and an explicit allowlist, if it must
   stay an SVG.

For the second, in Node, **DOMPurify** supports SVG (and MathML) alongside HTML and
is the reasonable default. In Python there is no equally maintained SVG sanitizer —
which is a reason to prefer rasterisation there.

Two libraries that are **not** the answer:

- **Bleach** documents itself as a sanitizer for HTML *fragments* and states it is
  not for SVG or XHTML. Using it on SVG is the wrong tool, not a strict one.
- **`lxml.html.clean`** was extracted from lxml into a separate `lxml_html_clean`
  package at lxml 5.2 after repeated security issues, and lxml's own docs say the
  cleaner is not suitable for security-sensitive use. Do not reach for it.

Whatever the sanitizer, strip at minimum: `<script>`, `<foreignObject>`, `<iframe>`,
event-handler attributes (`on*`), `href`/`xlink:href` with a `javascript:` scheme,
and CSS carrying non-`data:` `url()` references or expressions.

## Archives — two separate problems

**Where entries land** (Zip Slip): resolve each entry path against the destination
and confirm it stays inside, before writing. Reject absolute paths, `..` segments,
and symlink entries that point outside.

**How much they expand** (CWE-409): a small archive can expand without bound.

```
max expanded bytes        e.g. 100 × the compressed size, with an absolute ceiling
max entries               a flat count
max nesting depth         an archive inside an archive inside an archive
max per-entry size        one entry cannot consume the whole budget
max processing wall-clock a hard timeout on the extraction job
```

Check the *projected* expansion from the archive's own metadata and reject before
extracting, then enforce the real limits during extraction too — the declared sizes
are attacker-supplied.

## PDF

`pdfinfo` and similar parse-and-report tools are sanity checks. They answer "is this
parseable"; they do not answer "is this safe".

If PDFs are rendered inline or redistributed, the options that actually reduce risk
are rendering in a sandbox, or **CDR** — content disarm and reconstruct — which
rebuilds the document from extracted content and drops active constructs. Serve with
`Content-Disposition: attachment` where inline rendering is not a requirement.

## Media processors

ImageMagick, ffmpeg, ExifTool, libraw and friends are decoders for hostile input.
Re-encoding through them normalises structure and removes metadata and some active
constructs — it does **not** reliably remove steganographic content, and should not
be described as if it did.

Hardening that matters more than the choice of tool: a restrictive ImageMagick
`policy.xml`, current patched versions, and running the whole thing in an isolated
worker with no unnecessary network and hard resource limits. ImageTragick
(CVE-2016-3714) and the GitLab ExifTool RCE (CVE-2021-22205) were both a server
handing user-controlled bytes to a media library with none of that around it.

## Python naming trap

`import mimetypes` is the standard library, and it maps **filenames** to MIME types
by suffix — exactly the check this skill forbids relying on. The libmagic bindings
that inspect content are separate packages (`python-magic`, `mimetypes-magic`) and
both import as `magic`, which makes the confusion easy in both directions. Read what
the import actually resolves to.
