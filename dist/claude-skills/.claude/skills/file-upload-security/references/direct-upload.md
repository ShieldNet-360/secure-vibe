# Direct-to-storage uploads: what the signed credential actually binds

The three providers differ enough that a portable statement about "presigned URLs"
is wrong somewhere. What they share is the part that matters: **none of them
validate the bytes.** Whatever the credential constrains, the object still arrives
unvalidated and has to be checked server-side before it leaves quarantine.

## S3 presigned PUT

A presigned upload URL is generated **for a specific object key**. The key is part
of the signed request, and the upload targets that object. A client holding the URL
cannot redirect the write to an arbitrary key — the older claim that "without a key
prefix condition the client can upload anything to any key" is not how presigned PUT
behaves.

What it does *not* constrain:

- **The bytes.** A signed `Content-Type: image/png` binds the header the client
  sends. It does not make the body a PNG.
- **The size**, unless you signed a `content-length-range` condition — which is a
  feature of **POST policy** uploads, not of a plain presigned PUT.

Use POST policy (`createPresignedPost`) when you need size bounds, a key prefix, or
per-field conditions enforced by S3. Use presigned PUT when the server already knows
the exact key.

## GCS signed URL

A V4 signed URL is likewise built for a specific `BUCKET_NAME/OBJECT_NAME`, with the
method and expiry in the signature. Headers you include in the signature must be
sent and must match; again, matching a header is not validating a body.

## Azure SAS

Azure is the one where scope genuinely varies. A **service SAS** can be scoped to a
single blob, or to a container, or broader — a container-scoped SAS with write
permission does allow the holder to write blobs of their choosing within it. A
**user delegation SAS** narrows this by binding to an Entra identity as well.

So the "can the client choose the key?" answer is *no* for S3 presigned PUT and GCS
signed URLs, and *it depends on how you scoped it* for Azure. Read the scope, do not
assume it.

## The invariant, provider-neutral

```
scope the credential to:  the intended object (or the narrowest container you can)
                          one operation
                          the shortest lifetime that works
apply:                    provider-side size limits where the mechanism has them
then:                     validate the stored object server-side, in quarantine,
                          before anything links to it
```

## The coverage gap this path creates

An application that validates uploads at its own HTTP handler gets none of that on
the direct path. The gateway body limit, the framework's multipart limit, and the
handler's own type check all sit on a request that never happens.

Close it with a storage-event trigger — S3 event notification, GCS Pub/Sub, Azure
Event Grid — that runs the same validation the handler would have run, against an
object that is not yet readable by anyone else. Uploading straight into the serving
bucket or container is the failure mode: the object is publishable the moment it
lands, and validation becomes a race.
