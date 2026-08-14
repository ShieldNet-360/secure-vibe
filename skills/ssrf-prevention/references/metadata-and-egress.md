# Metadata endpoints, address ranges, and pinned dialers

## Cloud metadata

| Cloud | Endpoint | Hardening |
|---|---|---|
| AWS EC2 | `169.254.169.254`, IPv6 `[fd00:ec2::254]` | Require IMDSv2 (`HttpTokens: required`), set `HttpPutResponseHopLimit: 1`, or disable the service entirely with `HttpEndpoint: disabled` |
| GCP | `169.254.169.254`, `metadata.google.internal` | Requires the `Metadata-Flavor: Google` header — a plain `GET` does not read it |
| Azure | `169.254.169.254/metadata/…` | Requires `Metadata: true` and an `api-version` parameter |
| Alibaba | `100.100.100.200` | Hardened mode requires a token, like IMDSv2 |
| Oracle OCI | `169.254.169.254/opc/v2/` | v2 requires an `Authorization: Bearer Oracle` header |
| Kubernetes | The service-account token is a **file**, not a URL | `automountServiceAccountToken: false` where the pod does not call the API server |

Note the shared address. Blocking `169.254.169.254` is not a per-cloud rule; the whole
of `169.254.0.0/16` is link-local and nothing legitimate fetches from it.

The header requirements on GCP, Azure and OCI are meaningful: they defeat the simplest
SSRF, where the attacker controls a URL but not the request headers. They do not defeat
an SSRF that also controls headers, and they do not defeat a full request-forgery
primitive such as `gopher://`.

The hop-limit setting deserves its own note. `HttpPutResponseHopLimit: 1` means the
IMDSv2 token response has a TTL that expires before it can leave the instance, so a
containerized process on a bridged network cannot obtain one. Raising it to 2 for
convenience — a common fix when containers "cannot reach metadata" — restores the
reachability the setting existed to remove.

## Ranges to reject when the control is address-based

IPv4: `0.0.0.0/8` · `10.0.0.0/8` · `100.64.0.0/10` (CGNAT) · `127.0.0.0/8` ·
`169.254.0.0/16` · `172.16.0.0/12` · `192.0.0.0/24` · `192.168.0.0/16` ·
`198.18.0.0/15` (benchmarking) · `224.0.0.0/4` · `240.0.0.0/4`

IPv6: `::` · `::1` · `::ffff:0:0/96` (IPv4-mapped — `::ffff:127.0.0.1` is loopback) ·
`fc00::/7` (ULA) · `fe80::/10` (link-local) · `64:ff9b::/96` (NAT64, which reaches
IPv4 loopback through a translator)

Prefer your language's own classifier over hand-written CIDR arithmetic where one
exists — Python `ipaddress.ip_address(x).is_private` and its sibling properties, Go
`netip.Addr.IsPrivate()` / `IsLoopback()` / `IsLinkLocalUnicast()`. Hand-rolled range
checks miss IPv4-mapped IPv6 with near-perfect reliability.

### Names that resolve inward

- `.localhost` is reserved (RFC 6761) and resolves to loopback.
- `nip.io`, `sslip.io` and similar public wildcard resolvers encode an address into a
  hostname — `127.0.0.1.nip.io` resolves to `127.0.0.1`. They are ordinary public DNS
  and no allowlist of TLDs excludes them.
- Any attacker-controlled domain can simply have a private A record. This is the
  reason the address check has to happen after resolution rather than on the name.

## Pinned dialers

The pattern: resolve once, validate the address, then connect to *that address* while
keeping the original hostname for TLS and `Host`. Only necessary when the control is
address-based — a hostname allowlist does not need it.

**Go** — replace the transport's `DialContext`:

```go
transport := &http.Transport{
    DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
        host, port, _ := net.SplitHostPort(addr)
        ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
        if err != nil {
            return nil, err
        }
        for _, ip := range ips {
            if err := checkPublic(ip); err != nil {
                return nil, err
            }
        }
        // Dial the validated address, not the name: no second lookup happens.
        return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ips[0].String(), port))
    },
}
```

TLS still verifies against the original hostname, because `http.Transport` takes the
server name from the URL rather than from the dialed address.

**Python** — `requests` with a custom adapter that overrides `send` to swap in the
validated address, or `httpx` with a transport that does the same. The
frequently-recommended shortcut of setting `Host:` manually and putting the IP in the
URL breaks certificate verification and is not this pattern.

**Node** — a custom `lookup` function on the agent options; it receives the hostname
and returns the address, which is exactly the interception point.

The subtlety worth knowing: a resolver returning several addresses lets an attacker
supply one public and one private. Validate every address returned, not the first.

## Redirects

Disable them where you can. Where you cannot, cap the count and re-run the full
validation on each `Location` — including the address check, because the redirect
target is a new hostname with a new resolution.

- Go: `CheckRedirect` on the client, returning an error to stop.
- Python `requests`: `allow_redirects=False`, then loop yourself.
- Node `fetch`: `redirect: 'manual'`.

## Parsers that fetch

Each of these issues outbound requests from URLs inside a document, without the
application calling an HTTP client:

| Input | Mechanism | Control |
|---|---|---|
| XML | External entities, external DTD, XInclude | Disable entity resolution — `deserialization-security` owns the per-parser flags |
| SVG | `<image href>`, `<use href>`, `xlink:href`, external CSS | Sanitize with a tool that understands SVG; strip external references |
| HTML → PDF | `<img>`, `<link rel=stylesheet>`, `@import`, `<iframe>` | Run the renderer with no network, or behind the same allowlist |
| Markdown | Image and link resolution during render | Do not resolve remote images server-side |
| oEmbed / unfurl | Fetches the submitted URL by design | This *is* a user-URL fetcher; all the rules apply |
| Office documents | Linked images, remote templates | Convert with networking disabled |

For a renderer the strongest control is usually not an allowlist at all: run it in a
sandbox with no egress route. `file-upload-security` owns the isolation shape for
document and image processing.

## Detection at a distance

An out-of-band interaction — a DNS lookup or HTTP request arriving at a listener you
control — confirms SSRF even when the response is never returned to the caller. This is
the only reliable oracle for blind SSRF, and it is what `dynamic-verification` uses to
move an SSRF candidate from suspected to confirmed.
