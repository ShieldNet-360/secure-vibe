# TLS configuration

Everything here dates. Cipher lists, platform config keys and library defaults all
move; the rules in `SKILL.md` do not. Check a value against current documentation
before pasting it into a production config.

## Cipher suites follow from the version floor

**TLS 1.3** defines five suites and every one of them is acceptable. There is no
selection to make: all use AEAD, all have forward secrecy. Most libraries do not let
you reorder them, and that is deliberate.

```
TLS_AES_128_GCM_SHA256
TLS_AES_256_GCM_SHA384
TLS_CHACHA20_POLY1305_SHA256
TLS_AES_128_CCM_SHA256          (constrained devices)
TLS_AES_128_CCM_8_SHA256        (constrained devices)
```

**TLS 1.2** is where a suite list is still a real decision, because the protocol
admits non-AEAD and non-forward-secret options. Restrict to ECDHE key exchange with
an AEAD cipher:

```
ECDHE-ECDSA-AES128-GCM-SHA256    ECDHE-RSA-AES128-GCM-SHA256
ECDHE-ECDSA-AES256-GCM-SHA384    ECDHE-RSA-AES256-GCM-SHA384
ECDHE-ECDSA-CHACHA20-POLY1305    ECDHE-RSA-CHACHA20-POLY1305
```

What that list excludes, and why each exclusion matters: static RSA key exchange (no
forward secrecy — a later key compromise decrypts recorded traffic), CBC-mode suites
(the Lucky13 family and a long history of padding-oracle variants), RC4, 3DES, and
anything labelled `NULL`, `EXPORT` or `anon`.

The practical shape: if you set a version floor of 1.3, you write no cipher list at
all. A cipher list is a sign that 1.2 is still in scope.

## Renegotiation

TLS 1.3 removed renegotiation from the protocol, so on a 1.3-only connection there is
nothing to configure. It remains reachable on 1.2.

In Go the field is `tls.Config.Renegotiation`, and its zero value is
`RenegotiateNever` — a client that never touches the field already has the safe
setting. That is worth knowing mainly so a reviewer does not ask for a line that
would change nothing.

## Per-language client configuration

### Go

```go
cfg := &tls.Config{
    MinVersion: tls.VersionTLS13,
    ServerName: "api.example.com", // required when dialing an IP
}
```

Custom root pool — the alternative to `InsecureSkipVerify`:

```go
pem, err := os.ReadFile("/etc/ssl/internal-ca.pem")
pool := x509.NewCertPool()
if !pool.AppendCertsFromPEM(pem) {
    return fmt.Errorf("no certificates parsed from internal-ca.pem")
}
cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
```

`AppendCertsFromPEM` returns a bool and appends nothing on a malformed file. Ignoring
it produces an empty pool, and an empty pool fails every verification — which reads at
the call site like a certificate problem and gets "fixed" with `InsecureSkipVerify`.

### Python

```python
ctx = ssl.create_default_context(cafile="/etc/ssl/internal-ca.pem")
ctx.minimum_version = ssl.TLSVersion.TLSv1_2
```

`create_default_context()` already sets `check_hostname = True` and
`verify_mode = CERT_REQUIRED`. Setting `check_hostname = False` while leaving
`verify_mode` at `CERT_REQUIRED` keeps chain validation and drops the hostname check —
a partial bypass that looks stricter than it is.

With `requests`, `verify=` takes a CA bundle path as well as a bool:
`requests.get(url, verify="/etc/ssl/internal-ca.pem")`.

### Node

```js
const agent = new https.Agent({
  ca: fs.readFileSync('/etc/ssl/internal-ca.pem'),
  minVersion: 'TLSv1.2',
  servername: 'api.example.com',   // when connecting to an IP
});
```

`NODE_TLS_REJECT_UNAUTHORIZED=0` is process-wide and affects every outbound
connection, including ones made by dependencies. Node prints a warning when it is set;
that warning is the finding.

### Java

The default `SSLContext` verifies the chain but `HttpsURLConnection` historically
needed the hostname check wired separately. Prefer `java.net.http.HttpClient`, which
verifies by default. For an internal CA, import into a truststore and point
`javax.net.ssl.trustStore` at it rather than installing a permissive
`X509TrustManager`.

### curl

`--cacert /etc/ssl/internal-ca.pem` for a custom root; `--resolve host:port:addr` to
reach a specific IP while keeping the certificate's name in play. `-k` / `--insecure`
is the flag equivalent to every bypass in the NEVER list.

## gRPC channel credentials

```python
creds = grpc.ssl_channel_credentials(root_certificates=open('ca.pem','rb').read())
channel = grpc.secure_channel('api.example.com:443', creds)
```

```go
creds := credentials.NewTLS(&tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13})
conn, err := grpc.NewClient(target, grpc.WithTransportCredentials(creds))
```

For mTLS, load the client keypair into the same config: `tls.LoadX509KeyPair` in Go,
the `private_key` / `certificate_chain` arguments to `ssl_channel_credentials` in
Python. `insecure.NewCredentials()` and `grpc.insecure_channel` are the development
forms and are named so a reviewer can grep for them.

## Server and platform config

**nginx**

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_prefer_server_ciphers off;      # let the client choose; it knows its hardware
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:...;
add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
```

`ssl_prefer_server_ciphers off` is the current guidance rather than an oversight: with
an AEAD-only list, the client is better placed to pick between AES-GCM and ChaCha20
based on whether it has AES hardware acceleration.

**Envoy** — `common_tls_context.tls_params.tls_minimum_protocol_version:
TLSv1_2`, with `validation_context` carrying the trust bundle. A
`validation_context` that is absent, rather than empty, is the misconfiguration
that disables verification.

**Cloud load balancers** name this a *security policy* or *SSL policy* — a named
preset rather than a cipher list. Pick the strictest preset the client population
tolerates; the presets are versioned and change under you, which is the argument for
naming an explicit one rather than accepting the default.

## HSTS

`Strict-Transport-Security: max-age=63072000; includeSubDomains`

Two years in seconds. The header is owned by `frontend-security`, which covers the
rest of the browser response-header set; it appears here because it is the one
transport control that lives in an HTTP header rather than in the TLS handshake.

`preload` is a separate commitment: submission to the browser preload list is slow to
reverse and applies to every subdomain, so it is a decision about the whole domain
rather than about one service.

## OCSP and revocation

OCSP **stapling** is a server-side setting — the server fetches its own status and
attaches it to the handshake, sparing the client a second connection. Nothing about it
is configured on the client, which is the usual point of confusion.

Client-side revocation checking is weak in practice: soft-fail is the common default,
so a blocked OCSP responder yields a successful connection. Treat short certificate
lifetimes as the real revocation mechanism and stapling as a latency and privacy
improvement.

## SMTP

Two mechanisms, and the distinction decides whether an attacker can strip your
encryption:

| Port | Mechanism | Behaviour |
|---|---|---|
| 465 | Implicit TLS (submissions) | TLS before any SMTP command. Nothing to strip. |
| 587 | `STARTTLS` on submission | Plaintext greeting, then an upgrade the client must require. |
| 25 | Server-to-server relay | Opportunistic by necessity; a different threat model. |

On 587 the client sends `EHLO`, reads the server's capability list, and issues
`STARTTLS` if it is advertised. An on-path attacker removes `STARTTLS` from that
list, and a client that treats the upgrade as optional continues in plaintext and
authenticates anyway. So: require the upgrade, fail the connection when it does not
happen, and verify the certificate afterwards.

```python
ctx = ssl.create_default_context()
with smtplib.SMTP("smtp.example.com", 587) as s:
    s.ehlo()
    s.starttls(context=ctx)   # raises if the server does not offer it
    s.ehlo()                  # re-issue: the capability list changes after upgrade
    s.login(user, password)
```

`smtplib.SMTP_SSL` is the port-465 form and needs no upgrade step.

For domain-level enforcement, MTA-STS publishes a policy saying the domain requires
TLS on inbound mail, and DANE binds the certificate to a DNSSEC record. Both address
relay on port 25, where the client cannot simply refuse to deliver.

## Certificate lifecycle

Automate renewal — ACME (Let's Encrypt, ZeroSSL), a cloud provider's managed
certificates, or an internal CA with a renewal agent. Alert on remaining lifetime, not
on expiry, and set the threshold above the renewal window so a failed renewal is still
recoverable by hand.

Certificate lifetimes are shortening across the public CA ecosystem, which makes manual
renewal progressively less viable. Treat any manually-renewed certificate as an
incident waiting for a calendar.

The connection to the rules: an expiry outage is what produces the emergency
`InsecureSkipVerify`, and that flag then outlives the certificate that caused it. This
section exists because the transport failures worth preventing usually start here
rather than at the cipher list.
