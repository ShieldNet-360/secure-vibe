# Verifying a protocol-security finding

Read this when a scan or review has flagged a TLS setting, a certificate check,
a gRPC channel, or a WebSocket handshake. The rules in SKILL.md apply while you
are writing the client or server; this applies once something is flagged.

## Why this class is worth the trouble

The recurring failure mode in code review is `InsecureSkipVerify` — and its
equivalent in every other language: `verify=False`, `rejectUnauthorized: false`,
`CURLOPT_SSL_VERIFYPEER=0`, a custom `X509TrustManager` or `URLSessionDelegate`
that unconditionally returns trusted. It is almost always introduced "to make
tests work" and never reverted. NIST SP 800-52 Rev. 2 is the authoritative
reference for what the settings should be; RFC 8446 is TLS 1.3 itself.

Two neighbouring skills own the parts this one does not: `crypto-misuse` for
algorithm choice, `auth-security` for token issuance. If the finding is really
about either, triage it there.

## 1. Confirm it's real — drive the live handshake

| Class | Probe | Real hit | False positive |
|---|---|---|---|
| **Downgrade / weak cipher** | `testssl.sh host:port`, or force a sub-1.2 handshake: `openssl s_client -connect host:port -tls1_1`, or `-cipher 'DES-CBC3-SHA'` | The weak handshake succeeds | A documented legacy-peer exception, isolated behind a proxy |
| **Certificate validation** | Present an invalid, self-signed, or wrong-hostname certificate to the client | The client completes the connection | The client refuses it |
| **Plaintext fallback / HSTS** | Request the `http://` scheme | `200` with no redirect, or no `Strict-Transport-Security` header on the HTTPS response | A public read-only endpoint, such as a status page, served over HTTP by design |
| **gRPC channel** | Try to connect as an `insecure_channel` peer | The peer connects | Only `secure_channel` / TLS credentials are accepted |
| **WebSocket origin** | Open the handshake with a disallowed `Origin` header | The upgrade is accepted | The handshake is rejected |

Localhost-only dev servers with self-signed certificates, and CI tests against
ephemeral CA-signed certificates, are false positives across the whole table.

> `testssl.sh` and `openssl s_client` are active scans. Run them only against
> hosts you own or have written authorisation to test.

**A clean `testssl.sh` report says nothing about the client.**
`InsecureSkipVerify` and its cousins live on the *calling* side, where no
endpoint scanner will ever see them. The only probe that finds them is
presenting a bad certificate to the client and watching whether it connects
anyway — and a client that trusts anything will happily negotiate a perfect
TLS 1.3 handshake with an attacker's certificate.

So probe whichever end the flagged code sits on, and probe both when the service
is a client of something else as well as a server to someone.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call. Assert both directions:

| Attack input | Expected | Paired benign case |
|---|---|---|
| TLS below 1.2, or a disabled weak cipher | Connection rejected | A valid TLS 1.2 / 1.3 handshake still succeeds |
| Invalid, self-signed, or hostname-mismatched certificate | Rejected — no `InsecureSkipVerify`, `verify=False`, or `rejectUnauthorized: false` anywhere in the path | A CA-signed, hostname-matched certificate is accepted |
| Plaintext or `insecure_channel` peer | Refused | The TLS peer connects |
| Disallowed `Origin` on a WebSocket upgrade | Rejected | An allowlisted origin upgrades normally |
| HTTPS response | Carries `Strict-Transport-Security` | The response is otherwise unchanged |

The benign row matters more here than almost anywhere else: a client that
rejects every certificate passes each deny assertion and takes the service
offline. Both halves have to be in the test.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
See the `security-regression-tests` skill for the general shape of this step.
