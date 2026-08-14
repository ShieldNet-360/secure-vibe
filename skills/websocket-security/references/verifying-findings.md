# Verifying a WebSocket finding

Read this when a scan or review has flagged a `/ws` endpoint and you need to know
whether it is real. The rules in SKILL.md apply while you are writing the server;
this applies once something is already flagged.

## Why this class is worth the trouble

WebSockets are the long-lived sibling of HTTP, and most of the controls HTTP gets
for free — CORS, CSP, per-request auth — do not apply out of the box. Frameworks
that wrap the protocol behind a higher-level API (Socket.IO, SignalR, Phoenix
Channels) hide the upgrade far enough that it never gets hardened. Two incident
classes recur:

1. **Cross-Site WebSocket Hijacking** — no Origin check plus cookie auth, so
   `attacker.com` opens a socket with the user's cookies and reads their stream.
2. **Resource exhaustion** — no size, rate, or connection limit on a chatty
   protocol, which makes DoS trivial.

Both are simple fixes and both are easy to forget in a quick chat or collab
feature, which is why they turn up in review rather than in design.

## 1. Confirm it's real — probe the handshake, then the first frames

| Class | Probe | Real hit | False positive |
|---|---|---|---|
| **CSWSH / Origin** | Replay the upgrade with `Origin: https://attacker.example`, carrying the victim's session cookie if cookie auth is in play | The socket reaches OPEN and starts streaming the user's data | The upgrade is refused — `4xx` or an immediate close |
| **Handshake auth** | Upgrade with no token, then with an expired token | The upgrade succeeds | The upgrade is refused |
| **Message size** | Hold one socket open and send an oversized frame | Accepted and processed | Dropped, or the connection is closed |
| **Message rate** | Fire a rapid message burst down a single connection | All of it accepted | Throttled, dropped, or closed |

**An `auth` or `subscribe` message after connect is not authentication.** This is
the finding most often closed by mistake. No data flows until that message, so a
probe that asks "can I read the stream without credentials?" answers no and the
finding looks clean — but the socket is already OPEN, established in the user's
cookie context, and if the Origin check is missing too that is exactly the CSWSH
precondition. Judge the upgrade, not what the application does afterwards.

The deny signal here is also not a status code you read off a response body: it
is the upgrade being refused outright. A socket that reaches OPEN and only then
errors has still been opened.

## 2. Fix, then lock it with a regression test

Unit or integration is the developer's call. Assert both directions — every
attack input is refused **and** the legitimate client still connects and works.

| Attack input | Expected | Paired benign case |
|---|---|---|
| Disallowed `Origin` on the upgrade | Rejected at the handshake | Allowlisted Origin connects |
| Missing or expired token | Rejected at the handshake | Valid token connects |
| Frame over the maximum size | Closed or dropped | Normal-sized message is delivered |
| Burst past the rate limit | Throttled or closed | Normal cadence is unaffected |
| Privileged action from a revoked or role-changed user | Denied, per message | The same action from a still-authorized user succeeds |

That last row needs the role to change **while the socket is open**. Permissions
move under a long-lived connection — logout, role change, account lock — and a
test that reconnects with the new role proves only that the handshake works. Only
a mid-connection change proves each message is re-authorized.

Commit it to CI so the guard cannot be silently dropped in a later refactor.
