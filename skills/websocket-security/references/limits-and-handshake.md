# Limits, backpressure, and the handshake

Every number here is a starting point, not a threshold to enforce. Size them against
your own traffic: a limit copied from a document is one nobody has justified, and the
first legitimate user it blocks gets it raised to infinity.

## Connection limits

| Limit | Starting point | What it prevents |
|---|---|---|
| Max frame / message size | 32 KiB chat, 256 KiB collaborative editing | One socket allocating server memory without bound |
| Messages per second, per connection | 10–20 sustained, short burst above | Chat flood, presence-ping abuse |
| Concurrent connections per user | 5–10 (tabs, devices, a reconnect racing a stale socket) | One account exhausting the pool |
| Concurrent connections per source address | Well above the per-user cap | NAT and corporate egress share one address |
| Total connection lifetime | 4–24 h, then require a fresh handshake | An authorization decision that never expires |
| Idle timeout | 2–3 missed heartbeats | Half-open sockets accumulating behind a load balancer |

The per-user cap is the one worth reasoning about rather than copying. A user with the
app open on a laptop, a phone and a second tab is at three before anything is wrong,
and a client that reconnects before the server has reaped the previous socket briefly
doubles that.

## Heartbeats

Ping every 20–30 s, close after 2–3 missed pongs. RFC 6455 ping/pong frames are handled
by the protocol layer and are the right mechanism; an application-level `{"type":"ping"}`
message re-implements it one layer too high and is not answered by a client that has
frozen rather than disconnected.

The failure this addresses is invisible without it: a TCP connection through a load
balancer or a NAT can be dead at one end and open at the other indefinitely, so the
server holds state for a client that is gone.

## Backpressure

A slow consumer is the other direction of the same problem. When the outbound buffer
for a connection exceeds a threshold, the server must either drop the connection or
shed messages — never queue without bound, which converts one slow client into a
server-wide memory leak.

- **Go** (`gorilla/websocket`, `nhooyr/websocket`): a per-connection send channel with
  a fixed capacity; a non-blocking send that closes the connection when the channel
  is full.
- **Node** (`ws`): check `socket.bufferedAmount` before sending; above a ceiling,
  terminate.
- **Python** (`websockets`): the library applies backpressure through the async
  iterator by default — the risk appears when application code wraps sends in an
  unbounded `asyncio.Queue`.

For a presence or telemetry feed, dropping intermediate messages is correct: the
client wants the current state, not every state it missed.

## The ticket exchange

The pattern the rules refer to, end to end:

1. The authenticated page calls an ordinary HTTP endpoint — `POST /ws-ticket` — using
   whatever session credential it already has. Origin and CSRF controls apply here
   normally, because this is a normal request.
2. The server mints an opaque, high-entropy value; stores it server-side with the user
   id, the resource the socket may access, and a short expiry (30–60 s is enough — the
   client connects immediately); and returns it.
3. The client opens `wss://host/ws?ticket=<value>`.
4. At the upgrade the server looks the ticket up, **deletes it**, checks the expiry,
   and binds the resulting principal to the connection. A second use finds nothing.

The properties that matter: the ticket is opaque (it asserts nothing on its own, so it
cannot be tampered with), single-use (a copy from a log or a `Referer` is already
spent), short-lived (the window to steal it barely exists), and scoped (it authorizes
one resource, not the account).

A signed JWT with a 30-second expiry is a weaker variant of the same idea — it is
replayable within its window and cannot be revoked — but it needs no server-side
storage. If you use it, keep the lifetime at seconds and treat it as a ticket, never as
the session token.

## Subprotocol as a token carrier

The other way to get a credential past the browser's header restriction:

```js
new WebSocket(url, ["v1.myapp", "auth." + ticket])
```

The values become `Sec-WebSocket-Protocol` on the upgrade. This keeps the credential
out of the URL, but note two things: the server **must** echo exactly one of the
offered subprotocols in its response or the browser fails the connection, and it must
not echo the token value itself. Validate against your allowlist and answer with the
real subprotocol (`v1.myapp`).

## Framework notes

**Socket.IO** does not speak raw WebSocket — it has its own handshake, and its default
transport upgrade path starts with HTTP long-polling. Origin checking is configured
through the server's `cors` option, which despite the name is what gates the Socket.IO
handshake; leaving it unset does not mean "closed". Authenticate in the connection
middleware, before any event handler is registered.

**SignalR** negotiates over HTTP first and supports several transports including
Server-Sent Events and long-polling, so a WebSocket-only control leaves the other
transports open. Authorization attributes apply to hub methods, which is the right
place for the per-frame check — but a hub method without one inherits nothing.

**Phoenix Channels** splits the concern usefully: the socket `connect/3` callback is
the handshake authentication, and `join/3` per topic is the resource authorization.
Returning `:error` from `connect/3` refuses the upgrade outright, which is the
behaviour the handshake rule asks for.

**Raw `ws` / `gorilla`**: the upgrade helper is where the Origin check goes.
`gorilla/websocket`'s `Upgrader.CheckOrigin` **defaults to same-origin** but is
frequently replaced with `func(*http.Request) bool { return true }` to make development
work, and that line is the finding. Node's `ws` performs no origin check at all;
`verifyClient` or an explicit check in the `upgrade` event is required.
