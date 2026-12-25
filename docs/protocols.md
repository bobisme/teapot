# HTTP/2, WebSocket and SOCKS5

The HTTP/2 guide shows protocol filters, stream metadata and HAR export.
The WebSocket guide covers recorded upgrades, captured messages and decisions
on a live connection. The SOCKS5 guide explains CONNECT, proxy-side name
resolution and listener admission.

```sh
teapot guide http2
teapot guide websocket
teapot guide socks
```

For a WSS endpoint approved by your pass and in scope, an external client must
use Teapot's listener. `websocat` needs its SOCKS5 address explicitly; setting
ordinary HTTP proxy variables does not select that listener for it. In this
example the listener is fixed at port 8080: start it with
`teapot proxy start --detach --listen 127.0.0.1:8080 --json`, then read
`socks5` from `teapot proxy status --json`. Use the reported address if you
choose another port.

```sh
printf 'ping\n' | teapot run -- websocat -1 --socks5 127.0.0.1:8080 wss://app.example.test/ws
```

`websocat` is a separate client. `teapot run` gives it the interception CA.
Inspect the captured upgrade and frames with `teapot flows list is:websocket
--json` and `teapot flows ws list @last`.
If the origin uses a private CA, set `SSL_CERT_FILE=/path/to/origin-ca.pem`
when starting the Teapot engine; restart an already-running engine to apply
that trust setting. The local help-only trial used this sequence with a
loopback testbed, where Playpen cannot enforce the pass and `--no-enforce` was
explicit.

In the TUI, select a WebSocket flow and open its **Messages** tab. Use
`J` and `K` to move through messages and Enter to inspect one. Open the
intercept queue with `i`, then use `w` to switch to paused WebSocket
messages. A paused text message can be edited before forwarding. Binary
messages can be inspected as base64, forwarded unchanged or dropped.
On a live connection, `I` opens the text injection editor. Sending to the
server requires confirmation.

## HTTP/2 frames that carry no request

Browsers and servers send HTTP/2 frames beside the requests: pings, window
updates, settings, priorities, empty DATA. teapot ends a connection that
floods it with them, with `ENHANCE_YOUR_CALM`. A ping, a priority, an unknown
frame, an empty DATA frame, a repeated SETTINGS, and a window update that gives
back more than was used each count as one. Each request that teapot takes on
takes four off the count, every 16 KiB of DATA sent or received one, and every
second four; refused requests take nothing off. The connection ends when
the count would pass `proxy.h2-max-overhead-frames` (1024). A long session does
not add up to that, and quiet times are not saved up for later.

Resets have a limit of their own, `proxy.h2-max-resets-per-second` (100).

A response with more than 64 KiB of headers or trailers over HTTP/2 ends, and its
flow's error names the limit. Other requests on the connection go on. Each field
counts its name, its value and 32 bytes. For replays
`proxy.h2-max-header-list-bytes` sets the limit; for proxied requests it is fixed,
and the setting applies to what clients send.

The connection to the server still ends if one block of headers is over 1 MiB
decoded, over four times the limit on the wire (256 KiB at most), split into more
than 64 CONTINUATION frames (`proxy.h2-max-continuation-frames` for replays) or
not complete in time, or if a server sends more than 100 blocks over the limit in
a second.

## Slow clients on a shared HTTP/2 connection

Requests to one host share an HTTP/2 connection, also those of different
clients. teapot keeps at most 16 MiB of response DATA for one such connection,
or one stream window if that is more. A stream's credit goes back to the server
when teapot hands a piece on to the client; the piece counts towards the 16 MiB
until the client has it.

For proxied requests the stream window is 65535 bytes, and 100 responses that
nobody reads stay below the bound. `proxy.h2-initial-window-bytes` applies to
connections from clients and to replays, not to proxied requests.

With larger windows, responses that are read slowly or not at all can fill the
bound, and the server can then send nothing for the others. Two rules keep the
others going. While the bound holds credit back, the unread bytes and the open
window of a stream together get no larger than its share of the bound. And when
a response has waited 10 s in which the server could not send even one frame,
teapot ends the response with the most unread bytes. Its flow is `interrupted`,
has the tag `h2-slow-client`, and its error says that the client read too
slowly. A paused download that keeps nobody waiting is not ended by this rule.

Response headers have no flow control. Of the informational responses (1xx) that
wait for clients, teapot keeps at most 1 MiB for one connection, and 64 KiB for one
request whose body is still being sent. It drops more of them; a client that is
waiting for its response gets every one. The flow then has the tag
`h2-1xx-dropped`. Final headers and trailers are never dropped: when more than 16 MiB
of them wait, the next response ends with the tag `h2-slow-client`.

The requests of a race are released together, and nobody reads their responses
before that. So the connection of a race, which nothing else uses, has room for a
whole stream window for each request, up to 64 MiB: ten requests with windows of
6 MiB fit. A server that answers early can fill that with a larger race. If it
then waits for its responses to go out before it reads on, teapot ends the race
after 1 s, releases nothing and says so. A smaller
`proxy.h2-initial-window-bytes` avoids that. With the default window the largest
race, 100 requests, needs at most 6.3 MiB.

## Compressed WebSocket messages

A browser offers `permessage-deflate` on every WebSocket. Teapot sends that
offer on as it came, and an untouched message passes byte for byte. Captures,
hooks, intercept rules and the scope see the inflated message. `teapot flows ws
list` and `show` give `compression` and `wire_bytes`; both are absent for a
message captured before teapot recorded them.

- **An edited or dropped message.** Later messages may refer back to it, so
  teapot compresses the rest of that direction again itself. A message you edit
  by hand or inject goes uncompressed, which is always valid. A message over
  the capture cap cannot be sent on after an edit: the connection closes, with
  the tag `websocket-closed-rewrite:DIRECTION:REASON`.
- **A message that cannot be read.** It inflates to more than 64 MiB, its data
  is damaged, or the server chose something the client did not offer. The flow
  gets the tag `websocket-unread:DIRECTION:REASON`. The message passes, unless a
  `websocket_message` hook or an intercept rule covers it. Then teapot closes
  the connection, with the tag `websocket-closed-unread:DIRECTION:REASON`,
  because the message could not be checked. Unless the peers agreed on
  `no_context_takeover`, every later compressed message in that direction is
  unreadable too. A rule with `payload_contains` covers every unreadable text
  message and no binary one, since it only ever matches text.

- **Bytes that break the protocol.** A reserved bit or opcode, a wrong mask, a
  continuation of nothing and the like count as a message that cannot be read,
  and so does everything after them. The flow gets the tag
  `websocket-capture-stopped:DIRECTION:REASON`. The bytes pass, unless a hook or
  rule covers text or binary messages in that direction, also one that starts to
  apply later. Then the connection closes, with the tag
  `websocket-closed-unread:DIRECTION:REASON`. Bytes after a Close frame do not
  close it: where a hook or rule covers them teapot drops them from the first one
  on, as a receiver does, and the connection ends normally.

- **A message its sender never finishes.** The sender ends its stream inside a
  frame, or before the last frame of a message. What came of it passes, unless a
  hook or rule covers it. Then teapot drops it, because it could not be checked,
  and the connection ends normally. The message is kept as received and not sent
  (`dropped`), and the flow gets the tag `websocket-unread:DIRECTION:cut-short`.

- **A `101` that is not a valid WebSocket handshake.** The client asked for a
  WebSocket, but the server's `Sec-WebSocket-Accept` is wrong or missing, say, or
  the request had no key. Teapot does not read messages then. The flow gets the
  tag `websocket-handshake:REASON`. The bytes pass, with the tag `upgrade-raw`,
  unless a hook or rule covers WebSocket messages of that flow in either
  direction. Then the connection closes right after the `101`, with the tag
  `websocket-closed-handshake:REASON`. A rule you add later closes it before the
  next bytes are written in either direction, those already read included.

Known limits:

- **A message over the capture cap.** Teapot does not hold it whole, compressed
  or not. No hook sees it, and an intercept rule sees at most the part that was
  kept. The message passes. The flow gets the tag `script-ws-skipped` where a hook
  covers the message, and `intercept-ws-skipped:byte-budget` where an intercept
  rule does. Teapot refuses to edit a paused message of which it kept only a
  part, because the rest would be lost. Such a message can be forwarded unchanged
  or dropped.
- **A full intercept queue.** A message that would be paused passes instead, with
  the tag `intercept-ws-skipped:queue-full` or `intercept-ws-skipped:byte-budget`.
- **A rule or hook that comes while a message is on its way.** An intercept rule
  you add, and a `websocket_message` hook you load with `teapot scripts reload`,
  apply to open connections, to every message that begins after that. The message
  under way passes whole, without the hook and unpaused, because its first bytes
  may have gone already. If that message then breaks the protocol or cannot be
  read, the connection closes after those first bytes. If teapot was holding
  messages already, for a hook or a rule, the new one applies to the message under
  way too. A hook you remove, or whose script is disabled, gets no message after
  that.
- **A reload can close connections.** Once a loaded hook covers a connection, what
  teapot cannot read closes it as described above: a message that cannot be read,
  bytes that break the protocol, or a `101` that was not a valid handshake.
- **Scope and tags of an open connection.** Scope is asked for each message, for a
  hook's `in:scope` filter, for a script's edit and for a rule's filter. If the
  flow is out of scope by the time the hook answers, or when you forward a message
  that was paused after a script edited it, the edit is not sent: the message goes
  on as it came, with the tag `script-ws-refused:SCRIPT`. If scope goes once
  teapot has begun to send the edit, or is about to, the connection closes with
  the same tag, as it does for your own edit of a paused message. The tag
  `script-ws-edited:SCRIPT` may be there too, from before. The flow's tags, as a
  hook or a filter sees them, are those from when the connection opened.

A host on the impersonate backend does not take WebSockets yet.

## SOCKS5

The SOCKS5 example uses `socks5h` for name resolution at the listener. For
the curl child, the guide clears HTTP and HTTPS proxy variables so curl
selects the SOCKS proxy.

See [Bot protection](bot-protection.md) for challenge diagnostics and clearance.

## TLS key exchange

To the site and to your client, teapot speaks TLS 1.2 and 1.3. With a TLS 1.3
peer that supports it, the key exchange is X25519MLKEM768, which combines
X25519 with the post-quantum ML-KEM-768; otherwise it is P-384, X25519 or
P-256. A site on the `impersonate` backend sees the key exchange of the browser
that is presented instead (see [Bot protection](bot-protection.md)).

teapot's first TLS hello to a site has key shares for X25519MLKEM768 and P-384. A
site whose TLS 1.3 has neither, only X25519 or P-256, costs one more round trip.
teapot remembers which one the site took, and from then on its hello to that name
has a key share for it in place of the one for P-384. Nothing else in the hello
changes, and X25519MLKEM768 is still offered. The site can tell from it that this
teapot has connected to that name before.

teapot remembers this for the last 256 such names, in memory, until the engine
stops. It never resumes a TLS session with a site: the certificate is checked in
full on every connection.

A site's certificate may be signed with ECDSA (P-256, P-384 or P-521), RSA of
2048 to 8192 bits, Ed25519 or ML-DSA; SHA-1 signatures and shorter RSA keys are
refused.
