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

The SOCKS5 example uses `socks5h` for name resolution at the listener. For
the curl child, the guide clears HTTP and HTTPS proxy variables so curl
selects the SOCKS proxy.

See [Bot protection](bot-protection.md) for challenge diagnostics and clearance.
