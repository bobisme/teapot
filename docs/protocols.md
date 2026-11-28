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
