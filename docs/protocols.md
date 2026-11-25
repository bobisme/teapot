# Protocols and bot protection

`teapot guide http2` shows protocol filters, stream metadata and HAR export.
`teapot guide socks` covers the SOCKS5 listener, proxy-side name resolution and
its admission policy. WebSocket traffic can be relayed and upgrades recorded; message
interception, editing and injection commands are not yet available.

`teapot guide bot-protection` describes a bounded diagnostic and manual
clearance. The optional impersonation backend can compare a browser profile in
its supported diagnostic; it does not guarantee a challenge will pass. Teapot
does not automatically solve challenges for jobs. A target owner can allowlist
the authorized test source when necessary.
