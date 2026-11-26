# Protocols and bot protection

`teapot guide http2` shows protocol filters, stream metadata and HAR export.
`teapot guide socks` covers the SOCKS5 listener, proxy-side name resolution and
its admission policy. WebSocket traffic can be relayed and upgrades recorded; message
interception, editing and injection commands are not yet available.

`teapot guide bot-protection` describes a bounded diagnostic, manual clearance,
and the limited job solver. `doctor --target` is a diagnostic only: it never
solves a challenge. Scan, fuzz, and HTTP crawl jobs permit one contained
browser solve per host and one retry by default when Chromium is available;
`[challenge] solve = true` is the default. Use `--no-solve` on scan, fuzz, or
HTTP crawl, or set `[challenge] solve = false`, to disable those solves.
Macro replay is opt-in with `teapot flows replay --macro NAME --step N --solve`;
`--headed` shows that solve browser for operator interaction and is paired with
`--solve`. Plain flow replay does not solve challenges. The solver handles
supported JavaScript clearance challenges, not image CAPTCHAs, and cannot
guarantee success. The optional impersonation backend can compare a browser
profile in its supported diagnostic but also does not guarantee a challenge
will pass. A target owner can allowlist the authorized test source when needed.
