# Bot protection

```sh
teapot guide bot-protection
```

The guide covers the diagnostic, manual clearance and automatic solving in
eligible jobs. The `doctor --target` diagnostic reports observations without
attempting a solve.
Scan, fuzz and HTTP crawl jobs default to one contained Chromium solve per
host and one retry when the job encounters a supported challenge. Operators
can disable solving per job with `--no-solve` or set `[challenge] solve = false`.
Macro replay solving requires `--solve`. Pair it with `--headed` to show the
solve browser for operator interaction.

A site can bind a clearance to the TLS hello that earned it, and the hello
includes the ALPN offer. A job's own requests, the retry after a solve among
them, offer HTTP/1.1 only. So teapot sends the solve browser's requests
upstream with an HTTP/1.1-only offer too, even when `proxy.http2` is on. A
clearance captured by hand through the proxy with `proxy.http2` on was earned
with an HTTP/2 offer, and such a site can refuse it on a job's requests.

The job solver supports a limited set of JavaScript clearance challenges.
Image CAPTCHAs and plain flow replay remain outside its coverage. The optional
impersonation backend can compare a browser profile in the diagnostic. Treat
any result as an observation of that exchange. Manual clearance is scoped to
its exact host and recorded identity. The target owner can allowlist an
authorized test source.

The impersonate backend is a reachability aid. It sends GET and HEAD only, with
no request bodies, over HTTP/1, one request at a time per engine. It rejects
`Content-Length`, `Transfer-Encoding`, duplicate header names and upgrades, and
limits one exchange to 10 seconds. Its TLS handshake follows the browser
profile, but it does not speak HTTP/2.

Teapot does not switch a host on its own. `[challenge] auto-impersonate`
defaults to `false`. On the first challenge from a host on the native backend,
teapot reports that the host is behind bot protection. The CLI shows this as
advice in the JSON envelope and the text output, and the TUI shows the same
notice. It includes the exact command that switches that host, for example
`teapot config set upstream.backend '{ "app.example.test" = "impersonate" }'`.
The command replaces the whole `upstream.backend` map, so include any entries
already set. Restart the engine to apply it. A switched host serves only GET and
HEAD, on every port, until you remove the entry and restart.

To get the old behaviour, set `teapot config set challenge.auto-impersonate true`
and restart. The first challenge then switches the exact host for the engine's
lifetime, across its ports, and audits the change. A later edited POST or
replay to that host is refused before sending. The switch notice includes the
recovery command `teapot config set challenge.auto-impersonate false`. Run it
in the project, then restart the engine to use native transport again. Configs
that already set this key keep their value.
