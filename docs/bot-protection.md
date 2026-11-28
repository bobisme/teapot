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

The job solver supports a limited set of JavaScript clearance challenges.
Image CAPTCHAs and plain flow replay remain outside its coverage. The optional
impersonation backend can compare a browser profile in the diagnostic. Treat
any result as an observation of that exchange. Manual clearance is scoped to
its exact host and recorded identity. The target owner can allowlist an
authorized test source.
