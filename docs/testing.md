# Scan and test

Browse or capture the authorized application first. The scan guide covers
passive checks, dry-run estimates, active scans and budgets. Review the
estimated requests and your authorization before active testing.

Findings record evidence. Leads flag candidates for manual investigation.
The fuzz guide covers payload positions and results. The built-in authorization
check `authz.idor` runs in Rust and reserves its ID from Lua registration.
See [Race testing](race.md) for concurrent replay.

```sh
teapot guide scan
teapot guide findings
teapot guide leads
teapot guide fuzz
teapot guide checks
```
