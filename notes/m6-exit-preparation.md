# M6 exit preparation (not qualification)

This is the original checklist, retained as preparation rather than release
evidence. Its `Pending` cells are not a status tracker; the current source,
archive hashes, test results and feature-by-feature reconciliation are in
[the M6 exit record](m6-exit.md). Test names and historical reports below were
leads for qualification, not proof of an installed artifact.

## Procedure

1. Once the lead releases final qualification, synchronize to the integrated tree and record its commit and cleanliness. Review `bn-jyc2` dependencies and current CI/review state. Historical Seal `cr-3ccdbz` was BLOCK on an older packaging target; the corrected packaging diff received a separate packaging-only LGTM in `cr-35x2bc`. Compare the final candidate's packaging inputs to that reviewed snapshot and confirm the JSON verdict. Passing tests alone do not replace the review.
2. Build using `just release`, record its log and artifact hash; run `just package-check <archive>`, inspect archive layout and notices, extract into a fresh isolated prefix, record extracted binary and notices hashes and run that binary's `version --json`. Compare build metadata to the source tree. Run all remaining demonstrations with the extracted binary and isolated HOME/XDG/project paths; document any test harness that instead executes a Cargo-built binary.
3. Run the section 3 acceptance suites, all M6 suites and `just browser-tests` on the integrated tree. Record command, exact test names, pass/fail, environment and artifact identity. Perform M6 real runs: curl and Chromium HTTP/2, WebSocket intercept/edit/inject, SOCKS5 with curl, impersonation against the loopback fingerprint gate, clearance during a scan, and `doctor --target`. Confirm protocol values from captured flows and peer evidence.
4. Repeat M2 intercept/edit/replay/compare and out-of-scope refusal independently in the TUI and CLI on the installed binary. Record each action and output. The adopted bn-2nx Q9 decision is a recorded `--no-enforce` loopback testbed repeat; perform an additional enforced session only if the owner supplies a non-loopback target. Missing that target alone does not block exit. Record the enforcement boundary honestly.
5. Complete `teapot demo` in the TUI, run an independent help-only agent trial to capture HTTP/2 and WebSocket and report protocols, and check the platform and limitations page against the observed release. Record findings and failures, not just successes.
6. Reconcile every row below to an exact test name or recorded command and output, and each M6 row to both its acceptance test and a real installed-binary run. Any unmet yes is a blocker or explicit owner decision. Only after all criteria and dependencies pass, update `notes/m6-exit.md` and plan section 11 with the actual date, M6.5/M7 follow-ups and limits; follow the lead's review and handoff process.

## Section 3.1 and 3.2 inventory

| Feature | Evidence to bind to final tree |
|---|---|
| Regular (explicit) HTTP/HTTPS proxy | Pending: identify exact test and run result |
| TLS interception with a generated CA | Pending: identify exact test and run result |
| Reverse proxy mode | Pending: identify exact test and run result |
| Upstream proxy chaining | Pending: identify exact test and run result |
| SOCKS5 mode | Pending: identify exact test and run result |
| Pass-through for pinned or uninteresting hosts | Pending: identify exact test and run result |
| HTTP/1.1 | Pending: identify exact test and run result |
| HTTP/2 | Pending: identify exact test and run result |
| WebSocket capture | Pending: identify exact test and run result |
| WebSocket intercept, edit, inject | Pending: identify exact test and run result |
| Intercept (pause, edit, resume, drop) | Pending: identify exact test and run result |
| Replay with edits | Pending: identify exact test and run result |
| Modify headers and body by rule | Pending: identify exact test and run result |
| Map remote, map local, block | Pending: identify exact test and run result |
| Sticky cookies and sticky auth | Pending: identify exact test and run result |
| Filter expressions | Pending: identify exact test and run result |
| Save and load flows | Pending: identify exact test and run result |
| Export as curl, HTTPie, raw | Pending: identify exact test and run result |
| Streaming responses and large bodies | Pending: identify exact test and run result |
| Anti-cache, anti-compression toggles | Pending: identify exact test and run result |
| Scripting with event hooks | Pending: identify exact test and run result |
| Headless mode (`mitmdump`) | Pending: identify exact test and run result |
| Custom commands and key bindings | Pending: identify exact test and run result |
| Proxy history with search | Pending: identify exact test and run result |
| Scope | Pending: identify exact test and run result |
| Site map | Pending: identify exact test and run result |
| Repeater | Pending: identify exact test and run result |
| Intruder / fuzzer | Pending: identify exact test and run result |
| Passive scanner | Pending: identify exact test and run result |
| Active scanner | Pending: identify exact test and run result |
| Crawler (spider) | Pending: identify exact test and run result |
| Content discovery | Pending: identify exact test and run result |
| Session handling | Pending: identify exact test and run result |
| Authorization testing (Autorize, ZAP access control) | Pending: identify exact test and run result |
| Decoder | Pending: identify exact test and run result |
| Comparer | Pending: identify exact test and run result |
| Findings and reporting | Pending: identify exact test and run result |
| Extensions | Pending: identify exact test and run result |
| Automation | Pending: identify exact test and run result |
| Authorization matrix | Pending: identify exact test and run result |
| Engagement rules (addresses, window, ceilings, revocation) | Pending: identify exact test and run result |
| Leads queue | Pending: identify exact test and run result |
| Request minimiser and one-line reproduction | Pending: identify exact test and run result |
| Macros with automatic correlation | Pending: identify exact test and run result |
| Race-condition testing (Turbo Intruder) | Pending: identify exact test and run result |

## Section 3.3 check inventory

Each bullet includes multiple checks where stated; bind each individual bundled check to its relevant test or run, including clean controls where applicable.

| Check family | Evidence to bind to final tree |
|---|---|
| Security headers: missing or weak `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, framing protection, `Referrer-Policy`, `Permissions-Policy`. | Pending: identify exact test and run result |
| Cookies: missing `Secure`, `HttpOnly`, `SameSite`; misuse of `__Host-` and `__Secure-` prefixes; session token in URL. | Pending: identify exact test and run result |
| CORS: wildcard with credentials, `null` origin allowed. | Pending: identify exact test and run result |
| Information disclosure: server and framework version banners, stack traces, internal IP addresses, source maps, directory listings, secrets matching known key formats. | Pending: identify exact test and run result |
| Transport: mixed content, sensitive forms over HTTP, cacheable authenticated responses. | Pending: identify exact test and run result |
| JWT: `alg: none`, long or missing expiry, sensitive claims. | Pending: identify exact test and run result |
| CSRF: state-changing form or request with no token and no `SameSite` protection. | Pending: identify exact test and run result |
| Reflection: a request parameter value appears in the response. A lead (9.6) and a hint the probe stage reads (9.2), never a finding; it feeds the active XSS check. | Pending: identify exact test and run result |
| Reflected XSS, with context detection (HTML, attribute, script, URL). | Pending: identify exact test and run result |
| SQL injection: error-based, boolean differential, time-based. | Pending: identify exact test and run result |
| OS command injection (time-based). | Pending: identify exact test and run result |
| Path traversal and local file inclusion. | Pending: identify exact test and run result |
| Server-side template injection. | Pending: identify exact test and run result |
| Open redirect. | Pending: identify exact test and run result |
| CRLF and header injection. | Pending: identify exact test and run result |
| Host header injection. | Pending: identify exact test and run result |
| CORS origin reflection. | Pending: identify exact test and run result |
| XML external entities (in-band). | Pending: identify exact test and run result |
| Exposed files: `.git/HEAD`, `.env`, backups, common admin paths. | Pending: identify exact test and run result |
| Authorization: the `authz compare` engine run as a check (`authz.idor`, the one check written in Rust). It runs only when the scan names sessions (`--sessions a,b`) and follows the scan's method rule (9.2). | Pending: identify exact test and run result |

## Candidate test entry points, not yet results

At preparation time, `crates/teapot/tests/cli/m6_exit.rs` contained only a module comment; it now holds the focused archive-driven installed smoke test. Useful starting points include `m6_http2_interop::installed_h2_clients_are_captured_and_h2c_is_refused`, `m6_socks::curl_via_all_proxy_records_https_and_cannot_reach_a_port_outside_the_pass`, `m6_doctor_target::loopback_trial_covers_fingerprint_clearance_and_rechallenge_cases`, `m6_demo`, `m6_websocket`, `m6_clearances`, `m6_release::version_json_reports_build_metadata`, `m5_exit`, `m5_false_positives`, `m2_trial`, `m2_surface` and `interop_lab`. Verify each actual assertion, runtime prerequisites, test artifact, and current source before using it as evidence. Existing performance and HTTP/2 race qualification in `notes/m6-exit.md` is source-bound to earlier commits and must not be recast as final-tree evidence without checking applicability.
