# M6 exit record

**M6 local release exit, 2026-11-28.** The packaged candidate and milestone
sign-off are tracked in `bn-jyc2`. This record qualifies the local Linux
archive and its installed binary. The final handoff `just check` is the gate
for this record; the lead merges the checked tree and runs `just install` on
integrated main.

## Final local release candidate

On 2026-11-28, `just check` passed on the clean integrated candidate commit
`f3cef69ae2e0ac5b7f16bf5b38263de8d9051c0b`: 6,526/6,526 Nextest
tests, lint and doctests. `just release` built a **local candidate archive**
from that exact commit. No hosted GitHub Actions release, draft, or upload ran
for this candidate. The archive is
`dist/teapot-0.1.0-x86_64-unknown-linux-gnu.tar.gz`, SHA-256
`98c17ae7b9373eaaaf7f12196f257271fa7b9f872d88c70c7ac5c48257d954b1`.
Its extracted executable is 74,908,800 bytes, mode 0755, SHA-256
`ffae8f295be56b9387f57320f45f882de0c316ae83d4ddfbe1ee5fdd0ffc5e0c`.
The notices are 444,201 bytes, mode 0644, SHA-256
`04709baa81423b1409c042f060886771df176a17d06f012fd24b8efa94fa2ad0`.
The archive sidecar checksum, exact seven-entry layout, `just package-check`
(374 crates, 17 riders), and the archive-driven installed smoke test passed.
The release build took 77.77 s wall time and peaked at 4,539,240 KiB RSS. The smoke
extracts to a fresh prefix, runs outside the checkout with isolated XDG paths,
and checks the release target, exact `f3cef69a` commit and impersonation build
metadata. The
excluded M5 catalogue, reproduction and false-positive suite passed 12/12 via
`just exit-tests` on the integrated workspace (Nextest
`448f2e05-7e43-48ec-a8a3-3d520cc11386`).
This is an extracted-prefix installation. The separate project rule to run
`just install` on integrated main and verify the PATH binary belongs to the
lead after merge. The prior v0.1.0-rc.1 hosted workflow succeeded and has
draft prerelease `461050543`; it does not qualify this `f3cef69a` local
candidate.

Note (2026-12-03, bn-jcn9): hosted CI was red from 2026-11-25 through this
exit. Only the local `just check` above gates this record. The 6,526 figure
counts the default build only: it leaves out the feature-gated tests (for
example those of the `impersonate` feature, run by `just check-impersonate`).

The integrated `just browser-tests` run passed all 21 real-Chromium cases with
zero skips or unsupported cases (Nextest `f7c7b86a-4aed-44fc-ad3a-f96c3ce090e4`,
`target/browser-tests/run-20261128T102148Z.log`). This includes HTTP/2,
clearance capture and cleanup, SPA crawl, and enforcement under Playpen 0.2.0
with `pass-broker-v1` and Hallpass revision
`7c06ea837ab6aa98858dc18e4be1fbaf6f3e85ff`. Playpen was built from clean
`/home/bob/src/playpen` commit `4ab7426` into this workspace's ignored target;
the checkout and live service were not changed. The interop lab's pass lives in
its own private temporary directory,
outside the lab's writable working directory, as Playpen 0.2 requires. The
focused enforced case also passed 1/1. The strengthened archive-driven
installed smoke passed 1/1 (Nextest `f22003ff`). It binds the sidecar's one
digest and filename to the computed input archive SHA-256, then compares all
seven members in order with duplicates retained and their directory/regular
file types before extraction or execution.

### Final extracted-prefix session

The `f3cef69a` archive was extracted under
`target/m6-exit/release-final-install/`. Its binary ran through an isolated
HOME/XDG wrapper against a separate project under
`target/m6-exit/release-final-manual/`. The local testbed listened on HTTP port
36137 and HTTPS port 40371. Hallpass allowed only `127.0.0.1` and `localhost`
on those two ports; `hallpass check` found zero problems with digest
`sha256:911aae1bfad648116cdbed79d0f24186751d4bcc923210349cc2c4ed8e7eca97`.
Playpen cannot enforce a loopback destination, so this session used
`--no-enforce`. The proxy, browser, testbed, TUI and demo exited afterward;
the runtime directory under `/tmp/tm6rel` used 4 KiB.

- CLI M2: intercepted order flow 2 and edited `items[0].qty` from 1 to -1,
  obtaining the planted HTTP 500. Replaying quantity 2 created flow 3
  (parent 2), HTTP 200; `flows diff` showed the JSON field and status change.
  Replaying to `127.0.0.2` returned `out-of-scope`, exit 4, without sending.
- WebSocket: flow 4 completed a 101 upgrade. Its client sent `original`, which
  the intercept changed to `edited`; the echo was `edited`. A later `drop-me`
  frame was dropped, `forward-me` was forwarded and echoed, and an injected
  server-bound `injected` frame was echoed. `flows ws list 4` retained the
  message sequence 0–8 including the close frames.
- The exported Teapot CA verified curl over HTTPS through both the explicit
  proxy and SOCKS5h listener. Both clients negotiated HTTP/2; captured flows
  5/6 have `proto:h2` (the `/health` path intentionally returned 404).
  `doctor --target` made two bounded GETs; native and impersonate both met
  the synthetic Akamai challenge, with no failing doctor check.
- The installed CLI `config set challenge.clearance-cookies` accepted the
  fixture's `teapot_clearance` cookie name. Seed flow 7 was the planted 403;
  a bounded scan completed with browser-solve HTTP/2 flows 11/12 (403 then
  200) and later scan flows 13–16 at 200. The store had one `localhost`
  clearance with a cookie, User-Agent, three client hints and egress binding;
  only presence and counts were queried. After a drop, separate built-in
  Chromium produced HTTP/2 proxy flows 19/21 (403 then 200), verified four
  renderers at seccomp mode 2 and removed its profile. A second exact-host
  drop returned `dropped=true`; the clearance table then had zero rows. The
  audit event table recorded both successful drops and the CLI config set.
- TUI M2: filtered to order flow 2, edited its request body from quantity -1
  to 2 and sent flow 23, HTTP 200 with `total_qty:2`. `Ctrl+d` showed
  `$.items[0].qty` changing -1 to 2 and status 500 to 200. Retargeting that
  editor to `127.0.0.2` offered to add scope; Esc preserved the refusal,
  `out-of-scope`, exit 4, and no send.
- A first TUI send in the earlier engine returned `the impersonate backend
  refused the request: request framing headers cannot be rebuilt safely` for
  a JSON POST with `Content-Length`. The impersonate backend accepts only
  bodyless GET/HEAD and rejects framing headers. The project audit records a
  `localhost` native-to-impersonate auto-switch request (event 21), the scan
  reports `switched`, then the TUI refusal appears in event 27. Source uses
  an engine-lifetime exact-host override shared by relay and replay across
  ports; it explains how a later same-host body-bearing replay can refuse
  before sending. A per-request transport trace was not retained, so that
  individual path remains an inference. Its PTY transcript is retained as
  `m6-final-tui`. After engine stop/start (events 28–30), native TUI flow 23
  passed. [Bot protection](../docs/bot-protection.md) documents disabling
  auto-impersonation and restarting to recover native transport.
  *Note 2026-12-02 (bn-2s4b):* this refusal came from the auto-switch
  being on by default. `[challenge] auto-impersonate` now defaults to `false`:
  a challenge no longer switches the host, and the first-challenge notice
  prints the command to switch it by hand, with the backend's limits (GET and
  HEAD only, no bodies, HTTP/1, one request at a time).
- The extracted `teapot demo` used a separate bundled loopback project and
  completed all six tour checkboxes: edited login intercept; edited order
  replay; Bob versus anonymous authorization comparison (job 1: one same,
  one denied); completed bounded XSS form scan (job 2: six requests, no
  finding); 20-request one-time coupon race (job 3: 20 successes and a high
  `race.condition` finding 8); and reading that finding plus exporting a
  redacted Markdown report, mode 0600. The scan checkbox attests completed
  work, not a positive XSS result.

### Earlier integrated extracted-prefix session

The `ac7c0cf2` archive was extracted under `target/m6-exit/final-install/`.
Its binary ran with an isolated project and HOME/XDG directories outside the
checkout's source tree. The local testbed listened on HTTP port 34225 and HTTPS
port 36189. Hallpass permitted only `127.0.0.1`/`localhost` on those ports;
`hallpass check` reported zero problems and digest
`sha256:8fb2331bb0c2da8467ee848c7f0ed4b5995eef94f1300c6a9b849f9e75e99580`.
Playpen cannot enforce a loopback destination, so this local run used
`--no-enforce`; Teapot's pass and scope gates remained active. The engine and
testbed were stopped after the session.

- The extracted CLI accepted `config set challenge.clearance-cookies
  '{ cloudflare = ["teapot_clearance"] }'`. Seed flow 1 was the planted 403
  Cloudflare challenge. A bounded `scan start 1 --checks xss.reflected
  --max-requests 12 --max-time 120 --wait --yes` completed with eight sent
  requests. Browser-solve flows 5/6 were HTTP/2 403 then 200, and exactly one
  `tag:retry:clearance` flow 7 returned 200, linked to the challenged scan
  flow 3. The store had exactly one `localhost` clearance with a cookie,
  User-Agent, three client hints and egress binding; only presence/counts were
  queried, never credential values.
- After dropping that record, a separate `teapot browser --headless` load of
  the challenge returned captured HTTP/2 flows 14 (403) and 16 (200), both
  complete. The browser reported four renderers under seccomp mode 2 and
  `profile_removed=true`. The engine logged a credential-free notice with
  `teapot clearances drop localhost`. That command returned `dropped=true`;
  the clearance table then had zero rows, and the audit table recorded two
  successful drops and the CLI config change.
- With `localhost` temporarily removed from scope, replay of flow 14 exited
  4 with `out-of-scope` and said nothing was sent. Scope was restored. Curl
  through the explicit listener negotiated HTTP/2 and returned 200 (flow 18,
  `proto:h2`); curl through SOCKS5h did the same (flow 19, `proto:h2`). Both
  verified the exported Teapot CA rather than disabling client TLS checks.
- `doctor --target` against the pinned `localhost` fingerprint fixture sent
  two bounded requests. Native and impersonate were both challenged by the
  synthetic Akamai gate, as expected. The browser prerequisite check found
  four Chromium renderers under seccomp mode 2.

Two setup diagnostics are excluded from those successes. The first pass had
an invalid label containing a space, so it allowed no traffic; the label was
corrected and validated before the run above. The first doctor attempts saw
`::1` outside the IPv4-only pass and then a name-required refusal for a bare
IP; pinning `localhost` to `127.0.0.1` and restarting the engine produced the
two-request result. A manual browser launched immediately after the scan's
temporary backend switch had an upstream-close error; a fresh engine produced
the separate 403-to-200 manual witness above.

An independent native Codex agent used only Teapot's CLI/subcommand help and
the fixture coordinates. From its own isolated project, the extracted binary
captured HTTP/2 flow 2 with status 200 and WSS flow 3 with status 101. The
external `websocat` client got its 14-byte echo; stored client-to-server and
server-to-client text frames matched. The agent had to consult `websocat
--help` to specify Teapot's SOCKS5 listener, and set `SSL_CERT_FILE` when
starting the engine to trust the private origin CA. `guide websocket` and
[the protocol page](../docs/protocols.md) now explain these steps. The final
`f3cef69a` archive above includes that guide change and passed installed smoke.

### Earlier installed loopback session

The remaining manual evidence below came from the earlier installed
`fbb1fb54` candidate. They are retained for provenance; the final
extracted-prefix session above requalified the changed product paths. The
anti-cache rule workflow below was not repeated on the final binary, whose
rule engine is unchanged by the guide and exit documentation changes.

The extracted binary ran from a fresh prefix with isolated HOME/XDG/project
paths. A Hallpass granted only `127.0.0.1` and `localhost` on the two testbed
ports; the proxy was started with `--no-enforce` because Playpen cannot
enforce loopback traffic. This is an unenforced testbed run, not evidence of
enforced egress. The proxy, testbed and TUI were stopped after the session.

- Curl HTTPS through the explicit proxy negotiated HTTP/2 (`http_version=2`),
  returned 200 and stored flow 1 as `proto:h2`. Curl through the same listener
  as SOCKS5h also returned 200 over HTTP/2 and stored flow 5 as `proto:h2`.
- `doctor --target https://localhost:<testbed-port>/app/challenge/fingerprint`
  with `--fingerprint-trial --json` completed two bounded requests. Native and
  impersonate were both reported challenged by the planted Akamai gate, as
  the fixture expects; the sandbox check found four Chromium renderers under
  seccomp mode 2.
- For anti-cache, two live `rules add set-header --remove` rules removed
  `If-None-Match` and `If-Modified-Since` from the origin echo. A third set
  `Accept-Encoding: identity` for anti-compression. Toggling all three off
  restored the original conditional and encoding headers. This is a
  three-rule on/off workflow; there is no dedicated one-click toggle.
- CLI intercept held order flow 8. Editing `items[0].qty` from 1 to -1
  produced the planted HTTP 500 stack trace; replaying it with quantity 2
  created flow 9, HTTP 200, with a diff showing the request and response
  changes. A replay with an edited destination `127.0.0.2` was refused with
  exit 4 (`out-of-scope`) before sending.
- WebSocket flow 10 completed the 101 upgrade. The client-to-server text
  message was held, edited from `original` to `edited`, and received as
  `edited`. An edit attempted while `127.0.0.1` was removed from scope was
  refused and remained paused; restoring scope allowed the edit. A later
  message was dropped, one forwarded, and `flows ws send --to server --yes`
  injected a frame that the client received. `flows ws list` retained the
  edited, dropped, relayed and injected message records.
- The installed TUI independently intercepted order flow 12 and edited
  quantity 1 to -1; the origin returned HTTP 500. Its replay editor changed
  -1 to 2, creating flow 13 (parent 12), HTTP 200. The TUI `Ctrl+d` diff showed
  JSON quantity -1 to 2 and response 500 to 200. On flow 14 the TUI editor
  changed the absolute URL from `127.0.0.1` to `127.0.0.2` and updated Host.
  The scope dialog offered to add that address; Esc left it out of scope and
  the footer reported `out-of-scope, exit 4`, not sent, still paused. Dropping
  it produced a client 502 `intercept-dropped` with “nothing was sent.”
- The installed `teapot demo` opened its TUI tour against a separate bundled
  loopback practice app. All six engine-evidence checkboxes completed:
  intercepted and edited login; edited replay of an order; Bob versus anon
  authorization comparison (three requests); completed form scan (247
  requests); one-shot 20-request coupon race (20 successes, a recorded
  `race.condition` finding); and reading a finding plus exporting a redacted
  Markdown report (mode 0600). The chosen XSS scan page yielded no finding;
  the tour's scan checkbox attests completed work, not a positive XSS result.

### Section 3.3 bundled-check reconciliation

`just exit-tests` passed the exact-catalogue test
`m5_exit::the_m5_exit_scan_finds_the_catalogue_inside_its_budget_and_every_finding_reproduces`
and the clean-control test
`m5_false_positives::a_thorough_scan_of_every_clean_control_exits_0_with_fail_on_and_finds_nothing`
on the earlier `fbb1fb54` candidate and again on the integrated workspace
with 12/12 passing. The catalogue asserts each planted
check, endpoint, insertion point and finding identity exactly; the latter
test requires every clean control to stay silent. The 12/12 `just exit-tests`
result also includes focused reproduction tests. The IDs below map every
section 3.3 bullet to that catalogue.

| Section 3.3 family | Planted check IDs or separate evidence |
|---|---|
| Security headers | `headers.csp-missing`, `headers.csp-weak`, `headers.hsts-missing`, `headers.hsts-weak`, `headers.content-type-options-missing`, `headers.content-type-options-invalid`, `headers.framing-missing`, `headers.referrer-policy-missing`, `headers.referrer-policy-weak`, `headers.permissions-policy-missing` |
| Cookies and URL tokens | `cookies.no-secure`, `cookies.no-httponly`, `cookies.no-samesite`, `cookies.host-prefix`, `cookies.secure-prefix`, `cookies.session-in-url` |
| Passive CORS | `cors.wildcard-credentials`, `cors.null-origin`, `cors.broad-policy` |
| Information disclosure | `disclosure.server-banner`, `disclosure.x-powered-by`, `disclosure.aspnet-version`, `disclosure.stack-trace`, `disclosure.internal-ip`, `disclosure.source-map`, `disclosure.directory-listing`, `disclosure.secret-aws-access-key`, `disclosure.secret-github-token` |
| Transport | `transport.mixed-content`, `transport.form-http`, `transport.cacheable-auth` |
| JWT | `jwt.alg-none`, `jwt.long-expiry`, `jwt.no-expiry`, `jwt.sensitive-claims` |
| CSRF | `csrf.form-no-token` |
| Reflection as a lead, not a finding | `lead.reflection` is exercised by `leads` and the M5 exit history; the XSS probe consumes reflection evidence. It is deliberately absent from the exact finding catalogue. |
| Reflected XSS, HTML, attribute, script, URL contexts | `xss.reflected` (separate planted context rows) |
| SQL injection | `sqli.error`, `sqli.boolean`, `sqli.time` |
| OS command injection | `cmdi.time` |
| Traversal / local file inclusion | `traversal.file` |
| Server-side template injection | `ssti.arith` |
| Open redirect | `redirect.open` |
| CRLF / header injection | `crlf.header` |
| Host header injection | `host.header` |
| CORS origin reflection | `cors.reflect` |
| XML external entities | `xxe.inband` |
| Exposed files | `exposed.files` (separate `.git/HEAD`, `.env`, backup and admin-path catalogue rows) |
| Authorization IDOR | `authz.idor` in the M5 exit's session-backed scan and `authz_compare::the_planted_idor_is_same_the_controls_denied_and_no_value_is_shown` |

### Section 3.1 and 3.2 feature map

This map ties each `yes` row to a named test or an installed-candidate action
above. The final integrated check, browser suite and package rerun are the
acceptance gates. Test names refer to
`crates/teapot/tests/cli/` unless prefixed `lab::`; `lab::` cases are under
`crates/teapot-engine/tests/lab/`.

| Plan row | Witness |
|---|---|
| Regular HTTP/HTTPS proxy | `proxy_mode::regular_mode_is_the_default_and_its_wire_behaviour_is_unchanged`; final installed curl flows 5/6 and order flow 2 |
| TLS interception with generated CA | `browser::run_curl_over_https_is_captured`; final installed CA export and HTTPS flows 5/6 |
| Reverse proxy | `reverse::curl_through_a_reverse_listener_reaches_the_testbed_and_is_captured` |
| Upstream proxy chaining | `upstream::a_send_goes_through_the_proxy_and_the_credential_is_never_written` |
| SOCKS5 | `m6_socks::curl_via_all_proxy_records_https_and_cannot_reach_a_port_outside_the_pass`; final installed SOCKS5h flow 6 |
| Pass-through for pinned or uninteresting hosts | `lab::passthrough::an_ignored_host_is_tunnelled_untouched_and_summarised`, `lab::passthrough::a_pinned_client_switches_an_ordinary_host_after_the_threshold` |
| HTTP/1.1 | `interop::curl_python_node_and_bun_through_teapot_run_plain_and_tls_are_captured`; final installed order flow 2 |
| HTTP/2 | `m6_http2_interop::installed_h2_clients_are_captured_and_h2c_is_refused`; final installed curl flows 5/6, `proto:h2` |
| WebSocket capture | `m6_websocket::hostile_payloads_are_escaped_unless_raw`; final installed flow 4 and `flows ws list 4` |
| WebSocket intercept, edit, inject | `m6_ws_intercept::fragmented_edit_releases_control_first_and_store_keeps_both_payloads`, `m6_ws_intercept::server_to_client_edit_uses_the_right_direction_and_is_never_masked`, `m6_ws_inject::injections_wait_for_a_message_boundary_are_masked_and_audited_in_order`; final installed flow 4 edit, drop, forward and server injection |
| Intercept pause, edit, resume, drop | `intercept::an_agent_intercepts_edits_and_resumes_a_request_with_json_only`; final installed CLI flow 2 and WebSocket flow 4 |
| Replay with edits | `replay::an_edited_target_moves_the_replay_and_every_fix_works`; final installed CLI flow 3 and TUI flow 23 |
| Modify headers and body by rule | `rules::a_running_engine_applies_a_rule_to_the_next_request`, `lab::rules::replace_rewrites_buffered_bodies_both_ways_and_skips_streamed_ones`; installed anti-cache header changes |
| Map remote, map local, block | `lab::rules::map_remote_spends_one_unit_per_request_it_sends`, `lab::rules::an_approved_map_local_rule_answers_from_its_file`, `lab::rules::block_answers_locally_and_sends_nothing` |
| Sticky cookies and sticky auth | `sessions::every_verb_in_text_and_json`, `session_flag::the_flag_the_default_and_every_change_reach_a_running_engine` |
| Filter expressions | `flows::a_filter_syntax_error_is_a_usage_error`; installed `host:localhost` and `is:websocket` selections |
| Save and load flows | `flows_import::an_exported_har_imports_back_equal_and_the_project_verifies` |
| Export as curl, HTTPie, raw | `flows::export_to_stdout_and_to_a_private_file`; `flows export --help` lists all three formats |
| Streaming responses and large bodies | `lab::streaming::large_bodies_are_relayed_byte_exact_both_ways_with_odd_pieces`, `lab::streaming::a_one_gib_download_is_relayed_in_bounded_memory` |
| Anti-cache, anti-compression toggles | Installed three-rule on/off origin echo above; `teapot guide rules` now names each rule and separate toggle |
| Scripting with event hooks | `scripts::an_added_script_runs_after_reload_and_a_broken_edit_keeps_the_old_revision` |
| Headless mode | `proxy::start_twice_returns_the_same_engine_and_status_shows_its_health`; final installed detached proxy session |
| Custom commands and key bindings | `script_commands::the_8_1_command_runs_from_the_cli_and_is_listed_while_the_engine_runs`; `teapot-tui::sim::keymap::a_user_keymap_rebinding_r_takes_effect` |
| Proxy history with search | `flows::list_pages_with_a_cursor_and_says_how_to_continue`; 100,000-flow search qualification in [M6 performance](m6-perf.md) |
| Scope | `scope::a_running_engine_refuses_the_host_as_soon_as_remove_returns`; installed CLI and TUI refusal to `127.0.0.2` |
| Site map | `sitemap::the_default_view_is_a_tree_in_text_and_json` |
| Repeater | Installed CLI/TUI replay and diff sessions above; `flows_diff::diff_of_a_replay_shows_the_changed_qty_and_the_status_line` |
| Intruder / fuzzer | `fuzz::a_hundred_payloads_give_a_hundred_rows_and_the_match_marks_the_planted_one` |
| Passive scanner | `scan::a_passive_scan_replays_in_scope_history_and_explains_zero`; M5 exact-catalogue test above |
| Active scanner | M5 exact-catalogue and clean-control tests above; installed demo form scan job 2 |
| Crawler | `crawl::the_crawl_of_the_testbed_finds_every_http_endpoint_and_never_logs_out`; `crawl_browser::real_chromium_crawls_the_testbed_spa_as_alice_and_refuses_the_off_scope_fetch` |
| Content discovery | `fuzz::content_discovery_finds_the_planted_paths_and_marks_nothing_else` |
| Session handling | `sessions::every_verb_in_text_and_json`; `macros_run::a_paused_session_resumes_and_its_next_logged_out_answer_gets_one_login_and_one_retry` |
| Authorization testing | `authz_compare::the_planted_idor_is_same_the_controls_denied_and_no_value_is_shown`; installed demo comparison job 1 |
| Decoder | `decode::encode_prints_the_result_alone_and_json_describes_it`; `decode` JSON/JWT snapshots |
| Comparer | `flows_diff::diff_of_a_replay_shows_the_changed_qty_and_the_status_line`; final installed TUI diff 2/23 |
| Findings and reporting | M5 exact-catalogue and reproduction tests above; `findings_export::sarif_golden_validates_against_the_2_1_0_schema_and_has_the_required_fields`; installed demo report |
| Extensions | `scripts::an_added_script_runs_after_reload_and_a_broken_edit_keeps_the_old_revision` |
| Automation | `script_commands::the_8_1_command_runs_from_the_cli_and_is_listed_while_the_engine_runs`; `json_schema` and CLI snapshot suites |
| Authorization matrix | `authz_matrix::after_the_testbed_compare_the_idor_is_surprising_for_bob_and_the_control_is_not`; installed demo comparison |
| Engagement rules | `pass_gate_m2` and `lab::pass_gate` containment suites; installed loopback pass window and request ceiling display, explicitly unenforced |
| Leads queue | `leads::list_is_ranked_and_the_next_line_is_the_top_leads_follow_up` |
| Request minimiser and one-line reproduction | `flows_minimise::the_minimised_request_keeps_exactly_the_session_cookie_and_the_tenant_header`; `findings_repro::a_planted_finding_reproduces_and_with_the_fix_switch_on_it_is_fixed` |
| Macros with automatic correlation | `macros_run::the_testbed_checkout_runs_twice_with_new_tokens_and_one_order_each` |
| Race-condition testing | `flows_race::the_racy_coupon_race_records_a_finding`; `m6_http2_race::flows_race_exposes_http2_and_the_release_write_result`; final installed demo coupon race job 3 |

## HTTP/2 race qualification

The 2026-11-26 decision on `bn-2nbm` defines the release contract. A successful
race submits all held terminal frames in one plaintext transport write on one
fresh HTTPS HTTP/2 connection. The serialized protocol token
`http2-single-packet` remains the compatibility name for this procedure.
[Plan section 9.9](plan.md#99-race-conditions-and-request-smuggling).

The focused checks used source at
`2a0f984a6a7e7311b78a01dfbd40bae1dd6633d2` with the qualification wording changes.
The driver test and lab fixture source blobs are unchanged from that commit.
The commands below ran with permission to bind the existing loopback fixture.

| Command | Result |
|---|---|
| `cargo test --offline --locked -p teapot-engine --lib h2::driver::release_tests::release_accounting_covers_short_write_boundaries_and_io_errors_without_retry -- --exact` | 1 passed |
| `cargo test --offline --locked -p teapot-engine --test lab_scripts h2_race::` | 13 passed |

- The driver boundary test uses a counted `AsyncWrite` that responds
  immediately. In the success case, the writer accepts all 180 bytes for
  twenty terminal DATA frames in one write.
  The test also counts one write attempt in every injected failure case
  and checks exact accepted-byte and stream accounting at short-write
  boundaries and after write and flush errors. An ambiguous write error
  leaves twenty ambiguous streams. The driver attempts no retry.
  [Driver test source](../crates/teapot-engine/src/h2/driver.rs).
- `twenty_stream_coupon_race_completes_only_after_one_twenty_frame_release`
  exercises the engine with a test PKI and ALPN `h2` over virtual TCP. It
  asserts one dial and one accepted connection. The peer observes all twenty
  request heads before any stream completes, then sees twenty complete
  streams, all body bytes and a trailer that spans HEADERS and CONTINUATION.
  The engine reports twenty answered streams, twenty terminal frames in one
  write, and twenty sent requests and pass units. The frame count describes
  `END_STREAM` frames in the release, which can also carry CONTINUATION
  frames. The surrounding suite checks cancellation and deadlines, peer
  stream limits and refusal, admission and pass checks, and cleartext
  refusal before connecting.
  [TLS VirtualNet suite source](../crates/teapot-engine/tests/lab/h2_race.rs).

The two witnesses cover the plaintext write boundary and HTTPS HTTP/2
stream behavior. Syscall counts, TLS record boundaries, TCP segmentation,
NIC packet boundaries and peer arrival timing are outside the guarantee.
The engine's `release_spread_ns = 0` describes a shared release timestamp.

## Storage qualification

The final exact 100,000-flow storage qualification on
`fb975af2a870129e7d33ba3a2ddb6365fcbb0acd` passed capture, integrity, disk
and memory gates. The unpaused arm sustained 7,180 flows/s, 43.6% above the
5,000 flows/s target, committed all flows in 13.93 s, and drained the search
backlog in 17.77 s. The segmented control reached 8,206 flows/s excluding
22.32 s of deliberate pauses and drained in 0.20 s. Project, warm-project and
backup verification were clean in both arms; peak project-plus-backup use was
984.5 MB or less and peak RSS was 159 MB or less.

Common body-text counts remain outside T4 and the broadest full result set
remains outside T5. The worst qualified unpaused case,
`body:"invalid credentials"`, took 1,742.98/342.88 ms for a cold/warm count
and 1,731.9/358.0 ms for all matches. The `detail=column` trigram index leaves
14,467 candidate flows for exact residual evaluation. Every answer matched
the generated truth; this is a bounded first-release latency limit, not a
correctness exception. M6.5 will compare body-only `detail=full`, distinct-body
candidate confirmation and a Tantivy exact-substring side index before any
storage-engine migration.

The qualification retained the load, CPU-pressure, sampling and external-work
gates. Global I/O PSI was informational because a freshly restarted Ghostty
reproduced high I/O PSI with idle NVMe; ten quiet project-device samples and a
transient benchmark cgroup supplied the storage-specific gate. Four excluded
attempts are preserved and do not contribute results. Exact method, hashes,
query timings and evidence paths are in
[the M6 performance record](m6-perf.md#final-quiet-device-storage-run-bn-26wq).

The quiet M3/M6 Lua comparison cleared the 1,000 requests/s floor and the
focused five-unmatched-hook 2% median throughput target: the latter cost
0.27% over eight alternating rounds. One empty hook added less than the
200 µs p95 target in every qualified round. The no-script shared-path CPU
cost was nevertheless 37.4%–40.4% higher than M3 in the two proxy orders,
with throughput about 10% lower. The thread sampler localized part
of that increase to capture and proxy work; it is a documented first-release
performance limit, not an isolated Lua-hook regression. Methods, samples and
qualification limits are in [the quiet Lua repeat](m6-perf.md#quiet-lua-repeat-bn-1jc7).

## Packaging rider provenance

The original packaging review, `cr-3ccdbz`, remains BLOCK at
`b07c76f0f2d752aca3061f844ce80e7ca577f2d3`. Its HIGH finding
(`th-vp17t1`) identified four rider-bearing packages whose upstream revision
was unchecked. The gate compared the rider text to the separate asupersync
package's licence while `asupersync-macros`, `franken-decision`,
`franken-evidence`, and `franken-kernel` could change revision. Their names
would still satisfy the notice and exception checks. The original Seal ledger
and the stale `bn-1qmz` workspace retain that record.

The fix in `da88a9e745899e81033872ca1cca1926aa19522a` landed on main in
`b631e20a3e697a6e3ddd94074bf9eea8aedab25b`. The validator and fault tests are
byte-identical to the fix at the review target
`d31cf5955cbbab187ee45bdac1f84dfcf47c36ae`. The validator checks every
selected rider crate's Cargo source, repository, version and upstream revision,
rejects a dirty revision, and allows a local path only for the explicit
vendored `ftui-core`. It compares the notice text with the published
asupersync crate's `LICENSE` and the SHA-256 pinned for all three selected
upstream revisions. Fresh downloads on 2026-11-28 yielded
`32a82e0a5754e72e51fae44b65a936c831c07376f21c90f5fb9e76897fcc3509`
for each file.
[asupersync 0.6.2](https://raw.githubusercontent.com/Dicklesworthstone/asupersync/a5d23e8dd2c8d776bd02e2da8e38e6296600e84c/LICENSE),
[asupersync 0.6.0 support crates](https://raw.githubusercontent.com/Dicklesworthstone/asupersync/f9e5c17e45939818eeb025f7c6ab440ca7f7174e/LICENSE),
[Frankentui 0.7.0](https://raw.githubusercontent.com/Dicklesworthstone/frankentui/798efa0bb746601cea78b75ad8bc859f738a6456/LICENSE).

The focused checks on that target passed on `x86_64-unknown-linux-gnu`.
`just package-check` checked a fixture archive against 374 third-party crate
versions and 17 rider crates. All eight packaging fault tests passed, including
altered source, repository, version and revision for each of the four support
crates and output withholding when the notices check fails.
`bash scripts/package-release-test.sh` passed the reproducibility, checksum,
and staged-input checks. All six release workflow tests passed. A fixture
packaged with `--check` and verified against its checksum sidecar is retained at
`/tmp/teapot-bn-25fa-checked-fixture-pvygy3ux/` with SHA-256
`9eb71e22a309b20130452362a1b52c482ad864b580e05db292a0896feaf9736d`.
The release packager invokes the same archive validator before exposing the
package directory, archive or checksum.

The retained historical archive matches its recorded SHA-256
`09083adb1adad0bf8272e16c11ba8652ede2a6ffa6db0c9796309a5800e0b910` and all
four archived documents match `b07c76f0`. The frozen review target rejects
that archive because its README differs. The fixture checks qualify packaging
on the reviewed source. `bn-jyc2` owns the built binary and installed
release archive qualification against the actual candidate commit.

On 2026-11-28, an independent native Daybreak reviewer recorded a packaging-only
LGTM as `teapot-security` in `cr-35x2bc` at
`d31cf5955cbbab187ee45bdac1f84dfcf47c36ae`. The review records the original
verdict and the subsequent review of this evidence note. Its persisted base
is `818e151488cb4436d9ce1f99f4ba2fc8b1712b61`. The Seal votes define the
packaging scope within that commit range.
For the actual release candidate, compare the packaging inputs to this
reviewed snapshot and run the archive and installation checks recorded by
`bn-jyc2`.

For the local `f3cef69a` archive above, the package validator, packager,
notices inputs, `Cargo.lock`, licence files and rider policy are unchanged
from the reviewed `d31cf595` snapshot. The changed packaging inputs are the
README and the `INSTALL` text in `scripts/release.sh`; both give the concrete
checksum and installation commands. The archive's actual README and INSTALL
were inspected along with the exact layout and sidecar checksum. The final
security review must include these current instructions and the exit diff;
the prior packaging-only LGTM does not cover them.
