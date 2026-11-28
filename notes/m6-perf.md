# M6 performance

## Decoded body windows (bn-2oa9)

The release measurement opens a new `FlowReader` for each window, as
`flows show` does. It uses a deterministic 20,000,000-byte payload in a
20,001,548-byte gzip member with stored DEFLATE blocks. The counter sums the
bytes the decoder returns before the requested window is sliced. It excludes
the decoder's one-byte probes and measures neither wire I/O nor wall time.
The original path at `38cd2f9a`, with only the counter and harness added,
produced the same counts as the cache-disabled control below.

| Windows | Before, decoded bytes | With cache, decoded bytes |
|---|---:|---:|
| Sequential index, 20 windows of up to 1 MiB | 219,229,440 | 21,064,870 |
| Six 4 KiB windows at offsets 0, 10,000,000, 19,995,904, 4,096, 2,000,000, 19,995,904 | 52,020,480 | 20,016,384 |

With caching, the first index window emits 1,064,870 bytes and the first seek
emits 20,000,000. Each of the next 18 windows emits zero. In the second case,
the preview emits 16,384 bytes and the first seek emits 20,000,000. Each of the
remaining four windows emits zero. A single cold seek can decode more than
before. A cold offset-zero preview for a single gzip, Brotli, or zstd stream
uses the same read sizes as the full decode, including after short reads.
It stops after the first successful read past the window. This preserves the
bytes a read returns or withholds when it encounters a fault. Nested
encodings and deflate decode to the usual limits on their first read, so
intermediate stages and the raw-deflate fallback always have the same
allowance.

```sh
cargo test --release --locked -p teapot-store --lib coded_body_window_work \
  -- --ignored --nocapture
```

The measurement supports retaining the capped output once per body. It uses
the existing gzip, deflate, Brotli and zstd decoders without adding
codec-specific checkpoint state. Only engine `flows show` readers share the
cache. The LRU retains up to 40 MiB of decoded buffer capacity across at most
32 entries, keyed by blob hash and the ordered content codings. Every lookup
verifies the stored bytes against their BLAKE3 hash. This retains the cost of
reading and hashing the wire bytes even on a hit. Only blobs that fit within
the decode input cap can use the cache. Live bodies are eligible once sealed,
and stored-byte reads bypass the cache. A seek after
eviction decodes again. Concurrent cold requests may fill the same entry
independently and retain one result.

The decoder still applies the 20 MiB input and output caps, the expansion
ratio of 1,000 with a 1 MiB floor, and the three-coding depth cap. The ratio
comes from the existing implementation's recorded lead decision, which
supersedes the ratio of 100 quoted in plan §6.2. Capped or malformed output
keeps its partial bytes and stop status. Windowing the capped output also
lets a nested decode use the proper input for every stage.

## Test-suite timing (bn-uhm6)

At `b68aadc7` with the workspace's TMPDIR fixture changes, the CI-profile
nextest run passed 6,004 tests in 97.033 s (97.53 s command wall); 91 were
skipped. Its JUnit recorded 71 tests over 2 s, totaling 295.394 s. The host
was shared with another timing campaign, so the individual times include
contention. The original run log and JUnit were removed with this workspace's
rebuildable target during the subsequent disk cleanup; these figures are
retained from the tracker checkpoint and cannot now be independently audited.
All `target/bn-uhm6-*` logs cited in this section were likewise removed;
their paths identify the original evidence, not files currently available.
The first sandboxed attempt failed because loopback sockets were denied; it
is not included in these numbers.

### Fresh auditable paired run

Because the historical logs above were deleted, the final qualification used
a fresh immutable archive of `f987785a` as its before tree and this commit as
its after tree. Both ran the same CI-profile inventory with:

```sh
NEXTEST_PROFILE=ci cargo nextest run --workspace --locked --profile ci
```

The host was shared and the two trees required different rebuild work, so
compile-inclusive command wall is reported but is not a speedup claim. The
before run passed 6,169 tests (92 skipped) in 99.260 s nextest time and
241.30 s command wall, including a 2m21s local-crate rebuild. The final after
run passed the same 6,169 tests (92 skipped) in 100.589 s nextest time and
216.03 s command wall, including a 1m54s downstream rebuild. Summed JUnit
case time was 778.426 s before and 785.462 s after, another indication of
shared-host contention rather than a regression attributable to the removed
waits.

The auditable slow-case metric did improve: tests over 2 s fell from 74
(302.124 s total) to 70 (290.908 s total). The three findings/leads lock
tests and the proxy lock test fell from 2.088, 2.088, 2.095 and 2.083 s to
0.081, 0.087, 0.090 and 0.092 s. They now hold the real project lock while a
socket immediately answers with the wrong engine identity, proving the CLI
does not fall back to an in-process write without shortening production's
2 s start grace. The authz disconnected-caller case fell from 8.333 s to
0.610 s: a one-shot origin gate signals that the first replay is in flight,
the caller disconnects, and the test explicitly releases the response; the
later replays have no artificial delay.

The preserved evidence is under `.maw/recovery-evidence/bn-uhm6/`, outside
the rebuildable workspace target:

- `fresh-before-junit.xml` SHA-256
  `3f89a706989b80c7df9725812ef4e86a3876f0d09834a6cb9c79b7e63d05e41a`;
- `fresh-final-after-junit.xml` SHA-256
  `7adb8821da0dcdf96ff61ac66c287b57de38265d69db8dd72bdaf53417aa299f`;
- `fresh-final-stress-20.log` SHA-256
  `5e47512d64149c519ae606a03aac145ee42010d6fffb251aa2c236478871ef2a`;
- `fresh-authz-stress-20.log` SHA-256
  `08fc45e8a257002826b39ba537153716db99f0b1647643d2d9714f3b7d210e96`.

An earlier nominal after run reused the baseline test binary through a shared
Cargo target. Its JUnit still named the old proxy case and showed the four
2 s waits, so it was rejected rather than counted. The final artifact above
was accepted only after checking the renamed case and its individual times.

The baseline's 30 slowest cases, paired with their final times and
dispositions, are:

| # | Before (s) | After (s) | Test | Disposition |
|---:|---:|---:|---|---|
| 1 | 15.844 | 15.802 | `active_oscmd::planted_sleep_is_found_and_clean_and_jitter_controls_are_silent` | Keep: real planted, clean and jitter timing classification is the behavior under test. |
| 2 | 12.365 | 12.354 | `active_sqli::all_three_planted_sql_injections_are_found_and_name_their_technique` | Keep: covers error, Boolean and real time-based SQLi, including the timing probe lane. |
| 3 | 11.282 | 11.382 | `passive_checks::checks_that_burn_their_budgets_fail_alone_and_capture_writes_the_same` | Keep: 30 quiet and 30 budget-burning live captures exercise the follower and writer. |
| 4 | 8.959 | 8.981 | `crash::a_sigkill_at_any_moment_of_capture_loses_nothing_committed` | Keep: 16 seeded child kills and store reopenings cover distinct capture points. |
| 5 | 8.333 | 0.610 | `authz_compare::waiting_authz_compare_outlives_a_disconnected_caller` | Fixed: an origin entry/release gate replaces the fixed 2 s response delay. |
| 6 | 7.072 | 6.016 | `snapshots::help_examples_run_offline` | Keep: runs more than 60 published examples in isolated labs. |
| 7 | 7.036 | 7.028 | `tui_quit::termination_signals_respect_ownership_during_bootstrap_and_after_attach` | Keep: eight real-process signal, phase and ownership combinations; no timeout floor. |
| 8 | 6.738 | 6.773 | `m5_containment::the_pass_ceiling_holds_exactly_for_scan_and_fuzz_and_then_refuses_every_sender` | Keep: two live worlds spend exact scan/fuzz ceilings and recheck every sender. |
| 9 | 6.195 | 6.257 | `kill::sigterm_then_sigkill_mid_drain_leaves_a_project_that_verifies` | Keep: the exact real three-second signal sequence is the acceptance behavior. |
| 10 | 6.180 | 6.155 | `kill::sigterm_then_sigkill_3s_later_mid_capture_leaves_a_project_that_verifies` | Keep: same required signal sequence, during capture rather than drain. |
| 11 | 5.803 | 5.805 | `scan_timing::the_testbed_sleeper_confirms_alone_the_jitter_does_not_and_every_probe_is_a_counted_unit` | Keep: real sleeper/jitter classification and exact request accounting. |
| 12 | 5.616 | 5.549 | `crawl::the_crawl_of_the_testbed_finds_every_http_endpoint_and_never_logs_out` | Keep: full authenticated testbed crawl plus session and flow assertions. |
| 13 | 5.486 | 5.484 | `m5_containment::max_requests_holds_exactly_at_the_peer_for_every_command` | Keep: exact peer counts across scan, fuzz, minimise and race. |
| 14 | 5.421 | 5.360 | `scan_macro::the_checkout_basket_step_is_scanned_with_a_fresh_token_every_request` | Keep: each probe reruns the login/checkout macro to prove fresh single-use tokens. |
| 15 | 5.382 | 5.379 | `scan_timing::a_peer_that_never_answers_drips_for_ever_or_cuts_the_answer_ends_the_measurement_and_lets_the_host_go` | Keep: three hostile peers exercise the real measurement deadline and lane release. |
| 16 | 5.342 | 5.360 | `endpoints::every_endpoint_over_tls_on_loopback` | Keep: every endpoint runs over TLS with both localhost and IP identities. |
| 17 | 5.304 | 5.327 | `leakage_m4::crawl_and_authz_compare_leak_no_marker_and_send_nothing_to_the_other_host` | Keep: live crawl/comparison plus persisted and cross-origin leakage sweeps. |
| 18 | 5.175 | 5.120 | `pass_gate_m2::proxy_status_json_reports_the_pass_watch_checks_and_each_edit_judged` | Keep: observes the live one-second pass watcher across multiple edits and verdicts. |
| 19 | 5.122 | 5.122 | `commands::browser::tests::a_cancelled_session_ends_a_headed_browser` | Keep: an unresponsive browser exercises the real close grace and forced cleanup. |
| 20 | 4.445 | 4.473 | `m4_exit::the_m4_exit_sequence_crawls_finds_the_idor_replays_the_checkout_and_acts_once` | Keep: the complete ordered M4 acceptance sequence. |
| 21 | 4.342 | 4.336 | `crash::a_crash_at_every_step_of_a_commit_loses_that_batch_only` | Keep: commit fault points run in separate children with recovery checks. |
| 22 | 4.335 | 4.346 | `m4_surface::help_examples_of_the_m4_engine_commands_run_against_the_testbed` | Keep: every declared engine example runs and its JSON is schema-checked. |
| 23 | 4.320 | 4.306 | `trust_suite::a_locked_engine_refuses_trust_follow_eval_and_an_outside_run_over_the_socket` | Keep: the real locked engine is exercised through each trust/execution path. |
| 24 | 4.259 | 4.254 | `trust_suite::a_pin_binds_each_name_to_its_own_digest` | Keep: multi-name digest/order matrix plus terminal confirmation and persistence. |
| 25 | 4.166 | 4.169 | `active_sqli::generic_parameterised_rotating_token_and_jitter_controls_are_silent` | Keep: six negative controls include real safe-time and jitter lanes. |
| 26 | 4.154 | 4.200 | `tui_quit::termination_reports_failure_when_the_owned_engine_cannot_answer` | Keep: a SIGSTOPed engine exercises the real handshake bound and failure report. |
| 27 | 3.953 | 3.878 | `leakage_m5::a_scan_with_marker_credentials_leaves_none_in_any_report_export_log_or_row` | Keep: live scan followed by every report, export, log, audit and row surface. |
| 28 | 3.924 | 3.939 | `flows_minimise::the_minimised_request_keeps_exactly_the_session_cookie_and_the_tenant_header` | Keep: real 40-request minimisation boundary over 16 removable items. |
| 29 | 3.692 | 3.691 | `scan_timing::with_eight_concurrent_scan_requests_a_confirmation_sees_one_request_at_a_time_at_the_peer` | Keep: real timing confirmation amid eight concurrent peer requests. |
| 30 | 3.669 | 3.658 | `m4_surface::the_crawl_guide_walks_from_the_scope_to_the_map_and_the_jobs` | Keep: the printed guide runs in order against a live engine and testbed. |

The crawl-browser fake writes a static procfs before launching its peer.
It now injects a zero renderer-settling window, while real browsers retain
the 3 s production window. The refusal test still checks both an absent
renderer and one without seccomp, refusal before navigation, and cleanup.
It took 6.222 s in the baseline and 0.208 s in a focused run; all nine
crawl-browser lab tests passed. The four affected lab cases above 2 s each
passed 20 times on core 0 with a same-shell core-0 CPU burner (80 test runs,
101.057 s; `target/bn-uhm6-stress-browser.log`). Two slow CLI cases affected
by the TMPDIR fixtures passed the same 20-run stress (40 test runs, 76.576 s;
`target/bn-uhm6-stress-cli.log`).

The same full nextest command after the change passed 6,004 tests in
96.641 s (97.81 s command wall); 91 were skipped. Its JUnit recorded 70
tests over 2 s, totaling 288.199 s. The refusal case took 0.208 s in this
run too. These are shared-host observations, not a controlled wall-time
speedup. The original run and JUnit were `target/bn-uhm6-after.log` and
`target/bn-uhm6-after-junit.xml`.

The fake DevTools peer also used to keep its pipe open after the stub process
was killed. It now closes that end on process exit, as a real browser does.
In the nine-test focused run, stop and shutdown fell from about 5.02 s each
to 0.108 and 0.109 s; the time-budget case fell from 5.02 to 2.064 s and
still exercises its real 2 s job budget. All nine passed. The same four slow
lab cases passed another 20 iterations each with the pinned burner after
this fix (80 runs, 41.931 s; `target/bn-uhm6-stress-browser-pipe.log`). The
monitor subsequently gained a 60 s hang guard. On that final fixture all
nine browser lab cases passed 20 times each under core-0 contention (180
test runs; `target/bn-uhm6-final-stress.log`). The full-suite after figures
above predate this second fixture change. The target logs cited in this
paragraph were also removed during the disk cleanup; the counts and timings
are retained from the tracker checkpoint.

A later full run hit the shared `/tmp` quota and was stopped. A private
mount namespace then exposed task-owned disk storage at literal `/tmp`, with
the test process running as UID/GID 1000; it completed 6,003 of 6,004 tests
in 201.634 s. The one failure was an ownership test expecting `/` to report
UID 0: the host's root owner is unmapped and appears as 65534 in that user
namespace. The test now verifies the actual foreign owner and caller UID,
and passes both on the host and in the private namespace. The failed run is
not a passing after measurement. Its log and JUnit were removed with the
workspace target during the disk cleanup.

The following cases have a real-time floor or a deliberately wide workload;
`notes/build-speed.md`, “Real-time floors” discusses the first three in detail.
The workload descriptions identify the coverage involved, not a claim that
each implementation has no further optimization available:

- `active_oscmd::planted_sleep_is_found_and_clean_and_jitter_controls_are_silent`: real loopback timing is the behavior measured.
- `active_sqli::all_three_planted_sql_injections_are_found_and_name_their_technique`: the time-based technique uses the real loopback timing lane.
- `passive_checks::checks_that_burn_their_budgets_fail_alone_and_capture_writes_the_same`: 30 real native Lua jobs exercise the live follower and writer pressure.
- `commands::browser::tests::a_cancelled_session_ends_a_headed_browser`: its unresponsive browser exercises the real close grace and forced cleanup.
- `crawl_browser::a_time_budget_end_ends_the_browser_and_removes_its_profile`: a real 2 s job budget must expire before cleanup is checked.
- `crash::a_sigkill_at_any_moment_of_capture_loses_nothing_committed`: 16 seeded process kills and store reopenings exercise recovery at different capture points.
- `crash::a_crash_at_every_step_of_a_commit_loses_that_batch_only`: separate process crashes cover each commit stage and reopening.
- `kill::sigterm_then_sigkill_3s_later_mid_capture_leaves_a_project_that_verifies`: the three-second signal sequence is the acceptance case.
- `kill::sigterm_then_sigkill_mid_drain_leaves_a_project_that_verifies`: the same real signal sequence exercises a blocked final drain.
- `snapshots::help_examples_run_offline`: the test runs the published offline help examples as separate CLI processes.
- `m5_containment::max_requests_holds_exactly_at_the_peer_for_every_command`: real jobs cover the request ceiling across scan, fuzz and minimise.
- `endpoints::every_endpoint_over_tls_on_loopback`: every catalogue case runs over TLS with both localhost and IP identities.
- `scan_timing::the_testbed_sleeper_confirms_alone_the_jitter_does_not_and_every_probe_is_a_counted_unit`: real sleeper and jitter endpoints exercise the timing measurement and accounting.
- `scan_timing::a_peer_that_never_answers_drips_for_ever_or_cuts_the_answer_ends_the_measurement_and_lets_the_host_go`: three hostile peer behaviors exercise the real measurement deadline.
- `proxy::an_enforced_engine_whose_pass_window_ends_exits_4`: the foreground engine waits for its real pass window to end.
- `scan_timing::with_eight_concurrent_scan_requests_a_confirmation_sees_one_request_at_a_time_at_the_peer`: a timing confirmation is measured amid eight real peer requests.
- `macros_verify::check_reads_at_most_the_body_budget_and_says_where_it_ended`: 34 large macro steps establish the body-budget boundary.
- `macros_verify::verify_shares_one_body_budget_across_both_runs_and_writes_no_marker`: 17 large steps are replayed across the two runs sharing that budget.
- `sitemap_view::a_30000_node_host_keeps_the_rows_held_and_the_queries_sent_bounded`: the 30,000-node fixture is the scale being checked.
- `authz_matrix::ten_thousand_shapes_page_in_one_order`: 10,000 shapes and their pages are the pagination scale being checked.
- `authz_compare::without_wait_the_job_id_is_in_jobs_list_right_after_the_answer`: 10 real comparison jobs check that each row is visible on return.
- `crawl_browser::a_browser_whose_sandbox_cannot_be_verified_is_refused_and_leaves_nothing` (CLI): the end-to-end path waits the real renderer sandbox-settling window before refusal.
- `help_engine::built_in_help_never_depends_on_the_engine`: its silent fake exercises the real client handshake bound, with the independent commands started together.
- `help_engine::a_word_that_is_no_built_in_is_never_called_unknown_because_the_engine_was_slow`: its silent fake exercises the same real client handshake bound.
- `leads::cross_rules::a_site_with_100000_endpoints_is_cut_at_the_caps_and_says_what_it_dropped`: the 100,000 endpoint fixture is the cap being checked.
- `m5_containment::the_pass_ceiling_holds_exactly_for_scan_and_fuzz_and_then_refuses_every_sender`: two live jobs exhaust their ceilings and each sender is then checked for refusal.
- `crawl::the_crawl_of_the_testbed_finds_every_http_endpoint_and_never_logs_out`: one authenticated crawl exercises the full testbed and its resulting session state.
- `scan_macro::the_checkout_basket_step_is_scanned_with_a_fresh_token_every_request`: the scan runs the checkout macro for each request to verify single-use tokens.
- `leakage_m4::crawl_and_authz_compare_leak_no_marker_and_send_nothing_to_the_other_host`: an authenticated crawl and comparison are followed through their persisted results.
- `pass_gate_m2::proxy_status_json_reports_the_pass_watch_checks_and_each_edit_judged`: the test observes repeated live pass-watch checks and each edit verdict.
- `m4_exit::the_m4_exit_sequence_crawls_finds_the_idor_replays_the_checkout_and_acts_once`: the exit scenario runs the complete ordered crawl, comparison and replay flow.
- `m4_surface::help_examples_of_the_m4_engine_commands_run_against_the_testbed`: every listed engine help example runs and its JSON is checked against its schema.
- `trust_suite::a_locked_engine_refuses_trust_follow_eval_and_an_outside_run_over_the_socket`: the real locked engine is queried through each trust and execution path.
- `trust_suite::a_pin_binds_each_name_to_its_own_digest`: multiple CLI invocations exercise the digest-to-name pin combinations.
- `active_sqli::generic_parameterised_rotating_token_and_jitter_controls_are_silent`: the clean, parameterised, token and timing controls each run against the real lab.
- `stop::a_stop_at_the_end_of_the_window_cannot_be_resumed_with_a_later_valid_until`: the real pass window ends before the resume is tested.
- `flows_minimise::the_minimised_request_keeps_exactly_the_session_cookie_and_the_tenant_header`: live dry runs, minimisation and stored-flow reads check the same session.
- `leakage_m5::a_scan_with_marker_credentials_leaves_none_in_any_report_export_log_or_row`: a live scan precedes the report, export, log and stored-row leakage checks.
- `query::tests::random_filters_over_random_flows_equal_the_evaluator`: 600 generated filters are compared with the reference evaluator.
- `snapshots::real_output_validates_against_the_published_schema`: the ordered CLI session validates its real outputs against the published schemas.
- `authz_compare::the_planted_idor_is_same_the_controls_denied_and_no_value_is_shown`: one engine runs the planted comparisons and their secrecy checks.
- `fuzz::teapot_stop_in_the_middle_of_a_run_leaves_the_peer_with_no_more_bytes`: the live slow peer makes the stop observable and checks that no later bytes arrive.
- `query::tests::pages_return_every_row_once_while_flows_are_being_captured`: pagination runs while a real writer concurrently adds flows.
- `macros_verify::no_token_cookie_or_secret_value_reaches_output_audit_or_job_rows`: the real checkout macro is verified and its outputs and persisted rows are inspected.
- `m4_outcomes::a_crawl_job_id_is_found_by_status_and_jobs_list_right_after_start`: repeated crawl starts check the immediate status and jobs-list visibility guarantee.
- `fuzz::a_macro_step_is_fuzzed_with_a_fresh_token_each_request`: the macro and five fuzz payloads exercise single-use tokens at the peer.
- `writer_stall::a_stalled_writer_flooded_at_5000_a_second_stays_in_budget`: a child process runs the real writer stall and bounded flood.
- `m5_containment::repro_verify_sends_once_and_never_out_of_scope_or_revoked_or_unconfirmed`: a live lab exercises permitted, out-of-scope, revoked and unconfirmed verification paths.
- `m5_containment::teapot_stop_leaves_no_new_bytes_from_a_fuzz_or_a_scan`: live fuzz and scan jobs are stopped and their peers are observed for later bytes.
- `socket::tests::idle_and_connection_limits`: two real one-second configured server timeouts exercise idle and silent-hello closure before the connection limit.
- `leakage_m5::repro_prints_the_credentials_says_so_and_writes_0600_and_only_flags_show_them_elsewhere`: a real scan is followed by repro and export reads for its findings.
- `m4_surface::the_crawl_guide_walks_from_the_scope_to_the_map_and_the_jobs`: the printed guide's commands run in order against a live project and engine.
- `crawl_mode::the_testbed_spa_shell_goes_on_in_browser_mode_when_a_chromium_is_found`: the CLI, testbed and fake browser exercise the SPA mode switch end to end.
- `leads::with_an_engine_wait_returns_once_the_rules_ran_and_says_how_far_behind_they_were`: live rules and text and JSON reads cover both current and behind states.
- `attach::the_flow_stream_follows_the_applied_filter`: a live engine, attachment and flow stream exercise filter changes as flows arrive.
- `lua_stuck::a_stuck_hook_state_is_replaced_three_times_then_lua_is_off`: a child engine exercises four stuck hook states and their replacement and shutdown.
- `m5_containment::the_pass_ceiling_holds_for_repro_verify`: a live scan creates the finding and verification spends the last permitted unit.
- `leakage_m4::macros_record_create_run_verify_and_replay_leak_no_marker`: one live session records, verifies and replays a macro before examining leakage surfaces.
- `scan::scan_reports_the_checks_that_errored_in_json_and_text`: real scan jobs exercise the bounded error list in both output formats.
- `m5_containment::refusals_and_dry_runs_cost_no_unit`: all senders are tested with dry runs and refusal before verifying the remaining ceiling.
- `stop::stop_and_resume_output_against_a_latched_pass_stop`: a running engine observes a pass revocation and then the owner's lift.
- `quit::a_real_engine_stopped_by_another_client_ends_the_tui_cleanly`: a real engine and attached TUI exercise the external-stop path.
- `lua_faults::stop_with_a_stuck_hook_thread_does_not_hold_the_runtime_worker`: the real stop and detach path runs while a ticker checks the runtime worker remains available.
- `tui_quit::termination_signals_respect_ownership_during_bootstrap_and_after_attach`: eight real-process combinations cover INT/TERM, bootstrap/attached and owned/pre-existing engines.
- `tui_quit::termination_reports_failure_when_the_owned_engine_cannot_answer`: a SIGSTOPed engine exercises the real client handshake bound and fail-closed report.
- `tui_quit::termination_signals_abort_a_paused_request`: two real TUI/engine cycles prove INT and TERM abort a held intercept without reaching the origin.
- `crawl_mode::the_testbed_login_page_and_a_static_article_pick_http_each_seed_requested_once`: two complete crawls prove non-shell mode selection and exact single seed requests with a browser available.
- `proxy_behaviour::a_client_ending_inside_the_head_or_the_body_closes_everything_it_opened`: the deterministic close/reset and head/body fault matrix is replayed across its seed set.
- `proxy_behaviour::an_upstream_that_ends_before_or_inside_the_head_gives_502_and_an_error_flow`: four close/reset positions plus seed replays cover the 502 and flow-state matrix.
- `query::tests::shape::shape_queries_answer_as_before`: a large differential matrix compares looked-up shapes with per-row and evaluator answers, including hostile rows and paging.

The baseline's `crawl_browser::a_renderer_without_seccomp_is_refused_before_any_page`,
`crawl_browser::a_stopped_crawl_ends_its_browser_and_removes_its_profile`,
and `crawl_browser::engine_shutdown_ends_the_browser_and_removes_its_profile`
are the cases improved above.

`lua_stuck::a_stuck_check_job_ends_queued_jobs_and_the_state_is_replaced`
now waits for a FIFO native-entry signal and successful queue admission,
then advances the watchdog on its manual clock. The same stuck and queued
job errors, replacement and recovery assertions remain. It took 2.332 s in
the baseline and 0.19 s focused; it passed 20/20 times pinned to core 0 with
a same-shell burner (`target/bn-uhm6-lua-stress.log`). A separate native-check
case retains the real watchdog.

The final 47 pre-existing changed cases (33 portable-path CLI cases, nine
browser lab cases, the deterministic Lua-stuck case and the four lock cases)
passed 20/20 iterations under `taskset -c 0` with a same-core CPU burner:
940/940 executions in 450.706 s nextest time. The new authz origin-gate case
then passed its own 20/20 stressed iterations in 16.791 s. Together the final
changed cases passed 960/960 contended executions. Production browser,
discovery, handshake, job-budget and watchdog timeouts remain unchanged; the
tests either inject fixture policy or wait for an explicit event with their
existing long hang guards.

## bn-38eu: 100,000-row refilter baseline

On base `9c7a78eb3faf`, a release test using a real local engine, SQLite
project, socket attachment, and 100,000 persisted flows measured a
`host:example.test` refilter matching every row at **1.025 s** across 100
bounded pages. Initial attach took 1.148 s. The host was an AMD Ryzen
Threadripper 9970X (32 cores, 64 threads); this was a single sample while
other work was active, not a quiet-host distribution. The test includes the
writer-ordered fence and waits until the bridge reports loading complete.

```sh
maw exec bn-38eu -- env CARGO_BUILD_JOBS=4 CARGO_INCREMENTAL=0 TMPDIR=/tmp \
  cargo test --release --locked -p teapot-tui --test sim \
  release_attach_one_hundred_thousand_persisted_flows -- --ignored --nocapture
```

This exceeded the 250 ms threshold. The displayed store holds only the current
filter's newest 100,000 matches; it is not a complete unfiltered corpus. A
fast path cannot infer widened results from those rows, and the summaries do
not contain raw headers, tags, sessions, or full-precision timing. Any cache
must retain the attach stream's gap detection and writer fence, and use the
store query when the cache cannot prove completeness or predicate parity.

On the same machine after integrating the independent certified source, two
release runs measured **43.766 ms and 42.257 ms** from the final filter-bar
keystroke to the 100,000 matching rows being published and the tail fence
completed, with no snapshot pages fetched. Their server tail reloads took
1.314 s and 1.005 s; certified tail reloads took 56.057 ms and 55.547 ms.
These samples were taken under concurrent work, not a latency distribution. The filter-bar test
uses the real engine and socket through the TUI simulator, with a prewarmed
complete source; initial certification is excluded. Unsupported predicates and
uncertified or incomplete sources use the server path.

### Why the current rows cannot certify a fast refilter

The bridge store contains the current filter's rows, not an unfiltered
snapshot. `TailFilter::set` shuts down both the tail and page sockets; the
new loader subscribes and pages again. A local result copied from the old
store cannot account for a change between the old stream ending and the new
stream becoming ready. Nor can it discover older matches after a widening
filter, because the store is bounded after filtering. Simply retaining a
second copy of the displayed rows would preserve neither property.

The existing list API requests a lookahead row, so the final page's lack of
`next-page` can certify a complete snapshot, provided the loader has not
truncated a page and there is no `scan-stopped` or `unreadable-flows` advice.
That certificate must be established after the writer fence and invalidated
on a gap, overflow, disconnect, or a change that exceeds the bound. Filter
changes need a generation and a continuous change subscription, so a
computed result is not published if a newer filter or data version wins.
`FlowRow` does not contain enough information to decide every head predicate:
for example, absent destinations may fall back to request target/Host, raw
headers are absent, and duration is rounded to milliseconds. Unsupported or
uncertain expressions therefore need the existing server path.

These are structural prerequisites, not evidence that any local fast path
meets the 250 ms target. The dependency bone will establish a certified
cache and the parity/race tests; this bone remains open for the integrated
fast path and its measured after result.

## Protocol and baseline pass (bn-2pxp)

The 2026-11-25 protocol, legacy HTTP, and store runs measured product tree
`29b923835c1e`. The simulator and Lua repeats use `909d2ab5580b`,
which includes the `bn-1xjo` live TUI performance patch.

### Machine and commands

AMD Ryzen Threadripper 9970X with 32 physical cores and 64 hardware threads,
125 GiB RAM, an ext4 workspace on NVMe, and Linux `7.2.8-arch1-2`. Builds
used rustc `1.100.0`. The driver used Python `3.14.5`, `oha 1.14.0` and curl
`8.22.0`. The dual-protocol fixture used Node `24.21.0` and OpenSSL `3.6.5`.

Run from the repository root. The builds reuse one target directory and
preserve both executables because they share Cargo's output path.

```sh
export CARGO_BUILD_JOBS=2
export CMAKE_BUILD_PARALLEL_LEVEL=2
mkdir -p target/m6-perf/bin target/m6-perf/build-tmp
export TMPDIR="$PWD/target/m6-perf/build-tmp"
cargo build --release --locked -p teapot -p teapot-testbed
cp target/release/teapot target/m6-perf/bin/teapot-native
cargo build --release --locked -p teapot --features impersonate
cp target/release/teapot target/m6-perf/bin/teapot-feature
sha256sum target/m6-perf/bin/* target/release/teapot-testbed
```

Run one family at a time with no build in progress. The driver prints JSON
lines with each trial and Linux CPU pressure at the beginning and end. The
Bash subshell stops at the first driver or log write failure and returns its
nonzero status to the caller.

```bash
(
  set -o pipefail
  for family in http2 websocket tunnels backend; do
    python3 crates/teapot/benches/m6-perf/run.py "$family" \
      | tee "target/m6-perf/$family.jsonl" || exit "$?"
  done
)
```

The driver gives each case a fresh project and listener on `127.0.0.1` and
checks the private TLS chain. Bulk scratch data stays under `target/m6-perf`.
Only the short control-socket paths use `/tmp`. `--smoke` runs a smaller
workload once and checks exact success counts in each throughput case. All
rates below are medians of three trials unless otherwise noted.

Release SHA-256 for the native binary was
`791fd577f91355c5fa718f1f3a76307f58eab0bde4c4dff86dec9fc139772d97`.
The testbed binary was
`534f9c94e8f8adb4204f1502c860dcd1c3d12ba79ae0c014aca92e813df29dbb`.
The HTTP/2, WebSocket, and tunnel families started at one-minute load averages
of 7.27, 9.43, and 9.55. Linux CPU pressure `some avg10` was 0.00 at both ends
of all three families. The raw JSON lines and the legacy HTTP output are in
the `bn-2pxp` workspace under `target/m6-perf/`.

### HTTP/2 and HTTP/1

Each measurement uses the same TLS origin and 25-byte response. The HTTP/1
end-to-end cases set `[proxy] http2 = false`. The translation and HTTP/2
cases use the default config. The origin rejects requests that arrive on an
unexpected upstream protocol. The harness also checks the downstream wire
version in a stored flow and checks for an HTTP/2 stream ID in the H2 cases.

One HTTP/2 connection is measured first with a 100-request burst at 100
workers and then with 3,000 total requests at the same concurrency. The
HTTP/1 comparator uses 100 sockets for equal request concurrency. The
many-connection cases each use 16 sockets with one outstanding request per
socket. Successful requests per second counts only HTTP 200 responses.

| Protocol at client → origin | Connections × workers | Requests per trial | Successful requests/s (range) | Errors per trial |
|---|---:|---:|---:|---:|
| HTTP/1.1 → HTTP/1.1 | 1 × 1 | 3,000 | 11,904 (11,885–12,020) | 0, 0, 0 |
| HTTP/2 → HTTP/2, one burst | 1 × 100 | 100 | 3,355 (3,261–3,389) | 0, 0, 0 |
| HTTP/2 → HTTP/2, sustained | 1 × 100 | 3,000 | 11,341 (11,160–11,366) | 40, 51, 36 |
| HTTP/1.1 → HTTP/1.1 | 100 × 1 | 3,000 | 10,783 (10,641–11,228) | 0, 0, 0 |
| HTTP/1.1 → HTTP/1.1 | 16 × 1 | 3,000 | 10,708 (10,405–11,636) | 0, 0, 0 |
| HTTP/1.1 → HTTP/2 | 16 × 1 | 3,000 | 10,677 (10,630–11,072) | 0, 0, 0 |
| HTTP/2 → HTTP/2 | 16 × 1 | 3,000 | 10,719 (10,340–10,759) | 0, 0, 0 |

All three single bursts completed. Their rate includes the TLS setup cost over
only 100 requests. At equal sustained request concurrency, HTTP/2 delivered
5.2% more successful requests/s on one connection than HTTP/1.1 on 100.
However, 1.2–1.7% of the HTTP/2 requests failed with `http2 error` in `oha`.
`bn-a9ab` tracks the reproducible reliability failure at the advertised stream
limit. Both 16-connection protocols completed every request and their median
rates were within 0.1%.

### WebSocket

One plain WebSocket with 4,000 64-byte text messages after an untimed warmup.
The driver writes batches of 32 messages and verifies each echo's sequence and
payload before writing the next batch. An enabled rule for the scoped loopback
host checks an absent payload substring in both directions. The other case
leaves the rules list empty. The reported rate counts round-trip echoes.

| Rule set | Echoes/s (range) |
|---|---:|
| No rules | 501,993 (501,673–531,412) |
| One payload rule that matches nothing | 372,293 (354,826–429,792) |

The nonmatching rule cost 25.8% of median throughput. All echoes passed the
payload and ordering check. `bn-5gxo` tracks the overhead.

#### Rule-miss follow-up (bn-5gxo)

On the same Threadripper 9970X with Linux 7.2.8 and rustc 1.100.0, the
unchanged fixture reproduced a 36.4% loss at `6c742b1b1510`. The baseline
ran at 546,349 echoes/s with no rule and 347,577 with the payload-miss rule.
Userspace `perf` sampling attached to each proxy at 1,999 Hz over 32
repetitions of the 4,000-echo transfer per lane. The symbolized release had
the same `.text` bytes as the stripped binary. Recorder drain rose from
0.21% to 0.75% of engine cycles and rule evaluation added 0.58%, with most
samples in the atomic rule and scope snapshot reads. These shares cover the
entire proxy, including the SQLite capture writer.

The relay checks whole reads of complete data frames against the live
direction, opcode, and payload selectors when Lua is inactive and the
direction has no held prefix. The relay verifies the rule snapshot stayed
current, keeps the bytes in the read buffer while capture drains the
completed messages, and then writes those bytes unchanged. This preserves
the captured message if a partial write is cancelled. A possible match,
fragment, control frame, or incomplete read uses per-message handling. The
compiled literal search requires valid UTF-8 for every payload hit.

With capture ordered before writes, a confirmed-miss path that queued each
record individually still cost 25.88% in the standalone fixture and 27.55%
in the paired cohort. The final path prepares at most 64 capture records
from one read, moves each inline payload into its record, and admits all
records under one writer lock when the complete batch fits. A refusal
preserves the normal per-record waits and deadlines. Larger reads use the
per-message path.

Both binaries were built with the native release commands above. Re-run
the standalone three-trial fixture with its normal command.

```sh
python3 crates/teapot/benches/m6-perf/run.py websocket --native target/release/teapot
```

| Three-trial cohort | No rule echoes/s (range) | Payload-miss echoes/s (range) | Median throughput loss |
|---|---:|---:|---:|
| Optimized, standalone | 497,843 (493,932–543,842) | 457,621 (429,518–473,860) | 8.08% |
| Baseline, interleaved with optimized | 546,997 (524,745–577,463) | 322,221 (308,310–366,332) | 41.09% |
| Optimized, interleaved with baseline | 501,092 (498,895–516,904) | 471,312 (420,749–472,395) | 5.94% |
| Baseline, interleaved with CPU affinity | 589,560 (588,719–592,302) | 412,079 (407,506–414,771) | 30.10% |
| Optimized, interleaved with CPU affinity | 597,333 (572,838–602,917) | 519,692 (507,048–528,101) | 13.00% |

The interleaved comparison used the same echo function and origin binary,
with all four binary/rule cases in each round. Every trial verified all
4,000 echoes, their order, and the close exchange. Linux CPU pressure
`some avg10` was 0.00 at the start and completion of each cohort. The
millisecond-scale trials varied. The table reports loss against each
binary's no-rule median. Taking the median of the three within-round
losses gives 12.87% for optimized standalone and 8.61% for optimized
interleaved. The affinity control ran every case on logical
CPUs 8–15, eight physical cores sharing one L3 cache, using
`taskset -c 8-15`. That control exceeded the 10% target.

Native SHA-256 values were
`f7346813514fe7e426e9406d41aab9fb47bf2b57b6f8751747aececd66a0d4d0`
for the baseline and
`90a0424780a1229ed3be004c9c886f00b33ae47e03c645334b742f1abd0e57ff`
for the optimized build. The exact-source rebuild produced the same
binary hash. The testbed SHA-256 matched the original M6 run. The
workspace's `target/m6-perf/bn-5gxo-admit-v2*.jsonl` files hold the raw
trials.

### SOCKS5 and HTTP CONNECT

Curl opens up to eight connections at once for 256 HTTPS requests. Each request
closes its connection. Both use the regular listener configured to pass through
loopback tunnels and the same HTTP/1.1 TLS origin. Each case verifies 256
status codes, negotiated versions, and response lengths. Throughput includes
curl startup. The per-transfer median includes tunnel setup, TLS, and the GET.

| Tunnel | Requests/s (range) | Median transfer time |
|---|---:|---:|
| HTTP CONNECT | 2,412 (2,236–2,539) | 2.87 ms |
| SOCKS5 | 2,488 (2,456–2,592) | 2.74 ms |

SOCKS5 delivered 3.2% more requests/s. Trial ranges overlapped, so treat the
difference as a narrow loopback result.

### Optional impersonation backend

The feature binary SHA-256 was
`9451606a54f269f12cbaf5036d227767dab407d2f1c425afc2a4f3ac3eec1e4c`.
The family began at load averages 7.19/7.96/8.79 and CPU pressure `some
avg10=0.00`. Each throughput trial used 2,000 HTTPS GETs with one downstream
request in flight against the same HTTP/1.1 origin. The feature build selected
native or impersonate for `localhost`, pinned to `127.0.0.1` in project
configuration. The named fixture meets the alternate's DNS-name validation
and uses the testbed's localhost certificate. The default build selecting
native provides an additional comparator.

| Build and backend | Requests/s (range) | Idle RSS | Peak RSS |
|---|---:|---:|---:|
| Default build, native | 15,040 (13,666–15,191) | 43,472 KiB | 63,108 KiB |
| Feature build, native | 13,577 (13,265–13,845) | 47,560 KiB | 66,840 KiB |
| Feature build, impersonate | 1,320 (1,134–1,346) | 47,712 KiB | 64,804 KiB |

The captured response representation confirms which backend ran. Engine
`VmRSS` was sampled after adding scope and `VmHWM` after the warmup and load.
The feature build selecting native was 9.7% slower than the default build.
Their trial ranges overlap. Enabling the feature raised median idle and peak
RSS by 9.4% and 5.9% respectively.

Selecting impersonate in the same feature build reduced serial throughput
by 90.3% with similar RSS. The alternate constructs a checked `wreq` client
per exchange, while native can reuse upstream connections. With eight
concurrent callers, every overload probe returned 2 successes and 30 HTTP
403 refusals out of 32. Captured errors identify the backend's busy guard.
The alternate remains opt-in. `bn-3z0k` tracks profiling the serial cost
under the existing authorization and single-request bound.

#### Exact-transport client reuse (`bn-3z0k`)

A quiet repeat of the archived binaries reproduced the serial loss before
changing production code. The feature binary above delivered 1,249 requests/s
median (1,241–1,254), while its native backend delivered 12,598 requests/s.
Attach-only counters over 2,000 requests attributed 3.639 s task-clock,
13.069 billion cycles and 31.278 billion instructions to impersonation, about
6.1 times native task-clock and 6.2 times native instructions. Static
inspection found that the private worker built a new `wreq::Client`, including
its connection pool, for every request.

The bounded change retains one `wreq::Client` in the existing single-flight
worker. Its exact transport identity contains the browser profile, scheme, TLS
server name, checked socket address, Host field, and certificate-verification
mode. A change to any field drops the old client before building another. The
cache also drops on cancellation, revocation, either deadline, transport or
body-stream error, receiver loss, and partial body drain. A clean, fully
drained response is the only path that retains it. Authorization, the checked
resolver, the global busy/refusal bound, and response backpressure are
unchanged. Each response carries typed `FreshCheckedDial` or
`ReusedExactTransport` evidence; a fresh client must call the checked resolver
exactly once, while reuse is accepted only for the complete identity with no
new resolver call.

The release-feature candidate SHA-256 was
`87c7c10c82a9574299027b538db68d43b84923c5b595174a96984c112dee8d69`.
After its release build, CPU pressure `some avg10` returned to 0.00, no build
or test process remained, and load1 decayed from 14.81 to 3.24 before samples
were counted. Three trials used the archived native and testbed binaries above
and the same 2,000-request harness.

| Build and backend | Requests/s (range) | Idle RSS range | Peak RSS range |
|---|---:|---:|---:|
| Archived default build, native | 12,806 (12,572–13,555) | 45,932–46,260 KiB | 66,044–66,696 KiB |
| Candidate feature build, native | 13,195 (11,891–14,596) | 49,512–50,512 KiB | 68,676–71,528 KiB |
| Candidate feature build, impersonate | 2,368 (2,193–2,673) | 49,540–49,956 KiB | 67,660–68,300 KiB |

Relative to the qualified 1,249 requests/s pre-change repeat, exact-client
reuse improved median serial impersonation throughput by 89.6%. The overload
probe still exercised the one-request guard: each 32-request trial returned
20–23 HTTP 403 busy refusals, with the faster accepted requests allowing
9–12 serial successes during the burst. The cached path nevertheless remained
82.1% below the same candidate binary's native backend.

One attach-only counter pair in the same quiet window isolated the cache's
effect further:

| 2,000 impersonated requests under `perf stat` | Archived feature binary | Cached candidate | Change |
|---|---:|---:|---:|
| Requests/s | 947 | 2,328 | +145.9% |
| Task-clock | 4.415 s | 2.172 s | −50.8% |
| Cycles | 15.890 billion | 7.410 billion | −53.4% |
| Instructions | 33.277 billion | 16.480 billion | −50.5% |
| Process CPU ticks | 410 | 191 | −53.4% |
| Private impersonation-worker ticks | 82 | 6 | −92.7% |

The remaining cost is independently larger than 10%. The private transport
worker is no longer the dominant sampled thread; `lua-check` still used 69
ticks and engine worker/writer activity remained. The engine also creates one
`teapot-impersonate-bridge` OS thread per request and rebuilds a synthetic
response. `bn-3lsc` tracks that separate bounded optimization; it must preserve
the same cancellation, evidence, deadline, backpressure, authorization, and
single-flight semantics rather than broadening this cache change.

Raw evidence is under `target/m6-perf/bn-3z0k-cached/`. The three-trial JSONL
SHA-256 is
`20366fc562daa33388195e0ebb75eef2a083ae1fe749109eaf105509b65c32ec`.
The baseline/candidate counter JSON hashes are
`f26a40ac4dd430bf7ef6403b47f9a1d2d1350f0f9d3e2ce261a9311ba0377297`
and `e4fec1ab24e7dfc0db278c9c845088432d3c32aa9e7b97a330e5fce3ae2450c0`;
their raw `perf stat` hashes are
`74b69de8ffaae8f764ce23a886606e4c7c09ddb0083bcc43154069cc20a61bf3`
and `685038b32f16ab0b12e27c39648747fb5ba9897e91fec70456bf3dbf31497ab2`.

#### Rejected reusable impersonation bridge (`bn-3lsc`)

The engine still creates one `teapot-impersonate-bridge` OS thread for every
accepted request. A bounded prototype replaced that with one backend-lifetime
worker and a capacity-one synchronous handoff while leaving `SendPermit` as
the sole admission gate. It also included deterministic shutdown, queued
cancellation, terminal-error and partial-drain witnesses. Focused bridge,
busy, worker-handoff deadline/cancellation and response-head evidence tests
passed. One existing test,
`authoritative_pass_revocation_before_worker_start_is_dormant_and_zero_peer`,
failed identically after restoring the original per-request thread path; it is
a pre-existing base failure, not positive qualification evidence for the
prototype. No reusable-bridge production or test code was retained.

The exact release-feature baseline and candidate were built from
`bc3b81ea6775`; the rejected source/test patch SHA-256 was
`7d1caaa7c9ea399123628bbb8d241d76037e8188d53ade59b254895388316be0`.
An initial run suggested a large improvement, but its retained summary omitted
feature-native samples and full per-arm host state, so it was not decisive.
The final qualification reran the exact same binaries and preserved verbatim
controller stdout, stderr, pre/post timestamps, load, both CPU-pressure lines,
filtered Cargo/rustc/nextest inventories, exit codes and line counts.

Two contaminated preflights were rejected before starting an origin or load:
their process inventories are preserved separately. The counted
baseline/candidate/candidate/baseline sequence had no build process and CPU
pressure `some`/`full avg10` was 0.00 before and after every arm. Every arm
returned exactly three feature-native, three impersonate and three overload
records plus one completion record with exit zero.

| Whole A/B pair | Per-request thread median req/s | Reusable bridge median req/s | Change |
|---|---:|---:|---:|
| Baseline then candidate | 2,622 | 2,593 | -1.1% |
| Candidate then baseline | 2,444 | 2,569 | +5.1% |
| All six trials per binary | 2,540 | 2,580 | +1.6% |

Every overload probe returned only HTTP 200 or the existing HTTP 403 busy
refusal. The candidate's six feature-native trials delivered 12,995
requests/s median, leaving candidate impersonation 80.1% slower. An attach-only
2,000-request counter pair favored the candidate, but did not override the
required whole-pair throughput gate:

| Counter | Per-request thread | Reusable bridge | Change |
|---|---:|---:|---:|
| Requests/s | 2,282 | 2,867 | +25.6% |
| Task-clock | 2.090 s | 1.692 s | -19.0% |
| Cycles | 7.387 billion | 6.208 billion | -16.0% |
| Instructions | 15.789 billion | 14.064 billion | -10.9% |

Neither qualified whole-pair ordering independently improved throughput by
more than 10%, so the prototype failed its retention gate and was rejected.
The baseline, candidate and testbed SHA-256 values are respectively
`03a1ee663d1aca99b4f8102dfcdf3a4a3d0922b45b8b33d32bc44662b79cc2db`,
`66399abbeef628f6bc759c9138769ad82ac79ddbf85f3d553c1d833ba36dadbe`
and `de8bd61ab7488ef7685871d015c332dfbeb1c7df75c2245d7a8dfaa01c09e095`.
Raw qualification evidence is under `target/m6-perf/bn-3lsc-ab/rerun/`.
`qualification.json` hashes to
`5c3497e77ed92aa512122d188e9a284f3f0ac7fc25f7258b5fe0eacae5f29f78`,
`counter-qualification.json` to
`c7e6bef85b0a811a017162e5873ba5a9f0ff61fb58a8c81d7203d33708ef5a12`,
and the complete file manifest to
`9b1997d78ccb112ffd7eac944514c86c2218a4f5a0f7331e1e7f5e71fef4397e`.
The two no-run preflight exclusions hash to
`09c3b6c6ad1593f9ebfe4cdf702f9ac80d240cdfaf12ce78022a3568b40e3756`
and `32df4c252f20bd6b8543de5c52812a4fbf3d8540d4f11541383993c7df873936`.

### Pre-M6 baseline repeats

The [pre-M6 baseline](m6-perf-baseline.md) was recorded under substantial CPU
contention. Its percentages are descriptive. A comparison near a release
threshold needs matching machine conditions.

```sh
# Keep the original workload and move only its bulk scratch onto NVMe.
python3 notes/m6-perf-http.py --scratch target/m6-perf

STORE_BENCH_SEGMENT=1000 STORE_BENCH_BODY_PERCENT=25 STORE_BENCH_MAX_MB=12000 \
  cargo bench --locked -p teapot-store --bench store_100k
STORE_BENCH_BODY_PERCENT=25 STORE_BENCH_MAX_MB=12000 \
  cargo bench --locked -p teapot-store --bench store_100k

cargo test --release --locked -p teapot-tui --test sim \
  key_to_paint_at_100k_flows -- --ignored --nocapture

# Prebuild with disk-backed TMPDIR. The run needs a short path for its sockets.
cargo test --release --locked -p teapot-lua --test limiter_bench --no-run
cargo test --release --locked -p teapot-engine --test lab_scripts --no-run
env -u NO_COLOR -u LUA_BENCH_SECS -u LUA_BENCH_ROUNDS -u LUA_BENCH_ONLY \
  -u LUA_BENCH_CALLS -u LUA_BENCH_PACED -u LUA_BENCH_CONFIG \
  OHA=oha TMPDIR=/tmp just lua-bench
```

The legacy HTTP script reads `target/release/teapot`. Run it after the native
build, or rebuild that target without features first.

#### Full check

The ledger-free `just check` run passed on the workstation described above
with main at `044fd6c9bb00`, the workspace at `3f5211697da8`, and the previous
draft of this report in the working tree. The parallel gate logged 5 s for
lint, including formatting and strict workspace Clippy, and 59 s for the test
half, including passing doctests. Nextest's default profile passed 6,312 of
6,312 tests in 53.048 s, with 95 skipped. The logs are
`3f521169-ledger-free-lint.log` and `3f521169-ledger-free-test.log` in
`target/m6-perf/cr-3qf3cn/`.

The final integration gate writes the post-edit exact-tree stamp to
`target/.check-ok`. The final evidence preserves that stamp alongside its
gate logs. The protocol, store, simulator, and Lua results retain their
individual measurement revisions given above.

The earlier gate on `b52db1173a8d` passed 6,303 tests in 65.860 s, with 95
skipped, 6 s for lint and 76 s for the test half, including doctests. Its
stamp recorded tree `5f2a53c0ed6552cb8b0654f2f5fca2c5ca6a4ee9`. The `b52db117`
logs and stamp are in the same evidence directory.

The pre-M6 command `NEXTEST_PROFILE=ci /usr/bin/time -f 'wall_seconds %e' just check`
recorded 515.65 s of wall time, 76 s for lint, and 178.984 s for nextest, with
5,844 tests and 89 skips. The current gate used the default profile and an
existing target directory, and its preserved logs report component timings.
A wall-time regression percentage requires paired runs with the same
profile, cache conditions, host load, and whole-command timer.

#### HTTP/1 relay, CPU and body windows

The script started at load averages 9.55/9.59/9.18 with CPU pressure `some
avg10=0.00`. It used the native binary, 500 requests at eight-way concurrency
for each traffic case, and verified all status codes and decoded window bytes.

| Legacy measure | Pre-M6 | `29b923835c1e` | Result |
|---|---:|---:|---|
| Plain HTTP, reused connections | 5,742.4 req/s | 66,076.5 req/s | Above 1,000 req/s floor |
| Plain HTTP, new connections | 4,195.6 req/s | 21,553.1 req/s | Above 1,000 req/s floor |
| TLS, reused connections | 4,426.9 req/s | 12,504.7 req/s | Above 1,000 req/s floor |
| TLS, new connections | 1,583.5 req/s | 10,934.5 req/s | Above 1,000 req/s floor |
| Idle engine CPU | 1.20% of one core | 1.20% | Flat |
| Ten status calls plus GETs | 1.44% of one core | 1.73% | +20.1% relative, +0.29 points |
| 4 KiB decoded window at 0 | 49.84 ms | 37.16 ms | Lower |
| 4 KiB decoded window at 10,000,000 | 55.05 ms | 38.18 ms | Lower |
| 4 KiB decoded window at 19,995,904 | 56.61 ms | 35.43 ms | Lower |

`bn-1q9l` tracks the one adverse legacy HTTP comparison above 10%. The
historical load was much higher, project scratch moved from tmpfs to ext4,
and CPU accounting used 10 ms ticks. These differences limit the comparison
of CPU use, relay rates, and window timings. The decoded windows stayed flat
across offsets on the M6 run.

##### Paired relay CPU repeat (`bn-1q9l`)

Rebuilt `7a083463065c8141165e83009edc3d3675290c2a` and
`29b923835c1e20f0a8edf1de0890509b3671ad1b` from Git archives with
`cargo build --release --locked --offline -p teapot -p teapot-testbed`.
The repeat used the same Threadripper 9970X, Linux `7.2.8-arch1-2`,
rustc `1.100.0`, and curl `8.22.0`. The rebuilt native binaries for the M6
revision match the earlier release hashes. Each trial verified the detached
engine's executable and used its revision's loopback testbed.

| Revision | Rebuilt `teapot` SHA-256 | Rebuilt `teapot-testbed` SHA-256 |
|---|---|---|
| `7a083463065c` | `f83beb612744ed30f7202bbd0581c58df63c9696f4b45179d5eab36d4aab2451` | `0b7aa22cfbb07df19225e24be424494d151bd12a7d36f16c5143717b28e72e23` |
| `29b923835c1e` | `791fd577f91355c5fa718f1f3a76307f58eab0bde4c4dff86dec9fc139772d97` | `534f9c94e8f8adb4204f1502c860dcd1c3d12ba79ae0c014aca92e813df29dbb` |

Within each pair, both arms used fresh projects on the same filesystem. The
driver alternated revision order across qualified pairs and used a separate
short `/tmp` control directory for each engine. Each engine started with
`--no-enforce --detach --listen 127.0.0.1:0`. Each operation ran
`proxy status --json`, verified the running engine PID, and opened a new curl
connection through the engine for `/hello`, checking HTTP 200 and the exact
response body. The legacy sample used ten operations with a 500 ms sleep
after each. The paced sample used 60 operations at the same cadence. The
dense sample used 1,000 serial operations without the sleep and included a
250 ms drain after the final GET.

The CPU clock measured user and system time for the detached engine. The
driver also recorded `/proc/<pid>/stat` ticks for the legacy metric. The
idle-adjusted cost subtracts the preceding idle CPU rate times the workload's
elapsed time, then divides by the number of status-plus-GET operations. The
idle sample lasted five seconds for legacy and dense trials and 15 seconds
for paced trials. The Python 3.14.7 driver sampled host load, CPU pressure,
utilization, and compiler or test activity every half-second. Each arm had
to stay at or below 12 for one-minute load, 0.05% for CPU pressure `some
avg10`, and eight busy logical CPUs per sampling interval. A sampling gap
over 1.5 seconds or more than one tick in a detected build or test process
excluded the whole pair. The initial limit for wall time under CPU pressure
was 0.10%. A 21.56-second host-only control with no active build or test
processes measured 0.103%, with `some avg10` at 0.00% and a peak of 3.34 busy
logical CPUs. Fresh pairs used a 0.20% limit after that control. Earlier
excluded pairs stayed excluded.

| Ten-burst repeat | Qualified pairs | Median engine CPU per operation, pre-M6 / M6 | Raw paired changes | Median engine CPU % of one core, pre-M6 / M6 |
|---|---:|---:|---:|---:|
| ext4 | 2 | 7.281 / 7.406 ms | +8.93%, −4.97% | 1.41% / 1.43% |
| tmpfs | 2 | 7.325 / 7.453 ms | +5.67%, −2.16% | 1.42% / 1.44% |

The eight qualified ten-burst arms ran at load1 1.51–3.75 and CPU pressure
`some avg10` 0.00%. Each workload window accumulated seven or eight CPU ticks.
One tick accounted for about 0.19 percentage points of a core over a window.
The original +20.1% comparison did not recur at the original cadence.

The single qualified dense pair ran pre-M6 first on ext4. Each revision
completed 1,000 status calls and 1,000 GETs. Raw engine CPU increased from
1.376 to 1.604 ms per operation (+16.53%). After the idle adjustment it
increased from 1.274 to 1.417 ms (+11.15%). The workload windows lasted 13.38
and 17.99 seconds. Their peak one-minute loads were 8.35 and 6.71, their peak
CPU pressures `some avg10` were both 0.00%, and neither showed build or test
activity. A reverse-order dense pair is needed to test whether the increase
persists across pairs at the same pace.

The qualification rules excluded six legacy tmpfs pairs, all three 60-op
ext4 attempts, and six dense ext4 attempts. These totals include interrupted
pairs. The quiet window ended before dense tmpfs or paced tmpfs ran. The
original-cadence result qualifies independently of those missing runs. The
driver, raw JSONL, qualification summary, build logs, and binary hashes are
under `target/bn-1q9l/` in the `bn-1q9l` workspace. The evidence snapshot
and its `SHA256SUMS` are under `/tmp/teapot-bn-1q9l-evidence.nWCaX1/final/`.

#### Store at 100,000 flows

Both `store_100k` runs used the 165 MB corpus at 25% body scale and eight
capture threads. The segmented run began at load 8.12/7.91/8.68 and the
unpaused run at 6.27/7.39/8.42. CPU pressure `some avg10` was 0.00 at both
starts. The commands above preserve the 1,000-flow segmentation and disk
guard of the pre-M6 run.

| Store measure | Pre-M6 segmented | Current segmented | Pre-M6 unpaused | Current unpaused |
|---|---:|---:|---:|---:|
| Capture and final commit excluding drain/checkpoint pauses | 45.15 s | 15.96 s | 48.17 s | 26.55 s |
| Capture throughput | 2,215 flows/s | 6,267 flows/s | 2,076 flows/s | 3,766 flows/s |
| Deliberate pauses | 112.58 s | 26.59 s | 0 s | 0 s |
| Indexed at final commit | 99,000 | 99,000 | 5,527 | 7,751 |
| Drain after final commit | 0.88 s | 0.20 s | 109.56 s | 21.79 s |

The unpaused writer reported 8,229 full-queue events, up 4.0% from 7,909.
The index queue held 91,822 flows at commit compared with 93,012 in the
baseline. The post-commit drain is much shorter under the current load. Only
the segmented run cleared 5,000 flows/s, and its rate excludes pauses. The
unpaused run still misses the sustained capture target.

| Current mark | Result |
|---|---|
| T2, send-to-commit | Segmented p50/p95/p99/max 52.44/190.71/258.17/1,098.38 ms, compared with 131.97/638.29/788.17/1,291.83 ms before M6. The unpaused run reached 377.00/1,430.25/2,238.32/2,705.73 ms. |
| T3, searchable backlog | Both runs observed and drained the backlog. In the unpaused run only 7.8% was indexed at final commit. |
| T4, page/count within 50 ms warm and 500 ms cold | Segmented count cold/warm was 180.39/7.33 ms for `header:authorization`, 1,214.18/142.58 ms for `login`, and 3,151.47/333.94 ms for `body:"invalid credentials"`. Text counts still miss the budget. |
| T5, all matches within 250 ms warm and 1 s cold | Segmented cold/warm was 707.9/171.3 ms for `host:*.target.test`, 1,151.0/140.5 ms for `login`, and 2,192.7/357.4 ms for `body:"invalid credentials"`. Broad text still takes longer than budget. |

In the segmented run, project peak disk use was 515.3 MB and project plus
backup was 984.2 MB, down from 564.3 MB and 1,094.9 MB. Cold backup took
1.71 s and project verification took 5.84 s cold and 2.84 s warm, compared
with 1.94 s and 15.59/8.95 s in the baseline. Both the project and its backup
verified cleanly.

| Body read p95, cold/warm | Pre-M6 segmented | Current segmented | Current unpaused |
|---|---:|---:|---:|
| Get one flow | 7.99/0.39 ms | 0.82/0.01 ms | 0.78/0.01 ms |
| Read a decoded gzip response | 10.62/0.89 ms | 11.06/6.16 ms | 1.10/0.76 ms |

The segmented warm gzip sample was 6.9× the historical p95, while the
unpaused run of the same corpus measured a lower p95 than the baseline. It
prompted the paired segmented repeat below. This is a store reader sample.
The decoded CLI windows above exercise a separate workload and improved at
all offsets.

##### Paired segmented gzip repeat (`bn-1p8p`)

The qualification rebuilt the historical tree and the then-current main with
`cargo bench --locked --offline -p teapot-store --bench store_100k --no-run`.
The complete get/body-read section is byte-identical between the two benchmark
sources, SHA-256
`146abe5dd98cd2079007e7c8def2aa307036cca9d46aff8d839a7e79b0fa06b0`.
The current harness has two additional filter queries before that section, so
the full-process cache history is not identical even though the measured
workload is. The frozen artifacts were:

| Arm | Revision | Executable SHA-256 | Benchmark source SHA-256 | `Cargo.lock` SHA-256 |
|---|---|---|---|---|
| Historical | `7a083463065c8141165e83009edc3d3675290c2a` | `4b68b1f542058a03fec577ddb5ec3a800bd3050384eb3f79ca8650165e084139` | `24a4bcf7eed373a70573bfdf5e9ea5149f3e362087aeca4875360c137fbf4681` | `0d7eda70c914e33f5082c457b68fb89921884ab86e062bb04b11c3b5d5e0ead6` |
| Current | `2990529d2089bd01e0c3d76e1ce058d6b1bb1603` | `0c2b2b7b9f64433065c82cac8477f747d2ee0af1deedf5abdc15c312380f718e` | `6832743b853d133751ea294d1a64485773a6b5e65c32f913acd25bd9d66c3861` | `3d0b52780073fdeca094c7479387a4a6284b457f24fcbc814834b895714e041b` |

An initial historical arm completed the exact 100,000-flow, 25%-body,
99-pause workload with a 0.54 ms warm decoded-gzip p95. It began at load1
3.009 and CPU pressure `some avg10=0.00`, and ended at 9.248 and 1.16. The
original rule applied the pressure gate after the whole process, so the whole
pair was excluded and the current arm was not started. One-second samples
showed that pressure rose in the roughly 14.6-second backup and verification
tail after the warm-gzip line. The exclusion remains preserved; it was not
retroactively counted.

The retry used a phase-aware rule. Every arm first had to remain at load1 at
or below 12 and CPU pressure `some avg10` at or below 0.20 for ten seconds.
The driver then sampled host pressure and every PID visible to it once per
second. A known compiler, test, or browser process, a sampling gap over 1.75
seconds, external process CPU more than 0.5 core above the calibrated idle
average, or a single-process one-second burst more than 0.5 core above idle
excluded the whole pair. At the warm decoded-gzip line, the primary boundary
also had to remain at load1 at or below 12 and CPU pressure `some avg10` at or
below 0.20. Backup and verification were integrity work, not part of the
latency qualification, and the next arm waited until the ten-second idle gate
passed again. The PID namespace exposed at most three processes to the driver;
the load and pressure counters remained host-wide, but overlap detection
cannot claim visibility beyond that namespace.

Independent review found that the first controller recorded the primary-host
boundary but failed to require its `clean` value in the final expression.
Attempt 2's historical arm recorded `primary_host.clean=false`: CPU pressure
peaked at `some avg10=0.54` and was 0.44 at the boundary, with a 27.45-core
busy peak. Recomputing with the corrected expression excludes the whole pair.
The raw controller decision remains recorded but is not accepted. A single
current/historical replacement pair then ran with the corrected expression.

| Trial | Corrected status | Order | Historical warm gzip p95 | Current warm gzip p95 | Current change |
|---|---|---|---:|---:|---:|
| Original attempt 1 | Qualified | Historical, current | 0.60 ms | 0.60 ms | 0.00% |
| Original attempt 2 | Excluded: historical primary boundary | Current, historical | 0.65 ms | 0.58 ms | −10.77% |
| Original attempt 3 | Qualified | Historical, current | 0.57 ms | 0.62 ms | +8.77% |
| Corrected replacement | Qualified | Current, historical | 0.63 ms | 0.60 ms | −4.76% |

The three corrected qualified pairs cover both orders. Their paired changes
have a 0.00% median and range from −4.76% to +8.77%; the excluded −10.77%
pair contributes neither to that median nor the range. No qualified pair shows
a current elevation over 10%, so the original 6.16 ms warm p95 did not persist
and there is no evidence for a production cache regression or cache-path
change.

The six original-retry arms and two replacement arms all returned
successfully, produced 100 warm gzip reads and 99 segmentation pauses,
verified the project and backup cleanly, and left their scratch roots empty.
No worker overlap was visible. Preflight load1 ranged from 1.23 to 3.79 and
preflight CPU pressure `some avg10` from 0.00 to 0.13. External
visible-process CPU during the primary windows was about 0.001 core. These
integrity facts do not reinstate the excluded pair.

Raw retry logs, one-second host/PID samples, JSONL and the recomputed summary
are under `target/bn-1p8p/evidence/pairs-2990529d/`; the corrected replacement
is under `target/bn-1p8p/evidence/replacement-2990529d/`. Their `SHA256SUMS`
hashes are respectively
`9b69da52ddd2a41c8a0af1c62c8e0d5105c0dc63ed6a2e136b5b1b29c20a4f6b`
and `b9d49decc61e9453d4ad175171574890493be190cdacd6fc48563dc26820217c`.
The original and replacement JSONL hashes are
`de251ce2e208b8f3fa080213f46194b021a1c0c76c038cda9d8e72e450d0ba4b`
and `672f84c6206b245abf3f2fc4609596223d7c10b6fdf3020fb778429944a015e2`.
The combined corrected summary under `target/bn-1p8p/evidence/final-corrected/`
has SHA-256
`b6ac86e2262a7ae842203432b524d01e0bddcfb8254b86e5be046c84f9325b01`.
The excluded first attempt is under `target/bn-1p8p/evidence/pairs-5d146319/`;
its JSONL, historical log and host-sample hashes are respectively
`a75221c4f9952691665567ee4900226f7ba186351662001cdd8ba7cf5f746e43`,
`e326c430a21f1effc90fb3487716ac371cbdcfd4ef2253ccb35ca6932404cce5`
and `196566b61eb65afd10767d326de334e48859c1dd0ac475d730be1b71f92ff682`.

##### Final quiet-device storage run (`bn-26wq`)

The final run repeated the exact 100,000-flow workload on
`fb975af2a870129e7d33ba3a2ddb6365fcbb0acd` (schema 11): eight capture
threads, unlimited offered rate, 25% body scale (165 MB), readers and the
indexer enabled, and a 12 GB disk guard. The benchmark source SHA-256 was
`6832743b853d133751ea294d1a64485773a6b5e65c32f913acd25bd9d66c3861`,
`Cargo.lock` was
`214cf0f6a8c5fd9aa482c21fae033632d9a5a191a9add8d6df22da22fa0f3fed`,
and the frozen executable was
`bb4b0ae7b74c1afbbd59cd78c17934772550cbceb3ee2cf7ecc98319684fbf84`.
The benchmark source is byte-identical to the earlier `2990529d` run; the
store query and index code did not change between those revisions.

Fresh Ghostty processes reproduced 38% to 65% global I/O PSI while the
project NVMe was idle. Global I/O PSI was therefore recorded but not used as
a storage-idleness proxy. The predeclared replacement retained the original
load1 (at most 12), CPU PSI `some avg10` (at most 0.20), sampling-gap (at most
1.75 s), and external compiler/test/browser gates. It additionally required
ten consecutive project-device samples at no more than 50 active ms/s and
5 MiB/s before launch, and ran each arm in its own transient systemd scope so
that scope-local I/O PSI was recorded. Four attempts were excluded before a
result was counted: two overlapped Scourge Cargo/rustfmt work and two failed
the device preflight. Scourge then held builds for the two qualified arms.

| Store measure | Earlier current segmented | Final segmented | Earlier current unpaused | Final unpaused |
|---|---:|---:|---:|---:|
| Capture and final commit excluding deliberate pauses | 15.96 s | 12.19 s | 26.55 s | 13.93 s |
| Capture throughput | 6,267 flows/s | 8,206 flows/s | 3,766 flows/s | 7,180 flows/s |
| Deliberate pauses | 26.59 s | 22.32 s | 0 s | 0 s |
| Indexed at final commit | 99,000 | 99,050 | 7,751 | 6,594 |
| Drain after final commit | 0.20 s | 0.20 s | 21.79 s | 17.77 s |
| Capture to fully searchable | not recorded | 34.71 s | 48.34 s | 31.70 s |
| Peak project / project plus backup | 515.3 / 984.2 MB | 505.3 / 984.5 MB | not recorded / not recorded | 528.4 / 982.8 MB |

The unpaused rate improved 90.65% and now clears the 5,000 flows/s sustained
capture target by 43.6%. Its drain improved 18.45%. The segmented rate
improved 30.94%, but remains a pause-assisted control rather than the
sustained result. Unpaused send-to-commit p50/p95/p99/max was
277.27/314.70/354.64/365.21 ms. The segmented control was
50.91/123.02/134.28/144.56 ms and recorded no full-queue events.

Every generated answer matched, and the project, warm project, and backup
verification passes were clean. The unpaused process peaked at 159 MB RSS;
cold/warm project verification took 5.28/2.70 s and backup verification took
2.74 s. Its decoded-gzip body p95 was 0.75/0.59 ms cold/warm. The segmented
arm peaked at 155 MB RSS and measured 5.35/3.00 s project verification,
3.17 s backup verification, and 0.92/0.57 ms decoded-gzip p95.

The remaining misses are common-text counts and full result sets, not capture
or correctness failures:

| Unpaused query | T4 count cold/warm | T5 all cold/warm | Decision |
|---|---:|---:|---|
| `header:authorization` | 152.67/7.18 ms | 319.0/14.3 ms | pass |
| `login` | 1,037.32/143.85 ms | 967.5/156.7 ms | T4 miss; T5 pass |
| `body:"invalid credentials"` | 1,742.98/342.88 ms | 1,731.9/358.0 ms | T4 and T5 miss |
| `body:"add to basket"` | 1,077.03/107.80 ms | 1,039.7/110.9 ms | T4 miss; cold T5 misses by 39.7 ms |
| `res.header:content-type` | 428.72/79.70 ms | 955.4/207.5 ms | warm T4 miss; T5 pass |

`detail=column` stores trigram presence without positions. Longer needles are
therefore supersets that the evaluator must confirm: `login` left 16,651
candidate flows and `body:"invalid credentials"` left 14,467. M6 accepts
these measured common-text limits because answers remain exact, rare terms
and pages remain interactive, and changing the index after release
qualification would reopen capture, migration, durability, backup and disk
qualification. M6.5 should compare three bounded designs on this same corpus:
`detail=full` for body text only, confirming each distinct candidate body once
before following its flow links, and a Tantivy side index. Tantivy needs an
exact-substring prototype rather than its built-in n-gram tokenizer alone;
that tokenizer assigns every n-gram position zero, while phrase queries need
positions. A side index must also prove SQLite/index commit-watermark recovery,
delete/reinsert behavior, backup/restore and verification before adoption.

Qualified evidence is under
`target/bn-26wq/fb975af2-20261127/{unpaused-r5,segmented-r1}/`. The unpaused
raw log, host samples and qualification record hashes are respectively
`73774129f5ce13395ffd966e0b15d943f18516a37343ab5d6066880b261d0fca`,
`f58123a8face60ab6ff53e5c52e4f9b38d1611fc570d37bda36e118c95d933bf`
and `8fba184b1cc5a532ac52d63d58bf4820e41ebe04bdafc04ee49e910c3bca3443`.
The segmented hashes are
`d39fe4bbf9d0ed8dbbc8f2fa7f1b3387bfeb1bad79805b96680aef262622803d`,
`1b905a948795fe4b97c33d99cf51581f8fa066c4de1c68708d4cb4aad26a8c28`
and `6bd8de8afd452c5be6f9e6991da33a77558872fc2950219b1bbfc6cca655859e`.

#### TUI filter at 100,000 rows

The release simulator test in the commands above passed on `909d2ab5580b`.
The test executable SHA-256 was
`cd18ab7e80e5bf3f998b1e916b5308665eb08ebc7fcbd013b9ddf4c06c1a0aac`.
The run completed at load averages 8.70/10.37/10.25 with CPU pressure `some
avg10=0.00`. It measured 360 keys and full 160×48 paints, followed by the
worker-side rebuild with in-memory page responses.

| Simulator measure | Pre-M6 | `909d2ab5580b` |
|---|---:|---:|
| Key-to-paint p95 | 6.876 ms | 0.629 ms |
| Key-to-paint maximum | 18.164 ms | 0.810 ms |
| Rebuild for 100,000 matches | 1.963 s | 630.449 ms |

Key-to-paint cleared the 50 ms p95 budget. This simulator uses a separate
workload from the live PTY and certified-refilter samples in the earlier
sections.

#### Lua baseline

The pre-M6 baseline lacks a Lua measurement. M3 recorded the same workloads
on this host and provides historical context. [M3 Lua timing](m3-exit.md#11-for-the-lead-session-two)

The exact `just lua-bench` run on `909d2ab5580b` used the prebuilt release
tests. The first attempt reached the loopback client, where `oha 1.14.0`
rejected the inherited `NO_COLOR=1`. The command above clears that setting
and uses the default workload knobs.

The instruction limiter ran seven interleaved measurements per loop size.
The table reports median time per call.

| Loop iterations | Bare Lua | Lua with instruction limiter | Overhead |
|---|---:|---:|---:|
| 10 | 68 ns | 141 ns | +106.4% |
| 250 | 955 ns | 2,342 ns | +145.3% |
| 25,000 | 90,790 ns | 229,214 ns | +152.5% |
| 250,000 | 909,201 ns | 2,314,010 ns | +154.5% |

For the empty-hook round trip, p95 was 3.985–7.091 µs back to back and
13.330–186.831 µs at 1 ms spacing across the three rounds. The high paced
sample coincided with the one-minute load rising from 6.21 at hook startup
to 15.43 at completion. The best two paced samples were 13.330 and 15.514 µs.

The proxy run completed all eight scenarios in three interleaved rounds.
Each round used a one-second warmup, six seconds at 50 connections for
throughput, and six seconds at one connection for latency. Observed one-minute
loads ranged from 8.10 to 17.39. CPU pressure `some avg10` was 0.00 at command
start and end, with a 1.97 sample during the load windows. The CPU column
includes the engine, origin and Lua threads. Rates and latencies are medians.

| Scenario | Requests/s | Change from no scripts | p95 at one connection | CPU µs/request |
|---|---:|---:|---:|---:|
| No scripts | 8,792 | — | 120 µs | 254.0 |
| Five unmatched hooks | 9,429 | +7.2% | 109 µs | 244.4 |
| One matching empty hook | 8,136 | −7.5% | 149 µs | 293.7 |
| Read request headers | 8,222 | −6.5% | 158 µs | 304.8 |
| Edit one request header | 7,508 | −14.6% | 172 µs | 331.6 |
| Replace response body | 9,100 | +3.5% | 140 µs | 281.9 |
| Five matching empty hooks | 8,349 | −5.0% | 147 µs | 302.4 |
| Five header edits | 7,200 | −18.1% | 194 µs | 362.5 |

The empty hook added 29 µs at p95, within the earlier 200 µs target. The
no-script throughput spread was 22% versus 5% for five unmatched hooks, so
this shared-host run leaves the narrow 2% unmatched-hook target unqualified.
The largest within-run throughput costs were one header edit and five
header edits. Relative to M3, throughput fell by 13.0% for one empty hook,
10.7% for reading headers, 10.3% for one header edit, 10.1% for five empty
hooks, and 11.5% for five header edits. CPU per request was 31–43% higher
across all eight scenarios. The load difference and the rise on the
no-script control leave attribution open. `bn-1jc7` tracks a quiet paired
repeat for those comparisons.

The test executable hashes use SHA-256.

- Instruction limiter `17c768ce56107b5532cbe86f755a6bcc513498fed51bc2ec48868355afeb9908`
- Hook and proxy lab `e6faba1708824e53c81e8e6b1cbbb389300cf87e4873ed3eef1ab0873cc00ba2`

#### Quiet Lua repeat (bn-1jc7)

The same Threadripper 9970X ran the historical M3 binary from
`5146e9089930` and the M6 binary from `80a9f0c4b55c`. The only benchmark
source changes were the lab target name and an inactive scenario-selection
branch. Each proxy arm ran all eight scenarios in three rotating rounds.
The six-second throughput windows used 50 connections, and the six-second
latency windows used one. Both binaries used the same ext4 device for
capture scratch. The M3-first proxy pair qualified in the first window.
A competing build invalidated that window's M6-first pair, which was
repeated in a separate quiet window with the same binary hashes.

| Proxy order | No-script throughput, M3 / M6 | No-script CPU/request, M3 / M6 | CPU change | No-script p95, M3 / M6 |
|---|---:|---:|---:|---:|
| M3 then M6 | 9,492 / 8,545 req/s | 178.5 / 250.7 µs | +40.4% | 76 / 107 µs |
| M6 then M3 | 9,564 / 8,589 req/s | 181.5 / 249.3 µs | +37.4% | 75 / 108 µs |

No listed build or browser contender appeared in the qualified samples.
Peak sampled load1 was 6.40 and CPU pressure `some avg10` was 0.00%
throughout. Ambient Thorium and Steam helper processes remained running.
The launch and per-arm evidence records their presence and counters.
The lowest current throughput across all qualified rounds was above
7,000 req/s, clearing the 1,000 req/s floor for this plain loopback workload.

The CPU counter includes the engine, capture writer, testbed origin and
Lua worker threads. The load generator runs in a separate process. CPU
increased in all eight scenarios in both orderings. Every median
throughput and CPU change stayed within eight percentage points of M3
after each scenario was normalized to its same-round no-script control.
The repeated CPU increase is present on the shared workload. One and five
header edits still cost 26.9%–30.2% and 38.8%–41.2% CPU/request relative to
the current no-script controls. The normalized CPU deltas versus M3 were
+0.3 to +2.0 points for one edit and −5.9 to −5.3 points for five edits.

| Current proxy arm | Five-unmatched throughput change by round | Five-unmatched CPU/request change by round | One empty hook added p95 by round |
|---|---|---|---|
| M3 first | +1.21%, +9.94%, −3.42% | −0.84%, −8.11%, +2.07% | +13, −7, +31 µs |
| M6 first | +0.89%, +1.11%, +0.15% | +1.24%, −6.30%, −0.36% | +22, −7, +47 µs |

Five unmatched hooks showed a small median throughput gain in both
orderings. The forward rounds crossed the 2% cost threshold on throughput
and CPU/request. The reverse rounds stayed within the threshold on both
metrics. Raw current throughput spread was 7.28% and 11.61% in the
forward no-script and unmatched scenarios, and 2.58% and 3.30% in the
reverse scenarios. Those pairs left the narrow 2% target unresolved.

A focused repeat on the same M6 binary ran only
`no-script,five-unmatched` in eight alternating rounds with 12-second
windows. The median paired throughput cost was 0.27%. Accounting for
integer display rounding, the second-smallest throughput ratio was
0.98454. This gives a 96.5% one-sided lower confidence bound for the
median under the assumption of independent pairs. Both scenario
orders had median throughput costs below 0.3%. Median CPU/request
increased 0.74% overall, with order medians of −0.06% and +1.66%. One
round had 3.40% lower throughput and 3.94% higher CPU/request.
The focused result clears the 2% median throughput target on this
host and workload. All 395 host samples were free of listed contenders.
Peak load1 was 5.62 and CPU pressure `some avg10` was 0.00%.

The one-empty-hook added p95 stayed below 200 µs in all six rounds. Across
the two quiet hook round-trip pairs, M6 p95 was 4.006–5.428 µs back to back
and 15.444–16.374 µs at 1 ms spacing. M3 p95 was 4.016–7.972 µs and
12.008–16.986 µs, respectively. Hook, scope, edit and capture limits
were left in place.

To localize the shared CPU increase, a separate no-script AB/BA run
used the same binaries and the same proxy traffic. A wrapper around
`oha` read each benchmark thread's Linux `schedstat` CPU counter at the
start and end of the 50-connection, six-second windows. It divided the
CPU delta by the exact HTTP 200 count. The three measured windows in
each arm excluded the one-second warmups and the one-connection latency
windows. The sum of thread counters agreed with process CPU to within
0.1% in every window.

| Thread group | M3-first medians, M3 / M6 | M6-first medians, M3 / M6 | M6 increase, M3-first / M6-first |
|---|---:|---:|---:|
| Capture writer, checkpoint and indexer | 109.01 / 131.95 µs | 111.39 / 128.26 µs | +22.94 / +16.88 µs |
| Testbed origin | 10.43 / 11.67 µs | 10.45 / 11.12 µs | +1.24 / +0.67 µs |
| Remaining engine and runtime threads | 56.22 / 89.89 µs | 56.99 / 89.64 µs | +33.67 / +32.64 µs |

Capture workers used the most CPU per request in both builds. Disaggregating
the thread groups identifies the following increases in median CPU per
HTTP 200:

| Thread or component | M3-first increase | M6-first increase |
|---|---:|---:|
| `lua-check` | +14.41 µs | +14.03 µs |
| Site-map follower | +9.57 µs | +9.79 µs |
| Proxy engine workers | +8.73 µs | +8.44 µs |
| Full-text indexer | +13.25 µs | +12.79 µs |
| Capture writer | +10.41 µs | +4.71 µs |

The `lua-check` thread used effectively zero CPU in M3. M6's default
passive follower reads committed in-scope flows and runs the bundled
checks and lead rules on that thread, even when the benchmark installs
no request or response hooks. The site-map follower added after M3
independently folds committed captures into the site map and parameter
inventory. Those two feature paths add about 24 µs per request in each
ordering, over 13% of M3 no-script CPU. The full-text indexer and capture
writer add another 17.5–23.7 µs. Group medians need not sum to the
median of total CPU. The source path and thread measurements establish
these background costs. The proxy worker and individual writer or
indexer function increases remain unattributed.

An exact-source symbol-bearing M6 lab reproduced the no-script increase
under user-space `perf` sampling. Benchmark CPU/request rose from 176.5
to 232.1 µs in the M3-first order and from 185.1 to 230.1 µs in the
M6-first order. The symbol-bearing build agrees with the frozen lab's
code address range and unwind hashes, and its executable bytes differ.
Its profiles corroborate the thread split. Unresolved library frames,
short userspace stacks and unsampled kernel time limit function-level
attribution. An earlier diagnostic matched the warmup as well as the
measurement and failed the expected window count. That diagnostic
remains excluded.

Exact executable SHA-256 values:

- M3 lab `3b6fd796406fbdc8b659fc58a54a58acb66af5a43b54ab3f32c49d538edd5efd`
- M6 lab scripts `75dad40aec2de91dddedca493077306a227388f32f0ac567692baff0657627cf`

Primary evidence, the excluded overlap and the thread CPU diagnostic are
under `.maw/recovery-evidence/bn-1jc7-quiet-80a9f0c4b55c/`. All 131
entries in its manifest verified. The manifest SHA-256 is
`51e3f59b52d6ad5bb9c10033aa6368b3918deb9eb7cc050335d4a4e5d19a313f`.
The focused repeat, symbol build and user-space profiles are in the
separate 51-entry follow-up manifest, SHA-256
`2064c8fa1d33b21aa0cdfdbbca8e53a9a68935927f93193a6cc347d5b16c1fbe`.

#### Final-tree handoff

The two store workloads can be repeated on the exact release revision with
the commands above. Record that revision, the release binary hashes, and
the host load beside the results. The simulator measures filtering and
SQLite measures capture. Use the real PTY and live-bridge measurements to
assess sustained row application.
[TUI timing note](m2-tick.md)
