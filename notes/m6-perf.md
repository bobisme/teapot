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
