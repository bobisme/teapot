# M6 performance baseline

Bone `bn-jrw3`. This is the pre-M6 tree at `7a083463065c`, after the M5 exit.
It records measurements before HTTP/2, WebSocket interception, SOCKS5,
impersonation, detached-TUI startup, or the M6 performance changes land.

## Machine and qualification

- AMD Ryzen Threadripper 9970X, 32 cores and 64 hardware threads; 125 GiB RAM;
  NVMe-backed workspace; Linux `7.2.8-arch1-2`; rustc `1.100.0`.
- Release builds used `cargo --release --locked`. `oha 1.14.0` supplied HTTP load.
- The machine was shared with the M6 workers. The segmented store run began at
  load average `53.16 62.53 49.21` with CPU pressure `some avg10=0.64`; the
  unpaused confirmation began at load `140.43 116.50 76.91` and CPU pressure
  `47.35`. These figures are a loaded-machine baseline. They are not suitable
  for a small percentage regression gate.
- A quiet-machine Lua run could not be obtained while the M6 workspaces were
  compiling. The exact command is recorded below and remains a required rerun
  in `bn-2pxp`, on the final M6 tree under the same quiet-machine condition.

## Store at 100,000 flows

Command:

```sh
STORE_BENCH_SEGMENT=1000 STORE_BENCH_BODY_PERCENT=25 \
  STORE_BENCH_MAX_MB=12000 \
  cargo bench --locked -p teapot-store --bench store_100k
```

The deterministic corpus held 100,000 flows and 165 MB of bodies. Excluding
the 112.58 s of deliberate index-drain/checkpoint pauses, capture and final
commit took 45.15 s, or 2,215 flows/s. Send-to-commit latency was 131.97 ms
p50, 638.29 ms p95, 788.17 ms p99 and 1,291.83 ms maximum. The indexer had
99,000 flows indexed at capture finish and drained the remaining work in
0.88 s. Peak project disk use was 564.3 MB. Backup plus project peaked at
1,094.9 MB. Cold backup took 1.94 s; cold and warm verification took 15.59 s
and 8.95 s and found no problem.

The unpaused confirmation used:

```sh
STORE_BENCH_BODY_PERCENT=25 STORE_BENCH_MAX_MB=12000 \
  target/release/build/teapot-store/03cb8c34b818d736/out/store_100k-03cb8c34b818d736 --bench
```

Under severe CPU contention it captured and committed in 48.17 s (2,076
flows/s). Only 5,527 flows were indexed at commit, leaving 93,012 queued; the
drain took 109.56 s. The writer reported 7,909 full-queue events. This confirms
that burst back-pressure and search freshness are the bottlenecks rather than
the segmented run's checkpoints.

| Mark | Result on this run |
|---|---|
| T1, capture 5,000 flows/s | Missed: 2,215/s segmented and 2,076/s unpaused under the stated load |
| T2, commit window plus commit | Missed: p50 132 ms, p95 638 ms, p99 788 ms |
| T3, visible backlog and measured drain | Visible; 93,012 queued after the unpaused burst, drained in 109.56 s |
| T4, page/count 50 ms warm and 500 ms cold | Column filters mostly met it; text counts missed, including `header:authorization` at 114 ms warm and 726 ms cold, `login` at 272 ms warm and 2.52 s cold, and a common body term at 1.79 s warm and 4.96 s cold |
| T5, all matches 250 ms warm and 1 s cold | Missed by broad host, login and common body terms; worst measured was the common body term at 1.24 s warm and 5.90 s cold |

Cold/warm `get` p95 was 7.99/0.39 ms. A decoded gzip body read was 10.62 ms
cold p95 and 0.89 ms warm p95.

## TUI filter at 100,000 rows

Command:

```sh
cargo test --release --locked -p teapot-tui --test sim \
  key_to_paint_at_100k_flows -- --ignored --nocapture
```

The UI-thread parse, state update and full 160x48 paint measured 6.876 ms p95,
18.164 ms maximum over 360 keys. Rebuilding the view store for a filter that
matched all 100,000 rows took 1.963 s on the worker side. Key-to-paint is under
the 50 ms budget; a broad refilter remains visibly slow.

## HTTP/1 relay, idle CPU and decoded body windows

Command:

```sh
python3 notes/m6-perf-http.py
```

The script builds a private project under `/tmp`, starts the release testbed
and release teapot binary, trusts only the testbed CA, checks all status codes,
then stops both processes. `oha` sent 500 requests at concurrency 8 for each
case:

| Origin | Client connections | Requests/s |
|---|---|---:|
| HTTP | reused | 5,742.4 |
| HTTP | new per request | 4,195.6 |
| TLS | reused | 4,426.9 |
| TLS | new per request | 1,583.5 |

The engine used 1.20% of one core while idle for five seconds and 1.44% while
ten half-second-spaced status calls and proxied GETs ran. The machine load was
`111.39 124.31 112.95`, so these are shared-machine observations. Every relay
case remains above the 1,000 requests/s release floor, but this run cannot
support a narrow regression percentage.

The same script captured a deterministic 20,000,000-byte gzip-coded response
and read decoded 4 KiB windows five times. Median end-to-end CLI times were
49.84 ms at offset 0, 55.05 ms at 10,000,000 and 56.61 ms at 19,995,904. The
roughly flat cost contradicts the earlier report that every later window
decodes all preceding output; retain a focused decode/CPU measurement before
removing that follow-up.

## Full check

Command:

```sh
NEXTEST_PROFILE=ci /usr/bin/time -f 'wall_seconds %e' just check
```

Wall time was 515.65 s on the seeded workspace. Lint took 76 s. The test build
took 315 s and nextest then ran 5,844 tests in 178.984 s; 89 were skipped.
Doctests passed. The slowest 30 nextest cases from
`target/nextest/ci/junit.xml` were:

| s | test |
|---:|---|
| 17.135 | `passive_checks::checks_that_burn_their_budgets_fail_alone_and_capture_writes_the_same` |
| 16.025 | `active_oscmd::planted_sleep_is_found_and_clean_and_jitter_controls_are_silent` |
| 12.558 | `active_sqli::all_three_planted_sql_injections_are_found_and_name_their_technique` |
| 9.918 | `durability::crash::a_sigkill_at_any_moment_of_capture_loses_nothing_committed` |
| 9.692 | `authz_matrix::ten_thousand_shapes_page_in_one_order` |
| 9.041 | `lua_stuck::a_stuck_hook_state_is_replaced_three_times_then_lua_is_off` |
| 8.763 | `snapshots::real_output_validates_against_the_published_schema` |
| 8.385 | `query::tests::random_filters_over_random_flows_equal_the_evaluator` |
| 7.575 | `m5_containment::the_pass_ceiling_holds_exactly_for_scan_and_fuzz_and_then_refuses_every_sender` |
| 7.386 | `sitemap_view::a_30000_node_host_keeps_the_rows_held_and_the_queries_sent_bounded` |
| 6.952 | `crawl::the_crawl_of_the_testbed_finds_every_http_endpoint_and_never_logs_out` |
| 6.710 | `leakage_m5::a_scan_with_marker_credentials_leaves_none_in_any_report_export_log_or_row` |
| 6.564 | `m4_jobs::the_window_ending_during_an_http_crawl_sends_nothing_new_and_names_it` |
| 6.492 | `kill::sigterm_then_sigkill_mid_drain_leaves_a_project_that_verifies` |
| 6.385 | `kill::sigterm_then_sigkill_3s_later_mid_capture_leaves_a_project_that_verifies` |
| 6.259 | `crawl_browser::a_renderer_without_seccomp_is_refused_before_any_page` |
| 6.193 | `leakage_m4::crawl_and_authz_compare_leak_no_marker_and_send_nothing_to_the_other_host` |
| 6.137 | `query::tests::shape::shape_queries_answer_as_before` |
| 6.115 | `query::tests::every_example_returns_the_evaluators_set` |
| 5.976 | `leakage_m5::repro_prints_the_credentials_says_so_and_writes_0600_and_only_flags_show_them_elsewhere` |
| 5.876 | `durability::crash::a_crash_at_every_step_of_a_commit_loses_that_batch_only` |
| 5.827 | `scan_macro::the_checkout_basket_step_is_scanned_with_a_fresh_token_every_request` |
| 5.650 | `m5_containment::max_requests_holds_exactly_at_the_peer_for_every_command` |
| 5.610 | `proxy_behaviour::an_upstream_that_ends_before_or_inside_the_head_gives_502_and_an_error_flow` |
| 5.572 | `query::tests::pages_return_every_row_once_while_flows_are_being_captured` |
| 5.546 | `m4_surface::help_examples_of_the_m4_engine_commands_run_against_the_testbed` |
| 5.533 | `scan_timing::a_peer_that_never_answers_drips_for_ever_or_cuts_the_answer_ends_the_measurement_and_lets_the_host_go` |
| 5.390 | `leads::cross_rules::a_site_with_100000_endpoints_is_cut_at_the_caps_and_says_what_it_dropped` |
| 5.389 | `pass_gate_m2::proxy_status_json_reports_the_pass_watch_checks_and_each_edit_judged` |
| 5.334 | `proxy_behaviour::a_client_ending_inside_the_head_or_the_body_closes_everything_it_opened` |

## Quiet-machine Lua measurement unavailable

The requested command is:

```sh
just lua-bench
```

No quiet-machine run was possible during this baseline. The concurrent M6
release builds kept load between 53 and 140 and CPU pressure as high as 47%.
Running the 15-minute interleaved benchmark there would produce precise but
misleading numbers. `bn-2pxp` retains this exact run as a final-tree
requirement. This is the one baseline item marked could-not with its reason.

## Ranked M6 performance work

1. Reduce broad text/body count and all-match cost. These miss T4/T5 by the
   largest user-visible factor and make the 100,000-row refilter take 1.96 s.
2. Keep indexing current during an unpaused burst. At commit only 6% was
   searchable and the remaining drain took 110 s under contention.
3. Reduce writer queue latency under saturation. T2 was 12.8 times its 50 ms
   window at p95 and full-queue events were visible in the unpaused run.
4. Shorten the slow active/passive and crash tests after product hot paths are
   measured. No individual ordinary test exceeded 18 s, but the full seeded
   check still took 8.6 minutes.
5. Re-run the quiet Lua benchmark and the HTTP cases on a quiet final tree.
   The loaded HTTP cases clear the release floor, and the body-window CLI times
   are flat, so neither outranks the measured store/index bottlenecks yet.
