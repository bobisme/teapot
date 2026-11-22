# Build and test speed (bn-qky8)

The owner, 2026-11-21: "if there's anything that's causing iteration to slow
(slow test, slow compilation, extraneous verification) then please fix it".
This note has every number measured for bn-qky8, before and after, with the
machine load (1-minute load average) at the time. The machine: 64 cores,
125 GB RAM, shared with other workers' builds. Toolchain 1.100.0.

Delivery 1 (this commit): the dev profile, cargo-nextest in `just check`,
and the three tests that set the critical path. Delivery 2 (to come): sccache
for a new workspace, CI split and caching, the remaining slow tests.

## What changed

1. `Cargo.toml`, a new block at the end: `[profile.dev] debug =
   "line-tables-only"` and `[profile.dev.package."*"] debug = false`. Our
   crates keep file and line in panics and backtraces; dependencies carry no
   debug info. Tests inherit the dev profile. CI is unchanged by this (it sets
   debug 0 through the environment).
2. `just check` runs the tests with `cargo nextest run --workspace --locked`,
   then the doctests with `cargo test --workspace --locked --doc` (nextest does
   not run doctests). Without nextest, `just check` stops at once with one line:
   `just check needs cargo-nextest: cargo install cargo-nextest --locked`.
   It does not fall back to `cargo test`.
3. `.config/nextest.toml`: a test is slow at 60 s and is killed (fails) at
   5 minutes, the hang guard that was only the 30-minute CI job timeout before;
   output lists failures and slow tests only; no fail-fast.
4. CI installs cargo-nextest with `taiki-e/install-action` (one word added to
   the `tool:` list). The rest of CI is delivery 2.
5. Three tests (below). None asserts less.

## Where the 4 minutes of `cargo test` went

`cargo test --workspace` runs the test binaries one after another, and the
tests of one binary as threads of one process.

- `teapot-engine` `tests/lab` (90 s): the tests that use the testbed take
  `testbed_spa::turn()`, a process-wide mutex, because the testbed's
  application state is one per process. 22 tests of `m4_outcomes` (each 20
  seeds, run twice), `crawl_http`, `csrf`, `session_retry`, `logged_out` and
  `lua_sessions` therefore ran one at a time; libtest reported 17 of them
  "running for over 60 seconds", waiting for the lock. Each one alone takes
  about 1 s. Under nextest every test is its own process with its own testbed
  state, so the lock is never contended and the binary's tests take 7 s at most.
- `teapot` `tests/cli` (34 s): one test,
  `leakage_m4::sessions_capture_send_replay_and_a_paused_session_with_cookies_leak_no_marker`,
  33 s, of which 30 s was a wait for a third `sessions.show` audit row that is
  never written (see below).
- `teapot-store` unit tests (22 s): CPU-bound property tests (the query
  evaluator against random filters and flows, 9 to 11 s each in a debug build).
- Then about 10 binaries of 5 to 11 s each, which add up because they run in
  sequence.

## Measurements

A = before (the default dev profile), B = after (the profile above). Builds in
separate target directories (A in `target/pa` with `--config` restoring the
default debug = 2), run under one build slot of `lock.sh` for the whole
series, alternating A and B. Seconds of wall time; load is the 1-minute load
average when the step ended.

| Measurement | A (before) | B (after) |
|---|---|---|
| cold `cargo clippy --workspace --all-targets` | 92 (load 7) | 98 (load 26), 90 (load 18) |
| cold `cargo test --workspace --no-run` after clippy | 196 (load 37) | 146 (load 12), 154 (load 29) |
| rebuild of the tests after `touch` of `teapot-core/src/lib.rs` | 45 (load 58), 44 (118), 46 (59), 35 (50) | 27 (55), 23 (89), 23 (41), 17 (42) |
| rebuild of the tests after `touch` of `teapot/tests/cli/main.rs` | 3.8 (load 38), 2.9 (42) | 1.8 (38), 2.0 (42) |
| size of the target directory after clippy and the test build | 38 GB | 12 GB |
| test phase, `cargo test --workspace` (all built) | 240 (load 21) | 239 (load 39) |
| test phase, nextest + doctests, before the test fixes | | 33.5 + 5.7 (load 34 to 51; four runs: 33.5, 33.6, 33.4, 33.4) |
| test phase, nextest + doctests, after the test fixes | | 23.5 + 5.7 (load 9 to 21) |

So: the test phase is 240 s before and 29 s after (8 times faster); a rebuild
after a change in teapot-core is about half; a cold build of a new workspace
is about 45 s shorter; a workspace's target directory is a third of its size.
The `touch` of a CLI test file is a small rebuild either way (incremental
compilation finds nothing changed); an edit costs more, and was not measured.

The debug info setting does not change how long the tests run (240 s and 239 s).

## Tests changed (none asserts less)

| Test | Before | After | What it waited for, and the change |
|---|---|---|---|
| `teapot::cli leakage_m4::sessions_capture_send_replay_and_a_paused_session_with_cookies_leak_no_marker` | 32.9 s | 2.7 s | `audited("sessions.show", 3)` waits until 3 rows of the command exist or the 30 s guard passes. Only two are ever written (the refused values read and the one with `--yes`; a plain `sessions show` writes none), so it ran into the guard every time. Now it waits for 2: the same rows, the same assertion after it. |
| `teapot::cli snapshots::help_examples_run_offline` | 24.4 s | 3.3 s | About 100 help examples, each in a fresh lab of its own, one after another. Now 8 threads take the examples from a shared counter; each still gets a fresh lab, the same fixtures, the same exit-code check; the mismatches are sorted before they are printed. |
| `teapot-api socket::tests::discovery_tells_not_running_from_busy_and_unreachable` | 10.9 s | 1.7 s | The "accepts but never answers" case waited for the 10 s hello timeout of `fast()`. That case now uses a 1 s hello timeout (the listener never answers, so it is "busy" either way); the other cases keep `fast()`. |

Times are from a full nextest run, so the "before" includes the machine being
busy with every other test.

## Tests over 2 s

Before (nextest, the default profile, load 51): 103 tests over 2 s, 504 s in
all. After: 104 over 2 s, 456 s in all (the count is the same because these
times depend on how busy the machine is during the run; the three above left
the list). The slowest now, each with what it waits for:

| Test | Time | Waits for |
|---|---|---|
| `teapot-core crawl::shell::tests::deep_nesting_never_overflows_the_stack` | 12.0 s | CPU: 256 proptest cases of up to 20,000 nested tags through html5ever, a dependency at opt-level 0. |
| `teapot::cli snapshots::real_output_validates_against_the_published_schema` | 11.0 s | many CLI processes, in sequence |
| `teapot::cli leakage::every_marker_stays_in_the_project` | 11.0 s | many CLI processes, in sequence |
| `teapot-store query::tests::random_filters_over_random_flows_equal_the_evaluator` | 10.9 s | CPU: a property test (SQLite and the evaluator) |
| `teapot::cli help_engine::a_word_that_is_no_built_in_is_never_called_unknown_because_the_engine_was_slow` | 10.6 s | the product's 5 s hello timeout (`teapot-api/src/socket/server.rs`), twice, against a silent fake engine. This real-time bound is the point of the test, and the timeout is product code: kept. |
| `teapot-store::durability crash::a_sigkill_at_any_moment_of_capture_loses_nothing_committed` | 9.3 s | child processes killed at many points |
| `teapot-store query::tests::shape::shape_queries_answer_as_before` | 9.1 s | CPU: a property test |
| `teapot-lab pki::tests::the_digest_is_the_same_in_three_processes` | 8.9 s | three child processes |
| `teapot-lua check::budget::tests::stop_joins_with_a_job_that_catches_the_stop` | 8.4 s | to be looked at (delivery 2) |
| `teapot::cli help_engine::built_in_help_never_depends_on_the_engine` | 7.5 s | the same 5 s product timeout, against the silent fake: kept |

With nextest the run is bounded by the slowest test plus the queue: about 456 s
of tests over 2 s and the rest on 64 cores. Delivery 2 looks at the rest.

## nextest: why it is in, and what it changes

The bone's conditions:

- Faster: 240 s to 33.5 s on the same build before any test fix (the lab
  binary's lock contention disappears, and the binaries run side by side).
- Green three times in a row: four full runs green (4,444 tests passed, 71
  skipped each time), plus the run after the fixes. `cargo test` runs the same
  4,444 tests and the same 71 ignored ones, plus 16 doctests (8 ignored), which
  `just check` now runs with `cargo test --doc`.
- Tests that relied on sharing a process: none needs it. The process-wide
  locks are there to stop tests of one process from seeing each other's state:
  `testbed_spa::turn()` in the lab (the testbed's state), `ORDERS` in
  `tests/cli/macros_run.rs` (the testbed's counters, `state::counter`), the
  `TESTBED` mutexes of `tests/cli/crawl_mode.rs` and `crawl_browser.rs`, and
  `test_support::serial()` in teapot-testbed. Under nextest each test is its
  own process, so each lock is taken by one test only and each test sees a
  fresh state: the races they guard against cannot happen. They stay, so
  `cargo test` is still correct. No test group is needed.
- Fixtures built once per process: the CLI tests' only ones are small
  (`OnceLock` of a temp home in `exit_codes.rs`, a cached message in
  `enforce.rs`); each engine and testbed is already per test. The CLI binary
  under nextest takes as long as its slowest test.
- Snapshots (insta): one test per process changes nothing; `INSTA_UPDATE=always`
  works with nextest and with `cargo test` alike.

`cargo test --workspace --locked` still works and passes; it is just slower.

## Tried and rejected

- Nothing rejected yet in delivery 1. To try in delivery 2: opt-level 1 or 2
  for the dependencies that dominate CPU-bound tests (html5ever, SQLite), mold
  as the linker, `split-debuginfo`.
