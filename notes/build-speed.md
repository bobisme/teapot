# Build and test speed (bn-qky8, bn-31ks)

The owner, 2026-11-21: "if there's anything that's causing iteration to slow
(slow test, slow compilation, extraneous verification) then please fix it".
This note has every number measured for bn-qky8 and bn-31ks, before and after,
with the machine load (1-minute load average) at the time. The machine: 64
cores, 125 GB RAM, shared with other workers' builds. Toolchain 1.100.0.

- bn-qky8: the dev profile, cargo-nextest in `just check`, and the three tests
  that set the critical path (the sections up to "Tried and rejected").
- bn-31ks: CI (two jobs, bones-only pushes skip the build, 8 test threads, a
  soak with fresh seeds on main), the cold start of a new workspace (a copied
  target seed; sccache does not help), the build options tried and rejected,
  and one more slow test (sections from "CI" on).
- bn-1sxt: optimised dependencies and the 4-way test split ("CI test time").
- bn-1r7e: the CI cache key, the test binaries built once into a nextest
  archive and run from it ("Test archive", the last section).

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
| `teapot-lab pki::tests::the_digest_is_the_same_in_three_processes` (bn-31ks) | 8.9 s | 1.9 s | Three child processes, one after another, then the parent's own run. Now the three children start together and the parent runs while they do; the same three digests and the parent's are compared. |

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
| `teapot-lab pki::tests::the_digest_is_the_same_in_three_processes` | 8.9 s | three child processes, one after another. bn-31ks: now 1.9 s (below). |
| `teapot-lua check::budget::tests::stop_joins_with_a_job_that_catches_the_stop` | 8.4 s | 8 chunks one after another, each about 1 s of a Lua VM caught in a swallowed stop (CPU). Kept: running them side by side would put 8 spinning VMs against `STOP_WITHIN` (1 s, product code), which on the 4-core CI runner could turn `Joined` into a timeout. |
| `teapot::cli help_engine::built_in_help_never_depends_on_the_engine` | 7.5 s | the same 5 s product timeout, against the silent fake: kept |

With nextest the run is bounded by the slowest test plus the queue: about 456 s
of tests over 2 s and the rest on 64 cores.

bn-31ks looked at the rest of the list, each test run alone under strace (the
time between process starts and between socket calls):

- `leakage::every_marker_stays_in_the_project` (10.7 s alone): 10 s of it is one
  wait. The role sends a CONNECT and a ClientHello only (to plant the SNI) and
  reads to the end; the proxy closes the half-done handshake at its own 10 s
  timeout (product code). That path, and what it logs, is part of what the test
  scans for markers, so it is kept.
- `snapshots::real_output_validates_against_the_published_schema` (8.7 s
  alone): about 100 CLI processes, no wait over 0.14 s; each case uses the
  state the one before left, so it cannot be split without changing it. Kept.
- `crawl::the_crawl_of_the_testbed_finds_every_http_endpoint_and_never_logs_out`
  (6.7 s alone; no wait over 2 s): the 25 s seen in a narrow `cargo test` run
  is the other crawl tests of the same process holding the testbed's lock.
  Under nextest it is 7 s. Kept.
- `teapot-store::durability crash::a_sigkill_at_any_moment_of_capture_loses_nothing_committed`
  (9.3 s): 16 seeds, each a child process killed at a different point. The
  seeds could run side by side; not done (it is not on the critical path).
- The CPU-bound ones (`deep_nesting_never_overflows_the_stack`,
  `random_filters_over_random_flows_equal_the_evaluator`,
  `shape_queries_answer_as_before`): opt-level 2 for html5ever, markup5ever,
  tendril, SQLite and the Lua VM did not make them faster (see "Build options"),
  so the time is in our own crates at opt-level 0. Case counts kept:
  `random_filters…` draws its 600 cases from a fixed seed, so fewer cases would
  test strictly less.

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

bn-qky8 rejected nothing; bn-31ks's trials are under "Build options" and
"Workspace cold start" below.

## CI

Where the time went (`gh run view <id> --log`), the `just check` job:

| Step | 44985674183 (`cargo test`, last green before nextest) | 44989524007 (first nextest run) |
|---|---|---|
| cache restore (Swatinem/rust-cache, a hit) | 54 s | 28 s |
| fmt | 7 s | 5 s |
| clippy | 81 s | 110 s |
| test build | 262 s | 335 s |
| tests | 854 s (lab 225 s, cli 326 s, store unit 84 s, ...) | 1228 s |
| doctests | (in the tests) | 13 s |
| the job | 21 min | 29 min |

On the 4-core runner nextest was slower than `cargo test`: it runs 4 tests at a
time over the whole workspace, one process each, and the tests mostly wait (on
child processes, sockets, timeouts), so the run took about the sum of the
tests' times divided by 4. The two red runs before it saved no cache (the
cache action's post step is skipped when the job fails).

The workflow now (bn-31ks; `.github/workflows/ci.yml`, `scripts/ci-changes.sh`,
the `ci` profile of `.config/nextest.toml`):

- `changes` says whether to build. `code=false` only for the first attempt of
  a push whose every file that differs from this branch's last green push
  commit is under `.bones/`; anything else, including any error, says `true`.
  The diff spans every commit since the last green run, so a push with a code
  commit and a bones commit runs everything, and so does a bones push after a
  red or cancelled code push (a run that is not green is never the base). A
  green run that skipped is a sound base: its code is the green run's code.
  A paths filter was not used: it sees only the pushed commits, so a bones push
  after a red code push would show green over code no run had passed.
- `fmt, clippy, deny` (`just lint`, `just deny`) and `tests` (`just test`:
  nextest and the doctests) run side by side, each with its own cache, saved
  after a failure too (`cache-on-failure`). `fuzz targets` is unchanged.
- `tests` uses the nextest profile `ci`: 8 test threads on the 4 cores, and a
  JUnit file with every test's time, uploaded as the `junit` artifact even when
  the job fails.
- `soak (fresh seeds)`, on pushes to main only: `just soak` (below), beside
  the other jobs.
- `CI ok` is the one check to require: green when `changes` passed and every
  job passed (code) or every job skipped (bones only); the soak may only pass
  or be skipped.
- One run at a time per branch. On main the running run finishes and only the
  newest waiting one is kept, so a burst of pushes cannot starve a run; on
  other branches a newer push cancels the older run.

Expected (the lead confirms after the push): a bones-only push about 30 s
(`changes` and `CI ok`) instead of 29 minutes; a code push about 17 minutes,
bounded by `tests` (about 1 min of setup, 5.5 min of build, the tests on 8
threads: estimated 600 to 700 s, not yet measured); lint about 3 minutes and
the soak about 15 minutes beside it. Next step if the tests still dominate:
split them over two jobs with `cargo nextest run --partition`.

`points::tests::the_cap_is_never_exceeded` (teapot-core) failed one run in
three on main and passed the checks that let it in. Its config is
`with_cases(128)`, which ignores `PROPTEST_CASES`, so more cases would not have
found it; fresh seeds do. `just soak` runs the unit tests (every `src/` test of
every crate) and teapot-core's two property binaries (`codec_props`,
`discover`) 5 times with `cargo nextest run --stress-count 5`: 15 s a run here
(3 runs: 44 s, load 17 to 32). Five runs catch a one-in-three failure with
probability 1 - (2/3)^5 = 87 % on each push to main.

## Workspace cold start

A new maw workspace has an empty `target/`. Measured in one build slot, a second
checkout of the same commit (`git archive` into another directory) standing in
for a new workspace. Clippy is `cargo clippy --workspace --all-targets`, test
is `cargo nextest run --workspace --no-run`.

| Start | clippy | test build | Total | Load |
|---|---|---|---|---|
| empty target, no wrapper | 113 | 199 | 312 | 75, 61 |
| sccache, empty cache | 119 | 197 | 316 | 51, 26 |
| sccache, warm cache, the other checkout | 124 | 227 | 351 | 45, 47 |
| sccache with `SCCACHE_BASEDIRS` set to both checkouts: fill / warm | 104 / 113 | 183 / 198 | 287 / 311 | 15 to 32 |
| a copy of a built target (12 GB, `cp -a`: 17 s at load 54), checkout files newer than the copy | 47 | 87 | 134 + 17 | 40, 17 |

sccache: with a warm cache the second checkout got 0 Rust cache hits of 610
(the 93 C and assembler compiles of SQLite, Lua and zstd all hit), with or
without base directories, and 185 calls are not cacheable at all (proc-macro
and other crate types, incremental builds of our crates). It saves nothing
here. Rejected.

The seed: cargo reused every dependency from the copy and rebuilt only our
nine crates and `hallpass` (the path dependency under `vendor/`). The seed is
safe because every file of a new checkout is newer than the copy's
fingerprints, so cargo rebuilds all workspace crates; a dependency that changed
since the seed was built is rebuilt because its version is part of its
fingerprint. The seed's paths do not matter (it was built at another path).
Size: 12 GB (6 GB of it incremental state for our crates, 4 GB our crates'
outputs, 2 GB the dependencies); a dependencies-only seed would be 2 GB but
would lose the incremental reuse of the 134 s line above.

Lines for the lead's scripts (outside the repo; paths on /home, never /tmp):

```sh
# Seed refresh (after a merge that touches Cargo.lock, Cargo.toml,
# rust-toolchain.toml or vendor/, and once a day). SEED_SRC is a clone of main
# that nothing else builds in; the build is a full `just check` build.
SEED_ROOT=/home/bob/.cache/teapot-seed
SEED_SRC=$SEED_ROOT/src
new=$SEED_ROOT/target.$(date +%Y%m%d%H%M%S)
git -C "$SEED_SRC" pull --ff-only -q
[ -d "$SEED_ROOT/current" ] && cp -a "$(readlink -f "$SEED_ROOT/current")" "$new"
cd "$SEED_SRC" && CARGO_TARGET_DIR=$new .../m2/lock.sh sh -c \
  'cargo clippy --workspace --all-targets --locked && cargo nextest run --workspace --locked --no-run' \
  && ln -sfn "$new" "$SEED_ROOT/current.tmp" && mv -T "$SEED_ROOT/current.tmp" "$SEED_ROOT/current"
# then remove target.* directories other than the one `current` points to

# start.sh, after the workspace $WS is created and before the worker starts:
seed=$(readlink -f /home/bob/.cache/teapot-seed/current) \
  && [ -d "$seed" ] && [ ! -e "$WS/target" ] && cp -a "$seed" "$WS/target"
```

Copy from the resolved path (`readlink -f`) so a refresh that switches
`current` mid-copy cannot mix two seeds. Never build into the seed from a
workspace. A stale seed is still correct, only less of it is reused. Disk: one
12 GB seed plus 12 GB per workspace (what each workspace's own build makes
anyway).

## Build options

Tried in one build slot, each in its own target directory, alternating. B is
the profile in Cargo.toml; O adds opt-level 2 for `libsqlite3-sys`,
`mlua-sys`, `html5ever`, `markup5ever` and `tendril`; M links with mold
(`-C link-arg=-fuse-ld=mold`); S adds `split-debuginfo = "unpacked"`.
Seconds (load at the end of the step).

| Measurement | B | O | M | S |
|---|---|---|---|---|
| cold test build (`nextest --no-run`) | 183 (22) | 206 (34) | 207 (53) | 185 (35) |
| rebuild after `touch` of teapot-core, two runs | 30, 45 (53, 85) | 38, 34 | 31, 24 | 35, 25 |
| target size (test build only) | 9.7 GB | 9.8 GB | 11 GB | 9.3 GB |
| `deep_nesting_never_overflows_the_stack`, two runs | 10.2, 14.0 | 10.1, 8.0 | | |
| `random_filters_over_random_flows_equal_the_evaluator` | 11.3, 14.8 | 11.2, 9.3 | | |
| full nextest run | 28.0, 31.6 | 32.6, 25.0 | | |

All three rejected. O makes the cold build 12 % longer and the tests no faster
beyond the noise: the CPU time of those tests is in our own crates. M: this
toolchain already links with rust-lld (`readelf -p .comment` on a test binary
says LLD), so mold has nothing to win. S: within the noise.

## CI test time (bn-1sxt)

Run 45064386889 (the hosted runner, 4 vCPU): build 5 min 59 s, tests 1264.8 s
for 5062 tests, 27 min the job. Per binary, the sum of the tests' own times
over 8 threads (JUnit): `teapot::cli` 4446 s, `teapot-engine::lab` 2641 s,
`teapot-store` 929 s, `teapot-core` 823 s, `teapot-tui::sim` 254 s,
`teapot-engine` 229 s; 10,035 s in all, which over 8 threads on 4 cores is the
whole run: the run was CPU-bound, not waiting. The same tests pinned to 4
cores on the workstation (`taskset -c 0-3`, `--profile ci`) take 256 s
(748 s user, 97 s system): a core of the runner is about 5 times slower than
one here, so only ratios carry over. Local numbers below are that pinned run,
5299 tests (main had grown), machine load 20 to 50 on 64 cores.

What the numbers said:

- Starting the `teapot` binary is not the cost: `--version` 20 ms, `help` 25
  ms, `schema` 50 ms (debug build, 150 MB). The snapshot tests are slow
  because of what runs in them (schemas, snapshots, the registry in unoptimised
  code), not because of 100 process starts.
- Dependencies at opt-level 0 were the largest share. With
  `[profile.dev.package."*"] opt-level = 2` the pinned run goes from 256 s
  (845 s CPU) to 166 s (505 s CPU), tests of the hot list 1.2 to 2.3 times
  faster (`deep_nesting_never_overflows_the_stack` 13.1 to 6.5 s,
  `random_filters_over_random_flows_equal_the_evaluator` 10.3 to 6.3 s).
  bn-31ks tried five crates at opt-level 2 and saw no gain in wall time under
  a loaded machine; the CPU time (user) shows it, and `*` is more than those
  five (regex, serde_json, schemars, rusqlite's SQLite, the Lua VM, tendril).
- `teapot-core` and `teapot-store` at opt-level 1 (their own code is the hot
  loop of the property tests): 166 s to 130 s (382 s CPU).
- Also `teapot-api` and `teapot`: 117 s (347 s CPU). Not taken: 10 % more for
  two crates that every CLI edit rebuilds.
- opt-level 1 for every crate: 126 s, but two lab tests then fail every time
  (`lua_http::a_send_the_scope_or_the_pass_refuses_leaves_an_audit_row_without_path_query_or_body`:
  the trace buffer holds 4096 events and the scenario pushes 4224;
  `lua_load::a_thousand_flows_during_twenty_reloads_see_the_old_or_the_new_hooks`
  sees `new-a;new-b;` where it expects `old-a;old-b;`). Their outcome depends
  on how fast the engine code runs: that is a finding about those tests or
  that code, and nobody changed an assertion to hide it. Rejected, and the
  cold build doubles (CPU 2564 s against 1249 s).

Chosen (`Cargo.toml`): `"*"` at 2, `teapot-core` and `teapot-store` at 1.
Debug assertions and overflow checks are unchanged. Hosted build: the 4-core
rebuild of the workspace crates alone is 121 s before and 134 s after (CPU 298
to 425 s); the dependencies are in the cache.

The tests also run as four jobs side by side (`just test-slice N/4`, nextest
`--partition hash:N/4`; the doctests in slice 1): 1336, 1256, 1281 and 1426
tests, 5299 together (the same as one run). Pinned to 4 cores one after
another: 38, 48, 29 and 26 s (the whole in one run: 130 s).

The workstation loop (default profile, incremental on, load 40 to 100, so
noisy; seconds):

| Step | before | after |
|---|---|---|
| cold build of the tests | 208 (CPU 616 + 97) | 253 (CPU 1643 + 117) |
| no-op rebuild | 0.4 | 0.4 |
| one line in `teapot-engine` | 38, 29 | 17, 11 |
| one line in `teapot-core` | 34, 52 | 37, 43 |

A cold target costs about 45 s more (the dependencies are built once at
opt-level 2); a rebuild after an edit is no slower (the smaller dependency
code links faster). `maw` workspaces seeded from a built target pay the cold
cost only when the seed is rebuilt.

## Test archive (bn-1r7e)

Run 45096793160 (main 8e89b6d6) ended cancelled: `tests 1/4` and `tests 4/4`
hit their 30-minute limit. Per slice (4 vCPU runner):

| Slice | build | tests | job |
|---|---|---|---|
| 1/4 | 26 min 15 s | 187 s, 1424 tests | cancelled in the doctests |
| 2/4 | 23 min 00 s | 160 s, 1348 tests | 26 min |
| 3/4 | 22 min 26 s | 132 s, 1379 tests | 25 min |
| 4/4 | 27 min 09 s | 143 s, 1518 tests | cancelled in the tests |

The soak built for 22 min 04 s and ran 415 s; clippy in `lint` took 9 min 34 s.

Why 23 minutes: every one of these jobs compiled all 352 crates, every
dependency included, although rust-cache restored 452 MB with `full match:
true`. rust-cache's key hashes `Cargo.lock` and the members' `Cargo.toml`
files, not the root `Cargo.toml` (a virtual manifest), where the profiles are.
The `test` cache was saved at 2026-11-22 06:55Z; bn-1sxt (dd66f47e, 23:42Z)
then set `[profile.dev.package."*"] opt-level = 2` there. The key did not
change, so every run since restored opt-level 0 dependencies that cargo cannot
use, rebuilt them all at opt-level 2 (`asupersync` alone is a 119 s serial
unit on the workstation), and never saved: the key had matched, so rust-cache
skips the save. The same for `lint` (cache from 06:29Z) and `soak` (19:55Z).
Fix: `key: ${{ hashFiles('Cargo.toml') }}` on every rust-cache of the
workspace (`lint`, `build`). The first run after this change is cold.

The workflow now (`.github/workflows/ci.yml`):

- `build tests`: `just test-archive tests.tar.zst` (`cargo nextest archive
  --workspace --locked`), upload as the `tests-archive` artifact (1 day,
  compression level 0: it is zstd already), then `just doctests`, which only
  runs rustdoc on top of the libraries just built (11 s on the runner).
- `tests 1/2`, `tests 2/2`: check out, install just and cargo-nextest (no Rust
  toolchain), download the archive, `just test-slice N/2 tests.tar.zst`.
- `soak (fresh seeds)`, main only: the same, `just soak 5 tests.tar.zst`. It
  no longer builds.
- `CI ok` needs `build` too, and now wants the soak to pass on a push to main
  with code (before, a skipped soak was accepted there).

Timeouts, from the runner's numbers above (the arithmetic is in ci.yml):
`build tests` 45 min (cold 27.2 + 3 = 30 min; warm about 9), slices 20 min
(the worst half 347 s + 1.5 min setup = 7.5 min, plus a 5-minute hang kill =
12.5), soak 25 min (7 + 1.5 = 8.5). Two slices, not one or four: one job would
run 622 s of tests, four would add two more setups to save 3 minutes.

### Running from an archive

`just _from-archive` (behind `test-slice` and `soak` with an archive) runs
`cargo-nextest nextest run --archive-file … --workspace-remap $PWD
--extract-to $PWD --extract-overwrite`. Three things it needs, all found by a
run in a fresh clone:

- The same absolute path as the build. The binaries hold compile-time paths:
  `env!("CARGO_BIN_EXE_teapot")` (about 80 uses in `crates/teapot/tests/cli/`),
  `env!("CARGO_MANIFEST_DIR")` (about 25: tui sim, the core corpus, store
  goldens, `m3_exit.rs` reading notes/plan.md, the browser-tests guard reading
  the justfile and scripts) and `env!("CARGO_TARGET_TMPDIR")`. From a clone at
  another path, with the build tree gone, about 650 tests fail. Extracting to
  `$PWD` puts the binaries at `./target/debug`, where they were built; GitHub
  checks out every job of a run to the same `$GITHUB_WORKSPACE`; the recipe
  reads `workspace_root` from the archive's `target/nextest/cargo-metadata.json`
  and refuses to run elsewhere. Changing those tests to runtime lookups would
  lift this; not done (the snapshot files are other workers' and nothing needs
  it).
- `target/tmp` (`CARGO_TARGET_TMPDIR`) is not in the archive; the recipe makes
  it. Without it the tests that make a temporary directory there (cli
  `crawl_mode`, `crawl_browser` and others) fail at `tempdir_in`.
- `INSTA_WORKSPACE_ROOT`: insta otherwise runs `cargo metadata` to find the
  workspace, and with no cargo every snapshot reads as new.

The self-spawning tests (`obs.rs`, the store durability tests, `enforce*`,
`kill`, `leakage`) re-run `std::env::current_exe()`, which is the extracted
binary: they pass from the archive.

### Measured on the workstation

CI's environment (`CARGO_INCREMENTAL=0`, debug 0), main 1c314da4, load 20 to 45.

| Step | seconds |
|---|---|
| cold archive build, 64 cores (`--timings`) | 182 (CPU 1363 + 49) |
| our crates only (dependencies built), pinned to 4 cores | 117 (CPU 408 + 10) |
| archive | 511 MB, 48 binaries, 158 files, written in 1 s |
| doctests after that build, 4 cores | 5 (16 doctests) |
| extract | 2 |
| `hash:1/2` from the archive, fresh clone, 4 cores, `ci` profile | 77 (2811 tests) |
| `hash:2/2` the same | 69 (2883 tests) |
| `just soak 2` from the archive | 31 |

In the fresh clone there was no `target/` before the extract, and `cargo`,
`rustc` and `rustdoc` were shims first on `PATH` that log and fail: none was
called. `cargo nextest list` from the archive: the two slices share no test
and together are the 5694 tests of the unpartitioned list (76 more are
`#[ignore]`d, in neither).

Where our crates' build goes (cold, `--timings`): 216 unit-seconds; the 36
integration-test binaries 88 s, `teapot-engine`'s `lab` 51.8 s of it, and
from 149 s to 181 s `lab` is the only unit compiling. Splitting it is bn-9ipr.
The other 35 are under 10 s each (most under 2 s), so merging them saves
seconds.

### Only CI can show

The warm build time with the fixed key (expected about 6 min, as run
45064386889 before the profile change), the archive upload and download times,
the slice and soak times on the runner, and that `$GITHUB_WORKSPACE` is the
same in every job. The lead reads them from the first run on main after the
push and adds them here.
