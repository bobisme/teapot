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
  archive and run from it ("Test archive").
- bn-2024: the workspace seed, the check stamp, lint and test side by side in
  `just check`, the lead's scripts in the repository ("Tooling", the last
  section).
- bn-3tjt: E0275 on an incremental rebuild, and where the `Send` proof is
  cut ("E0275 on an incremental rebuild").
- bn-2jvvh: `just check-all`, the impersonate feature's checks beside
  `check`, the feature's tests limited to the packages it reaches, the
  feature's builds in the seed; cargo-hakari measured and rejected
  ("check-all", the last section).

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

## Test processes end with their test (bn-1zne)

A test that starts the real `teapot` binary can leave a process behind: a
`proxy start --detach` engine (or one a command such as `scan` starts for
itself) is in a process group of its own and outlives the test. The tests'
`Drop` guards run `proxy stop`, but a nextest timeout, a `SIGKILL` or a panic
past the guard skips them, and the engine keeps its ports and CPU.

So every test names itself the owner of what it starts:

- `.config/nextest.toml` has a setup script
  (`scripts/nextest-test-owner.sh`) that sets `TEAPOT_TEST_OWNER=pgid` for
  every test. Nextest runs each test as the leader of its own process group,
  so `pgid` names the test. It does so only when `pidfd_open` works: it
  calls it (syscall 434, through `perl`) in the same environment and seccomp
  filter as the tests. Anywhere it fails (an old kernel, a filter, no perl,
  not Linux) it prints one warning with the reason ("pidfd_open unavailable
  (...): test processes are not tied to their test; leaked engines
  possible") and sets nothing, so the tests run as before bn-1zne. The tests
  that set an owner themselves (`owner_watch.rs`, `tui_quit.rs`, the interop
  lab) skip that part there; the proof tests say "skipped".
- A debug `teapot` with that variable watches the owner (a pidfd) from
  `main`. When the owner ends, the process sends itself `SIGTERM` (an engine
  shuts down as usual) and exits 10 s later if it still runs.
  The pidfd is the only check of the owner, and the watch fails closed:
  with the variable set, `teapot` refuses to run (exit 1, before any work)
  when the owner cannot be resolved (a malformed value, or `pgid` where the
  process group cannot be read) or no pidfd can be opened (Linux before 5.3,
  no descriptors left, a seccomp filter, not Linux). The setup script's
  probe keeps the variable away from every such place. A detached engine
  that refuses exits
  before it answers, and `proxy start --detach` fails with its startup log.
  `TEAPOT_TEST_OWNER_FAULT` forces the refusals in `tests/cli/owner_watch.rs`.
  The interop labs in a pid namespace remove the variable (`unshare
  --kill-child` ends them); the playpen lab, which has none, names the test
  by its pid.
- Where `teapot` starts a child in a new process group (`proxy start
  --detach`, the TUI's engine, `demo --detach`), the child gets the owner as
  a process id. The playpen launcher does not pass it into the sandbox.
- A test whose `teapot` runs in another process group names its own pid:
  `tests/cli/tui_quit.rs` (the TUI runs under `script`, on its own terminal).

Release builds ignore the variable, and with it unset nothing changes.
`cargo test` does not set it: there the guards are all there is.
`tests/cli/owner_watch.rs` kills a test-like parent with `SIGKILL` and checks
that its engine is gone within 15 s (in practice well under a second).

Test binaries that run themselves again as a child (a "role") are a separate
case (bn-3dwx, bn-2sce): `crates/teapot-test-support`, a dev-only crate. The
launcher starts the role with `role_command` or `command` (or puts `binding`
in a script), which sets `TEAPOT_ROLE_PARENT=<launcher pid>:<role>`; the role
calls `exit_with_parent()` before any work. The role opens a pidfd on the
launcher, checks that it is an ancestor, and exits the moment the launcher
ends, even with `script(1)`, `timeout` or a shell in between. A bound role
that cannot watch its launcher exits 1 before it runs. Inside a pid namespace
(playpen, the Chromium labs) the launcher's pid means nothing: those roles
are not bound, and the namespace ends them.

## Tried and rejected

bn-qky8 rejected nothing; bn-31ks's trials are under "Build options" and
"Workspace cold start" below. bn-2jvvh rejected cargo-hakari (a
workspace-hack crate) and running only the feature build; both are under
"check-all", the last section.

## CI

Every `uses:` in `ci.yml` and `browser-tests.yml` is pinned to a 40-hex commit SHA with its tag in a
trailing comment (bn-3lki). "Bumping a pin" in `notes/browser-tests.md` has the two `gh api`
commands and the `dtolnay/rust-toolchain` case.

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

bn-2024 built this as `just seed-refresh` / `just seed-into` (section
"Tooling" below) and changed two things this section assumed: the seed holds
the dependencies only (the incremental state bought nothing, measured), and
our crates' build state is never copied, because the safety argument in the
next paragraph does not hold for a checkout whose files are older than the
seed.

The seed: cargo reused every dependency from the copy and rebuilt only our
nine crates and `hallpass` (the path dependency under `vendor/`). The seed is
safe because every file of a new checkout is newer than the copy's
fingerprints, so cargo rebuilds all workspace crates (bn-2024: only while that
holds; see "The seed is not safe as first designed"); a dependency that changed
since the seed was built is rebuilt because its version is part of its
fingerprint. The seed's paths do not matter (it was built at another path).
Size: 12 GB (6 GB of it incremental state for our crates, 4 GB our crates'
outputs, 2 GB the dependencies); a dependencies-only seed would be 2 GB but
would lose the incremental reuse of the 134 s line above.

The shell lines first written here for the lead's scripts are replaced by
`just seed-refresh` and `just seed-into` (bn-2024, "Tooling" below). They
copied a full target, which is not safe for a checkout older than the seed.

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

Measured on main under this workflow (the lead, 2026-11-23); job times, wall:

| Run | build tests | tests 1/2 | tests 2/2 | soak | lint | fuzz |
|---|---|---|---|---|---|---|
| 45106117873 (cold: the new key) | 28 min 48 s | 5 min 12 s | 5 min 37 s | 8 min 18 s | 10 min 05 s | |
| 45109037893 (warm) | 8 min 41 s | 5 min 45 s | 5 min 06 s | 8 min 32 s | 2 min 17 s | |
| 45110244426 (warm) | 10 min 11 s | 5 min 43 s | 5 min 19 s | 6 min 54 s | 2 min 24 s | |
| 45114084607 (warm, first green, fefe28a8) | 10 min 27 s | 6 min 55 s | 5 min 31 s | 8 min 24 s | 2 min 50 s | 4 min 11 s |

Warm, a push gets its answer in about 15 to 17 minutes (build, then the
slower slice), against 26 to 30 minutes, and timing out, before. The warm
build is 9 to 10.5 minutes, not the 6 expected. The slices run from the archive
at the same path, so `$GITHUB_WORKSPACE` is the same in every job. bn-1r7e is
closed.

### Engine lab test binaries (bn-9ipr)

#### Historical measurements on `b68aadc7`

Measured on the 64-CPU workstation with Rust 1.100.0 and nextest 0.9.140.
The baseline was `b68aadc7`. Each archive measurement used one
`cargo nextest archive --workspace --locked --offline --timings` run with
CI's `CARGO_INCREMENTAL=0`, `CARGO_PROFILE_DEV_DEBUG=0`, and
`CARGO_PROFILE_TEST_DEBUG=0`. The cold builds used separate empty targets.
The dependency-warm builds used CPUs 0–3 and retained dependency artifacts
after clearing the workspace packages from each cold target. The split's
cold artifacts were moved aside according to Cargo's clean plan.

| Archive measurement | Monolith | Two targets |
|---|---:|---:|
| Cold wall time | 256.04 s | 207.60 s |
| Dependency-warm wall time, four CPUs | 184.74 s | 172.98 s |
| Longest lab rustc unit, cold | 91.49 s | 57.38 s |
| Final lab rustc unit running alone, cold | 70.67 s | 8.44 s |
| Final lab rustc unit running alone, dependency-warm | 71.30 s | 31.19 s |
| Compressed cold archive | 528.54 MiB | 555.26 MiB |

The two cold lab compilation units took 48.94 s for `lab_scripts` and
57.38 s for `lab_transport`. Wall times are individual samples from
a shared workstation.

The suites remain in `crates/teapot-engine/tests/lab/`. The split keeps shared
fixtures in the same target, including all four clearance modules and
`session_stage`. For the ordinary lab suites, use
`cargo nextest run --workspace --locked -E 'package(teapot-engine) & binary(/^lab($|_)/)'`.

The nextest JSON inventories matched by qualified test name and ignore flag.
The split contains all 6,095 workspace cases, including 1,066 lab cases (631
in `lab_scripts` and 435 in `lab_transport`). The exact membership of the
two CI hash slices is preserved, with 514 and 531 ordinary lab cases. The
milestone exit selector still picks nine lab cases, and the ignored browser
selector still picks four. The eight nested pass-lease cases are all present.

Three suites with repeated seeded captures reuse the migrated empty SQLite
schema within each test process. Each scenario gets a fresh on-disk database
and a distinct project ID through the real project acquisition path. Each
uses the production capture writer and reads its own flows back from disk.
The earlier four-target layout slowed the 32-thread disk samples
(47.110 to 47.686 s, 53.124 to 62.191 s, and 37.219 to 40.497 s).
The eight-thread trials on the workspace drive varied across layouts as
store-heavy suites shifted and other builds shared the disk. In the final
layout, those pairs were 42.366 to 55.862 s on shard 1 and 56.696 to 68.755 s
on shard 2.

The final disk comparison used the lab portion of each actual nextest `ci`
hash shard, with eight test threads pinned to CPUs 0–3, in both run orders.
Both layouts used the same private `TMPDIR` on the other ext4 NVMe, separate
from workspace builds. Every run started with host load at most 35 and that
drive at most 10% busy in two consecutive two-second windows.

| Shard | Run order | Monolith | Two targets |
|---|---|---:|---:|
| 1 | Monolith first | 67.337 s | 38.594 s |
| 2 | Split first | 57.439 s | 68.513 s |
| 1 | Split first | 59.614 s | 52.454 s |
| 2 | Monolith first | 84.534 s | 40.700 s |

All eight runs passed. The first pair overlapped the end of another workspace's
test run. The other three pairs total 201.587 s for the monolith and 161.667 s
for the split. Individual samples varied, including one slower shard-2 run.
The independent review kept the runtime requirement open because the pairs
disagreed under I/O pressure and covered only the lab portion of CI.

#### Replay on `9c7a78eb`

The split changes test entry points and adds a shared store fixture for
three modules. It keeps their module files in place and updates the
benchmarks that select a lab binary. The replay registers main's new demo
containment module in `lab_transport`.

Both trees had identical lockfiles. On a Ryzen Threadripper 9970X with Rust
1.100.0 and cargo-nextest 0.9.140, we exported each source tree separately
on the same ext4 NVMe. We ran the following command with 16 Cargo jobs
pinned to CPUs 16–31 for the cold pair, starting with empty targets and
building the monolith first.

```sh
CARGO_BUILD_JOBS=16 CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_DEBUG=0 \
  CARGO_PROFILE_TEST_DEBUG=0 /usr/bin/time -v taskset -c 16-31 \
  cargo nextest list --workspace --locked --offline --timings --message-format json
```

| Cold build and discovery | Monolith | Two targets |
|---|---:|---:|
| Wall time | 257.92 s | 195.17 s |
| User plus system CPU time | 1,474.95 s | 1,375.21 s |
| Longest lab compilation unit | 104.65 s | 41.43 s |
| Time after the last non-lab unit finished | 76.17 s | 20.55 s |
| Peak process RSS | 11,235,480 KiB | 11,202,908 KiB |
| Filesystem input blocks reported by GNU time | 6,251,400 | 3,158,600 |
| Filesystem output blocks reported by GNU time | 13,139,560 | 13,483,496 |
| Combined lab executable size | 379,517,720 B | 516,146,320 B |

The two lab units ran for 37.24 and 41.43 seconds and started within 0.22
seconds of each other. The result supports the shorter compile tail. Host
full I/O pressure averaged 20.7% across the monolith build and 29.7% across
the split build, so the 24.3% wall-time reduction is a single pair under
load. Discovery does not measure CI's archive compression and download.

For the dependency-warm pair, `cargo clean --workspace --locked --offline`
cleared each snapshot's workspace packages only. We reran the same list
command with four Cargo jobs pinned to CPUs 16–19, building the split first.
Both builds kept the dependency artifacts from their cold run.

| Dependency-warm build and discovery | Monolith | Two targets |
|---|---:|---:|
| Wall time | 155.60 s | 141.83 s |
| User plus system CPU time | 516.16 s | 513.12 s |
| Longest lab compilation unit | 89.11 s | 47.33 s |
| Time after the last non-lab unit finished | 40.21 s | 20.93 s |
| Filesystem input blocks reported by GNU time | 3,656,344 | 3,008,528 |
| Filesystem output blocks reported by GNU time | 8,523,008 | 8,866,904 |

Host full I/O pressure averaged 36.3% for the monolith and 43.3% for the
split in this pair. The split finished sooner in both build pairs and wrote
2.6% more blocks cold and 4.0% more with warm dependencies. The larger
binaries and additional writes are costs to check in CI packaging.

After mapping the two split binary names back to the single lab name, the
sorted test identities and ignore flags matched exactly across all 6,261
workspace cases, including all 1,113 lab cases. The two CI hash shards also
selected the same 3,061 and 3,108 workspace tests, including 535 and 557 lab
tests, respectively. The browser and milestone exit selectors matched all 15
and 12 selected cases, respectively. These checks listed tests without running
the browser or exit suites.

The disk runtime comparison used normal streaming, capture, clock, window,
and selected proxy and store-writer tests. Both layouts used the same private
temporary directory on the workspace NVMe, the stock eight-thread `ci`
profile, and CPUs 16–19. We kept `--partition hash:N/2`, ran each order on
each shard, and measured the nextest-reported runtime. The selection below
ran 25 cases in shard 1 and 36 in shard 2, all passing in both layouts.

```text
package(teapot-engine) & binary(/^lab($|_)/) & (
  test(/^(capture|clock|streaming|window)::/)
  | test(/^proxy_behaviour::(streamed_bodies_|an_event_stream_|an_until_close_|a_chunked_response_|a_streamed_upload_|a_buffered_request_|short_reads_|a_client_that_stops_reading_|an_origin_certificate_|whitespace_and_empty_values_)/)
  | test(/^m4_outcomes::(settled_start_row_|pending_writer_call_|a_job_row_precedes_|queued_job_rows_)/)
)
```

| Shard | Run order | Monolith | Two targets | Monolith output blocks | Two targets output blocks |
|---|---|---:|---:|---:|---:|
| 1 | Monolith first | 3.957 s | 2.029 s | 656,960 | 513,272 |
| 2 | Split first | 5.213 s | 3.525 s | 1,321,000 | 1,127,384 |
| 1 | Split first | 3.093 s | 1.924 s | 656,232 | 512,792 |
| 2 | Monolith first | 5.034 s | 3.368 s | 1,320,816 | 1,127,488 |

The selected tests were faster and wrote fewer filesystem blocks in both run
orders. Host full I/O pressure averaged 3–42% across these invocations.
This evidence covers 61 selected cases. The full disk-backed CI runtime
requirement and the unfiltered `just check` gate remain open.

#### Full CI runtime replay on the frozen `9c7a78eb` sources

The full runtime comparison used the same frozen monolith and split source
snapshots as the build replay above. Equal-length short source paths avoided
making path length itself an A/B variable. Each tree used its own short ext4
`TMPDIR`; both used the same seeded target, fixed CPUs 48--55, and the stock
eight-thread `ci` profile. The two actual CI hash shards were counterbalanced:
the monolith ran first for shard 1 and the split ran first for shard 2.

```sh
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=8 NEXTEST_TEST_THREADS=8 \
  CARGO_TARGET_DIR=<shared-seeded-target> TMPDIR=<short-ext4-directory> \
  taskset -c 48-55 cargo nextest run --workspace --locked --offline \
  --profile ci --partition hash:<1-or-2>/2
```

| Full `ci` selection | Monolith | Two targets | Change |
|---|---:|---:|---:|
| Shard 1 wall time | 182.28 s | 141.08 s | -22.6% |
| Shard 2 wall time | 145.92 s | 116.16 s | -20.4% |
| Aggregate wall time | 328.20 s | 257.24 s | -21.6% |
| Aggregate user + system CPU | 423.51 s | 383.98 s | -9.3% |
| Filesystem input blocks | 5,124,096 | 5,246,744 | +2.4% |
| Filesystem output blocks | 27,291,952 | 23,749,064 | -13.0% |
| Peak process RSS | 200,828 KiB | 199,556 KiB | -0.6% |

The sorted nextest inventories matched exactly: 6,261 identities with the
same ignore and default-filter status, comprising 6,169 runnable cases, 80
ignored cases, and 12 default-filter mismatches. The shards ran 3,061 and
3,108 cases in both layouts. They also produced the same failure identities:
five path-width snapshots and one fixed-port TUI case. Those are environment
artifacts in the frozen pre-`818e1514` source (that later main commit fixes the
snapshot-width dependence); they prevent calling these replay runs green but
do not differ between the two layouts. The current rebased tree is qualified
separately by the unfiltered `just check` gate.

GNU time, nextest output, source hashes, and `/proc/pressure/{io,cpu}` boundary
snapshots are retained under `.maw/bench/bn-9ipr/logs/` as runs
`20261125-e` through `20261125-h`. Host I/O `full avg10` was 10.3--50.6% at
those boundaries. The split was faster in both counterbalanced shards and
wrote fewer blocks in aggregate despite that shared-host pressure. This is
runtime evidence, not a clean-room storage benchmark; the build replay above
still records the split's small build-write increase.

## Tooling: the seed, the stamp, lint beside test (bn-2024)

Three things slowed every bone: each new maw workspace built every dependency
(minutes before its first test), the land re-ran a `just check` the worker had
just passed on the same tree (the stamp was written only by a wrapper in the
lead's RAM scratchpad), and `just check` ran clippy and the tests one after
the other. And the lead's land, lock and start scripts lived in RAM.

What is in the repository now:

- `just seed-refresh`, `just seed-into [DIR]`, `just seed-status`
  (`scripts/seed.sh`).
- `just check` is `scripts/check.sh`: the same `lint` and `test` recipes, side
  by side, and the stamp `target/.check-ok`.
- `scripts/lead/land.sh`, `lock.sh`, `start.sh` and a README.

All numbers below: the workstation (64 cores), toolchain 1.100.0, local
defaults (incremental on), main at fefe28a8 (seeds: 95b933c2), with other
workers building, as they always are. Load is the 1-minute load average at
the start and the end of the step. Measurements in scratch clones
(`git clone --local --no-hardlinks`) under `~/.cache`, one build slot each.

### The seed

`seed-refresh` keeps a clone of the repository in `~/.cache/teapot-seed/src`
that nothing else builds in, checks out main there, and builds the two builds
of `just check` into a new `target.<time>Z/` (clippy into its `lint/`, the
test build into it), starting from a copy of the current seed so only changed
dependencies build. It then removes our crates' units and the incremental
state, writes `.teapot-seed` (commit, time), switches the symlink `current`
with a rename, and removes the older `target.*Z` seeds it made (only those
holding `.teapot-seed`, never the current one, and only while it can take
`.lock` exclusively: a copy holds it shared, so a seed being copied is never
removed). One refresh runs at a time (`.refresh.lock`).

`seed-into DIR` copies `current`, resolved once, so a refresh that switches it
mid-copy cannot mix two seeds, into `DIR/target.seeding` and renames that to
`DIR/target`, so an interrupted copy never looks like a target. It does
nothing when `DIR/target` is not empty. `scripts/lead/start.sh` runs it for
every new workspace.

**The seed is not safe as first designed.** Cargo decides a path package is
fresh from file times, and in cargo 1.100's layout
(`target/debug/build/<package>/<hash>/`, with `fingerprint/` inside; there is
no `deps/` or `.fingerprint/`) the unit hash of a path package does not depend
on where the checkout is. A checkout whose files are older than the seed's
build therefore reuses that build. The test: a clone with `compile_error!`
appended to `teapot-core/src/lib.rs`, every file's time set to 2026-01-01, and
the full seed copied in. `cargo test --workspace --no-run` succeeded and
listed every test binary, all stale. With our crates' fingerprints left out,
the same build failed at the `compile_error!` (18 s). Older files happen when
a workspace made earlier gets a seed refreshed later, or a sync leaves
unchanged files old. So the seed never carries our crates (below), and `into`
also leaves out our fingerprints in both layouts, old and new.

Full seed or dependencies only, the first `just check` in a new clone (copy +
check, seconds; the full seed held 15 GB of debug/ (8.0 GB of it incremental
state, 5.0 GB our crates' units) plus 2.7 GB of lint/):

| Start | serial (lint, then test) | parallel (lint beside test) |
|---|---|---|
| empty target | 422 (load 22 to 37; 2 tests failed, see below), 431 (39 to 36) | 279 (48 to 43) |
| full seed, 18 GB | 119 + 229 (24 to 31), 28 + 210 (29 to 22) | 18 + 177 (37 to 44), 23 + 154 (22 to 23) |
| dependencies only, 2.5 GB | 3 + 238 (30 to 48), 2 + 209 (21 to 24) | 4 + 171 (42 to 39), 2 + 152 (23 to 24) |

The incremental state of our crates, built in another checkout, saves nothing:
rustc rebuilds them either way, and the larger copy costs 18 to 119 s (the
disk, shared with the other workers: 15 GB took 130 s with `cp -a` and 92 s
with rsync at load 30; the old 17 s was a copy from the page cache). Chosen:
dependencies only, 2.0 GB, copied in 2 to 4 s. A seeded first check is about
half a cold one (152 to 171 s against 279 s in parallel, 209 to 238 against
422 to 431 serial).

The seed's own build, at main 95b933c2:

| Build | clippy | test build | total | load |
|---|---|---|---|---|
| cold (no seed) | 121 | 189 | 311 | 32 to 10 |
| refresh from the previous seed (`FORCE=1`, the same commit: our crates only) | 46 | 126 | 2 + 173 | 10 to 54 |
| first experimental seed, cold, clippy twice (shared dir and lint/) | 144, 147 | 289 | 580 | 29 to 79 |

A refresh costs about 3 minutes of one build slot when no dependency changed,
and more for each dependency that did. **Stale:** `just seed-status` compares
the seed's commit with main. The seed is stale when `Cargo.lock`, `Cargo.toml`
(the profiles), `rust-toolchain.toml`, `vendor/` or `.cargo/` changed since
then: a new workspace then rebuilds the changed dependencies (with a toolchain
change, all of them). Other commits do not make it stale. A stale seed is
never wrong, only less useful. Refresh after a merge that changes one of those
files.

Disk: the seed is 2.0 GB, once. A workspace's target is what its own build
makes: 14.9 GB serial, 15.1 to 15.4 GB parallel (lint/ is 2.7 GB of it).

`target-prune`: not added. No rule was found that cannot delete something
still needed. Cargo writes nothing to a unit it finds fresh, so file times do
not show which units are still used. The exact rule (keep the units that
`--message-format=json` of the two check builds names) would delete what
other commands still use: a release build, `cargo test -p` with other
features, rust-analyzer's `flycheck0`, and any build running in that
directory. In a workspace there is little to win: a seeded target is mostly
live units, and `maw ws merge --destroy` removes the workspace with its
target. The trunk's `target/` is the large one, 54 GB: `debug/build` 34 GB
(up to 25 unit hashes per crate, 11-19 to 11-22), `debug/incremental` 19 GB
(409 directories), `release` 1.4 GB. If nothing builds in the trunk, a plain
`cargo clean` there is the lead's call.

### The stamp

`just check` removes `target/.check-ok` when it starts. When both halves pass,
it writes one line there: the tree of the working directory, computed as
`lock.sh` computed it (a copy of the index, `git add -A` into it,
`git write-tree`; uncommitted and untracked files count, ignored ones do not),
and only when that tree is the same before and after the check. A failing or
interrupted check therefore leaves no stamp. `land.sh` reads the stamp as
before: when it equals `HEAD^{tree}` of the workspace after the sync and
nothing is uncommitted, the check is skipped.

The land script was tested in a sandbox repository with stubs for `maw`
(sync = rebase onto main, merge = `git merge`), `bn` and the two halves of
`just`, and the real `check.sh`, `land.sh` and `lock.sh`:

| Case | Result |
|---|---|
| checked, committed, clean | "already checked at tree …, check skipped", merged, 0 checks |
| checked, then main moved (the sync changed the tree) | the check ran (1), merged |
| checked, then an untracked file appeared | the check ran (1) |
| the test half fails | the worker's check: rc 1, no stamp; the land: "CHECK FAILED", the failing half printed last, no merge |
| a change under `scripts/` | "REFUSING … protected infra", 0 checks |
| a change under `notes/` only | "docs only, check skipped", merged |

The parallel `just check` with one half broken (a scratch clone with a stamp
from a pass before each case; the file restored after each):

| Break | exit | printed last | stamp after |
|---|---|---|---|
| none | 0 (55 s) | `check: lint ok, test ok` | written |
| fmt (one line indented wrong) | 1 (52 s) | lint (FAILED): `Diff in …/engine.rs:215` | none |
| clippy (`vec![1u32]` and `v.len() == 0`, formatted) | 1 (64 s) | lint (FAILED): `error: length comparison to zero`, `useless use of vec!` | none |
| a unit test (`assert_eq!(black_box(1), 2)`) | 1 (50 s) | test (FAILED): `FAIL … engine::bn2024_probe::fails` | none |
| a doctest (the same assertion in a doc example) | 1 (62 s) | test (FAILED): `engine::EngineShutdown::request (line 217) ... FAILED` | none |
| none again | 0 (78 s) | | written, the same tree hash as the first pass |

### lint beside test

`just check` runs `just lint` with `CARGO_TARGET_DIR=target/lint` and
`just test` at the same time. Cargo's build lock is per target directory, so
the two builds do not wait for each other. Each half's output goes to
`target/check-logs/<half>.log` and is printed whole when both are done, the
failing half last, then one line (`check: lint ok, test FAILED, 62 s`). Both
halves always run to the end, the check fails if either fails, and an
interrupt stops both process groups. `TEAPOT_CHECK=serial` runs lint, then
test, as before. CI does not run `check` (it runs `lint` and `test` as jobs),
and those two recipes are unchanged.

After a one-line change in `teapot-engine` (a `black_box` line in
`ShutdownHandle::request`, changed before every run), the same warm clone,
`just check` in three forms, alternating:

| Form | run 1 | run 2 |
|---|---|---|
| serial (before) | 77 (load 50 to 36) | 105 (38 to 52) |
| parallel, clippy in target/lint | 66 (36 to 38): lint 40, test 66 | 61 (52 to 57): lint 35, test 62 |
| overlap: one target dir, test build, then clippy while the tests run, then doctests | 55 (38): build 11, lint 30, tests 37, doctests 7 | 65 (57): build 22, lint 36, tests 37, doctests 5 |

After an edit, parallel and overlap are equal (about a minute against 77 to
105 s); the check then takes as long as its test half. For a first check,
parallel overlaps the two builds themselves (279 s cold against 422 to 431
serial; 152 to 171 s seeded against 209 to 238), which overlap cannot: it
hides only clippy behind the 37 s of tests. Parallel's cost is 0.2 to 0.5 GB of
disk per workspace (build scripts and proc-macros built twice; clippy's own
output only moves to lint/). Chosen: parallel. Overlap was removed; serial is
kept as `TEAPOT_CHECK=serial`.

Under these loads, two halves at once did not make a test flaky: 9 parallel
runs, all 5790 tests passed each time. The one red run was serial and cold:
`teapot::cli tui_quit::sighup_leaves_an_engine_that_answers_proxy_status`
(`kill -HUP` found the process gone) and
`tui_quit::leave_running_keeps_the_paused_flow_and_the_engine` (never saw
"Leave running" in 45 s), at load 22 to 37. These are PTY tests that time out
under load, not a result of this change.

### The lab test binary (for bn-9ipr)

The same warm clone, a one-line `teapot-engine` change,
`cargo test --workspace --no-run --timings`, three runs at load 40 to 47:
`lab` rebuilt and relinked in 12.3, 5.7 and 7.1 s, after the engine library's
7.7, 3.1 and 3.6 s; the whole test build took 20.5, 9.0 and 10.8 s. With
incremental on, `lab` is not the bottleneck of the local loop (the 52 s in
bn-9ipr is the cold, incremental-off build of CI).

### Only CI can show

Nothing here changes what CI runs: it calls `lint`, `test-archive`,
`test-slice`, `soak`, `doctests`, `deny`, `fuzz-build` and `fuzz-smoke`, all
unchanged, and not `check` or the seed recipes.

## Slow tests (bn-2358)

The bone's list is CI run 45110244426 (4-core runner, 8 test threads): 5,776
tests, 4,656 test-seconds, 245 tests over 5 s. Every change below keeps the
test's assertions, scale and case counts; none is `#[ignore]`d, retried or
given a sleep. No snapshot file changed.

### How it was measured

`NEXTEST_PROFILE=ci cargo nextest run --workspace --locked` (8 test threads,
as on CI) on the workstation (64 cores), JUnit at
`target/nextest/ci/junit.xml`. "Local before" is one run on main ee76da0d
with the four first commits of the bone on it (load 9 to 10); for those four
the before is the one their commits give (same profile, load 35 to 65).
"Local after" is the same run on the bone's last commit (load 15 to 31).
CI-bound tests are about 10 times slower on the runner than here when they
are CPU-bound (the sitemap fixture: 2.75 s here, 27.4 s there), less when
they wait.

### Tests changed

| Test | CI before | Local before | Local after | Cause | Change |
|---|---|---|---|---|---|
| `cli snapshots::schema_of_every_command` | 53.1 | 4.4 | 0.7 | one teapot process per command, serial | `par_map`: 8 at a time, outputs checked and snapshotted in order on the test thread |
| `cli snapshots::help_of_every_command` | 20.6 | 2.6 | 0.4 | the same | the same |
| `cli snapshots::text_and_json_of_the_remaining_m2_commands` | 26.9 | 3.1 | 1.7 | a fresh lab and its runs per case, serial | the same |
| `cli m3_surface::text_and_json_of_the_m3_commands_without_an_engine` | 20.0 | 1.9 | 1.1 | the same | the same |
| `lab active_exposed::*` (two) | 28.6, 27.9 | 28.7, 28.0 | 0.6, 0.5 | the default 10 requests a second (no `[jobs]` in the lab config) | `[jobs] rate = 1000` written before the engine starts; the same for the active_redirect, xss, sqli, ssti, xxe, oscmd and path-traversal labs (with bn-2ybe's writer fix since) |
| `cli leakage_m5::*` (two) | 41.1, 40.3 | 23.6, 23.5 | 4.0, 3.9 | the same | `jobs.rate` set before the engine starts (`World::with_log_and_config`) |
| `cli browser::no_browser_found_is_exit_2_with_the_fix` | 19.3 | - | 0.1 | PATH `/usr/bin:/bin` found the runner's Chrome: 19 s of a real browser, and the assertions were skipped | PATH is the world's empty `bin`: no browser anywhere, and the test now always asserts (stronger) |
| `teapot-api registry::argv::tests::any_line_parses_or_fails_without_panicking` | 28.1 | 3.3 | 0.0 | `catalog()` (every command and its schemas) built in each of 256 cases | one `LazyLock` catalog; the same 256 cases |
| `cli fuzz::teapot_stop_in_the_middle_of_a_run_leaves_the_peer_with_no_more_bytes` | - | 12.7 | 2.6 | waited for `fuzz status` to say `sent >= 2`; a running job's `sent` is its last counters write, every 100 sends (bn-2i7m, filed) | waits until the testbed has read the recording and two payloads; each poll still asks `fuzz status` (exit 0, `running`). The 2 s left is the test's own 40-poll "no bytes after the stop" window |
| `cli fuzz::fuzz_stop_ends_one_run_and_keeps_its_rows` | - | 4.3 | 1.2 | waited for `rows >= 1`; rows reach the store 32 at a time | the same peer wait |
| `cli sitemap::a_huge_map_is_printed_in_a_bounded_number_of_rows` | 27.4 | 3.0 | 0.2 | 30,000 `INSERT` texts in one batch: SQLite parsed each | one prepared statement in one transaction; the same 30,000 rows |
| `cli trust_suite::the_digest_tells_apart_every_split_of_the_same_bytes_property` | 26.1 | 2.5 | 1.1 | 6 teapot runs per case, 16 cases, serial | a case's three comparisons run at once, each pair in a World of its own (a digest is only compared with one from the same project); the same 16 cases |
| `teapot-store query::tests::shape::every_host_against_every_node_host` | about 20 | 0.8 | 0.6 | `load` committed every row on its own (about 17,000 commits) with a fresh prepare | one transaction per load, cached statements |
| `teapot-store query::tests::shape::shape_sets_equal_the_per_row_condition` | about 20 | 1.3 | 1.1 | the same, up to 60 rows in each of 300 cases | the same. The rest is the queries the test is about (300 cases at a fixed seed, so the soak's fresh seeds do not reach it: not cut). Here the project is on tmpfs, where a commit is cheap; CI's disk should gain more, which only CI can show |
| `cli help_engine::a_word_that_is_no_built_in_is_never_called_unknown_because_the_engine_was_slow` | - | 10.3 | 3.1 | 8 runs in sequence, each waiting the client's real bound: 2 s start grace for a stale socket, 3 s handshake for a silent engine (deliberate, bn-mn8z; the table above calls it a 5 s hello timeout) | every World made first, every run started (`World::start`), then each output checked in the old order. 3 s, one handshake bound, is the floor |
| `cli help_engine::built_in_help_never_depends_on_the_engine` | - | 6.8 | 3.1 | 30 runs in sequence, the same bounds | the same |
| `lab scan::a_budget_of_100_stops_at_100_at_the_peer_and_waits_to_exit_3` | - | 10.0 | 0.2 | 100 sends at the default 10 a second | `[jobs] rate = 1000` for this test only (`Lab::start_with`); stopping at exactly 100 is harder at that rate. The stop and time tests of the file keep the default |
| `cli leakage::every_marker_stays_in_the_project` | - | 10.4 | 0.4 | the TLS-name exchange sent a ClientHello and read to the end: the proxy held the stalled handshake for its 10 s client-handshake timeout (`DEFAULT_HANDSHAKE_TIMEOUT`, not configurable). The table above calls this "many CLI processes" | the client half-closes after the ClientHello; the proxy sends the same server flight (about 1,280 bytes, measured both ways) and closes. The SNI is still stored and the reply still scanned |
| `teapot-lua check::budget::tests::stop_joins_with_a_job_that_catches_the_stop` | - | 8.0 | 1.0 | `stats()` of a busy thread answers `None` after `STOP_WITHIN` (1 s, the contract the test checks), for 8 chunks in sequence | each chunk (its own host) on a thread of its own in one scope. It runs 5 times in each soak, too |

### Totals (local, ci profile)

| | Before (load 9 to 10) | After (load 15 to 31) |
|---|---|---|
| Wall time | 113 s | 108 s |
| Test-seconds | 887 | 846 |
| Tests over 5 s | 34 (292 s) | 28 (235 s) |
| `teapot::cli` | 417 s | 386 s |
| `teapot-engine::lab` | 326 s | 320 s |
| `teapot-lua` | 17.2 s | 9.9 s |
| `teapot-store` | 22.4 s | 21.9 s |

The wall time hardly moves: it is set by the longest tests, which this bone
left alone (`m5_false_positives`, 32 and 27 s, bn-nrr8) and by how the binaries
pack. The test-seconds are what CI pays, at about 4 to 10 times these.

### Kept, and why

| Test | Local | Why |
|---|---|---|
| `lab active_oscmd::planted_sleep_is_found_and_clean_and_jitter_controls_are_silent` | 15.8 s | the testbed's planted sleeps, measured by the timing technique: real time |
| `lab active_sqli::all_three_planted_sql_injections_are_found_and_name_their_technique` | 12.4 s | `sqli.time`: 9 timed sends |
| `lab passive_checks::checks_that_burn_their_budgets_fail_alone_and_capture_writes_the_same` | 11.1 s | 30 flows at `BURN_TIME_MS = 250` (deliberate, bn-3mwa); the `quiet` run beside it is small |
| `lua_stuck a_stuck_hook_state_is_replaced_three_times_then_lua_is_off` | 6.3 s (CI 20.9) | 4 stuck states at `hook_bound` (2 x deadline + 1 s `STOP_BOUND`), real; abandoned threads spin while the child runs (4 cores on CI) |
| `cli authz_matrix::ten_thousand_shapes_page_in_one_order` | 3.4 s (CI 17.4) | 10 pages of `authz matrix` at about 0.3 s each; the setup is small. The scale is the test |
| `lab leads::cross_rules::a_site_with_100000_endpoints_is_cut_at_the_caps_and_says_what_it_dropped` | 2.6 s (CI 27.5) | the setup was tuned in bn-3mwa; the rest is the walk over 100,000 flows |
| `teapot-store query::tests::shape::shape_queries_answer_as_before` | 1.7 s | CPU: the queries under test |
| `lab proxy_behaviour::*` | 1.2 s at most (CI 22 and 18) | no longer slow here; CPU under CI's load |
| `lab m4_jobs::the_window_ending_during_an_http_crawl_sends_nothing_new_and_names_it` | 1.6 s (CI 17.9) | the same |

The real-time rows are bn-1d92 (M6): each could move to the lab clock only
by changing how the product measures time, out of proportion here. Not looked
at: `teapot-store::durability crash::a_sigkill_at_any_moment_of_capture_loses_nothing_committed`
(8.8 s), the `kill::*` tests (about 6 s) and `crawl_browser::*` (about 5 s).

### Bugs filed

- bn-2i7m: `fuzz status` of a running run shows `sent` and `units` up to 99
  sends behind the rows it shows (`sent 0` beside `rows 96`).
- bn-3h1n: `lab scan_timing::a_stop_a_cancelled_scan_and_a_refusal_each_let_the_host_go`
  failed once under `just check`'s load (a visit overlapped the `!hang` timed
  visit); it passed alone 20 times. Not touched here.

## CI slices at 4 cores (bn-1ud0)

CI run 45159954259 (main 5fcb24d1): `tests 1/2` 390 s (nextest Summary,
2,886 tests), `tests 2/2` 481 s (2,950 tests), after a 515 s build. bn-2358
had cut many slow tests and the slices did not get shorter. Goal: the longer
slice under 300 s without asserting less.

### The runner is not 4 cores

The method was to emulate the runner with `taskset -c 0-3` and the `ci`
profile (8 test threads). That did NOT match: slice 1 72 s and slice 2 79 s
here, 5.4 and 6.1 times less than CI, with per-test ratios from 1 to 23.
`taskset -c 0,32` (one core and its SMT sibling: 2 vCPUs) did match: slice 1
175 s, slice 2 179 s, and the CI/local ratio is a uniform 2.0 to 2.7 for every
test binary (2.24 for slice 1, 2.69 for slice 2), which is what a slower
core gives (an Azure EPYC vCPU against a Zen 5 core at 4.6 GHz). On CI the 8
slots are full from start to end (from the JUnit timestamps), and at 2 vCPUs
here the CPU is 85 % busy: the slices are CPU-bound. The repository is
private, and GitHub's standard runner for a private repository is 2 vCPUs;
"4 vCPU" in bn-1sxt above was never measured on the runner. No log shows the
size, so the slice job now prints it (`runner size`: `nproc`, the CPU model,
`free -h`). So: 8 test threads on 2 vCPUs, and the cost to cut is CPU, not
wall time. Every number below is `taskset -c 0,32` unless it says otherwise.

Measured with: the archive-free build (`cargo nextest run --no-run`), then
`taskset -c 0,32 cargo nextest run --workspace --locked --profile ci
--partition hash:N/2` (the two slices side by side on two core pairs, 0,32
and 1,33), wall and CPU from `time`, per test from the JUnit file. Per-test
CPU including detached engines: a nextest wrapper script (experimental
`wrapper-scripts`, not committed) ran every test in a transient
`systemd-run --user --scope` and read its cgroup's `cpu.stat`. Machine load 4
to 28 (other workers).

### Where the CPU went

By cgroup at `0-3`, slice 2 used 239 CPU-s: lab `m5_false_positives` 40.7
(17 %; two tests of 19 and 17), `snapshots::help_examples_run_offline` 17.3,
and no other test over 4. Slice 1, 245 CPU-s: cli `m5_false_positives` 15.2,
`lua_stuck` 11.0 (abandoned Lua threads spinning, by design), passive
`checks_that_burn_their_budgets` 9.5 (`BURN_TIME_MS`, by design). The rest is
spread over 2,900 tests. A wide test is worse than its slot time says: the
lab false-positive tests were 9 % of slice 2's test-seconds and 17 % of its
CPU.

`help_examples_run_offline`: 89 % of its CPU (perf) was in its 769 `teapot`
child processes, and each was mostly JSON-schema generation (schemars,
serde_json maps). Every `teapot` run builds every command's `CommandInfo`
(the CLI parses with the argument lists; the offline registry describes its
commands again), and `CommandInfo` generated the argument, result and item
schemas of each, which only `teapot schema` and the tests read. 305 of the
769 runs were the lab's drop running `proxy stop` with no engine.

### What changed

1. Product: `CommandInfo` (`teapot-api/src/registry/schema.rs`) generates
   its `CommandSchema` on the first `schema()` call (a `OnceLock`). The
   declaration is still checked and the argument list still derived when the
   info is built, so a bad declaration fails where it did; equality and
   `Debug` see the generated schema. A debug `teapot version`: 20 ms of CPU
   before, 7 ms after (200 runs: 3.97 s to 1.40 s user+sys); `teapot schema
   flows list` 8.5 ms. Every CLI test that starts `teapot`, and every lab test
   that starts an engine, pays less.
2. `snapshots.rs`: the `Lab` drop runs `proxy stop` only when the lab's
   XDG_RUNTIME_DIR holds anything (an engine's control socket lives there;
   unreadable: stop as before). `Validated::case` looks commands up in one
   registry per process (`infos_once`) instead of building it per line.
   `par_map` and `help_examples_run_offline` run `width()` at once:
   `available_parallelism()` (taskset and cgroup aware), at most 8, instead
   of 8; results still sorted back into input order, so snapshots and
   messages are in the same order.
3. The false-positive suite (`m5_false_positives::`, lab and CLI) moved out
   of the ordinary run into `just exit-tests` and CI's `exit tests` job, beside
   `m5_exit` (`.config/nextest.toml` `default-filter`, the same 10-minute hang
   guard as m5_exit). It is plan 14's M5 exit criteria, so exit-grade. **`just
   check` no longer runs it** (said in the justfile, the nextest config and
   notes/m5-exit.md): at 64 cores it was what bounded `just check`'s tests,
   31.6 s for `the_vulnerable_section_reports_exactly_the_catalogue`, whose
   floor is 30 s of real 400 ms waits on the timing lane (bn-1d92), against
   15.8 s for the next test. Run `just exit-tests` before a commit that touches
   a check, the scan runner, the testbed catalogue or the passive runner.
   **Later (2026-12-03, bn-jcn9):** this is history. `m5_false_positives::`
   is back in the ordinary run, so `just check` runs it again (and so does
   `just exit-tests`); only `m5_exit::` stays out (`.config/nextest.toml`).
4. `ci.yml`: the `runner size` step; the exit job's comment (it measured
   3 min 47 s to 3 min 59 s with m5_exit alone).

No `threads-required`: on a CPU-bound runner it only changes the order of
the same CPU. No third slice.

### Before and after, per test (seconds, 2 vCPUs; CI from run 45159954259)

| Test | CI | before | after | Cause | Change |
|---|---|---|---|---|---|
| lab `m5_false_positives::the_vulnerable_section_reports_exactly_the_catalogue` | 191.5 | 64.6 | 64.6 (exit job) | all sub-directories' scans on one engine, one Lua check thread; a 30 s floor of real waits | moved to the exit job |
| cli `m5_false_positives::a_thorough_scan_of_every_clean_control_…` | 125.2 | 50.2 | 53.6 (exit job) | 6 scans on one engine, one Lua thread: 15 CPU-s of scanning, by design | moved |
| lab `m5_false_positives::every_clean_control_at_thorough_…` | 96.3 | 38.0 | 40.1 (exit job) | 19 CPU-s over 7 engines; 400 ms control floor | moved |
| cli `snapshots::real_output_validates_against_the_published_schema` | 84.0 | 29.4 | 11.4 | registry built for each of ~100 lines; schemas in every `teapot` run | `infos_once`; lazy schemas |
| cli `snapshots::help_examples_run_offline` | 73.4 | 25.9 | 17.2 | 769 `teapot` runs, 305 of them `proxy stop` with no engine; 8 threads | lazy schemas; stop only when an engine may run; `width()` |
| lab `passive_checks::two_hundred_passive_sends_…` | 69.7 | 18.2 | 9.4 | 200 serial requests through the proxy: latency under contention, 1.8 CPU-s | none (its time fell with the slice's load) |
| lab `m5_false_positives::a_challenge_switched_on_mid_scan_…` | 65.0 | 23.1 | 44.2 (exit job) | one scan of the section; 5.6 CPU-s | moved (slower beside m5_exit; the job is bounded by m5_exit) |
| lab `m4_jobs::the_window_ending_during_a_browser_burst_…` | 50.2 | 23.4 | 8.8 | contention | none |
| cli `authz_matrix::ten_thousand_shapes_page_in_one_order` | 47.3 | 18.8 | 15.9 | 10 pages of `authz matrix`, the scale is the test | none (lazy schemas) |
| lab `m5_false_positives::rotating_tokens_…` | 45.2 | 20.2 | 23.5 (exit job) | three thorough scans | moved |
| store `query::tests::random_filters_over_random_flows_…` | 43.5 | 14.4 | 12.4 | CPU, the property under test (fixed seed) | none |

### The slices (2 vCPUs; CI projected with each slice's measured ratio)

| | before | after | CI before | CI projected |
|---|---|---|---|---|
| slice 1 | 175 s, 282 CPU-s | 119 s, 197 CPU-s | 390 s | about 266 s |
| slice 2 | 179 s, 316 CPU-s | 108 s, 183 CPU-s | 481 s | about 290 s |
| exit tests | m5_exit alone: 147 s, 8 CPU-s | 191 s, 82 CPU-s (12 tests; bounded by m5_exit, 191 s) | 239 s job | about 4.5 to 5.5 min job |

At `taskset -c 0-3` the two slices were 72 s and 79 s before. `just check`'s
tests at 64 cores (`--profile ci --test-threads 64`, the default set): 39 s
before, bounded by the false-positive suite; after 21 s (5,825 tests),
bounded by `active_oscmd`'s real planted sleeps (15.8 s). Load 2 to 14.

### What is inherent

- The false-positive suite's CPU (about 60 CPU-s here, about 150 on the
  runner) is the scanning it tests; and its two longest tests have floors of
  real 400 ms waits (bn-1d92). Spread over more engines it would end sooner
  but cost the same CPU: on a CPU-bound runner that is no gain.
- What is left in the slices is spread: no test over 4 CPU-s but `lua_stuck`
  (abandoned Lua threads spin by design) and the budget-burning passive test
  (`BURN_TIME_MS`, bn-3mwa).
- Latency-bound tests (serial requests through the proxy, `authz matrix`
  paging) hold a slot while the CPU works for the others; on a CPU-bound
  runner they cost little.
- If the slices must go further: a third slice costs one more 1.5-minute
  setup and divides the same CPU by three (about 180 to 190 s each,
  projected); a 4-vCPU runner (a larger runner, billed) would roughly halve
  them. Both are the lead's call; neither is done here.

**On the runner (the lead, CI run 45171217225, main `a25b7e70`,
2026-11-23).** The `runner size` step: `nproc` 2, 7.7 GiB of memory (an AMD
EPYC 7763 for one slice, an EPYC 9V45 for the other). The runner has 2
vCPUs; the emulation was right and "4 vCPU" was wrong.

| Job | Before (run 45159954259) | After | Projected |
|---|---|---|---|
| tests 1/2, nextest Summary | 390 s | 305 s | about 266 s |
| tests 1/2, job | 432 s | 333 s | |
| tests 2/2, nextest Summary | 481 s | 227 s | about 290 s |
| tests 2/2, job | 536 s | 264 s | |
| exit tests, job | 239 s | 374 s | 4.5 to 5.5 min |
| build tests, job | 515 s | 619 s | |
| soak, job | 493 s | 394 s | |

- The longer slice went from 536 s to 333 s. Slice 1 missed its projection
  by 39 s: its one slow test is
  `leads::cross_rules::a_site_with_100000_endpoints…` at 69.7 s (2.6 s on
  the workstation), CPU-bound at scale, and the two slices ran on different
  processors.
- Push to green is now the build plus the exit job (619 s + 374 s, about
  16.5 min), not the build plus a slice: the exit job is the long one after
  the build. In it, `m5_exit` takes 346 s (148 s alone on the workstation;
  the whole job was 227 to 239 s when it ran alone) because the false-positive tests
  beside it take the two cores; three of them run 131 to 179 s.
- The build job is the largest single part and varies by run (444 to 627 s
  over this day's runs). What would move push-to-green next: the exit job split
  in two (m5_exit alone; the false-positive suite alone) for one more
  1.5-minute setup, or bn-1b46 (the scan overlaps endpoints), which cuts
  m5_exit itself; and the build (notes above, "CI").

## Job rows on a busy writer: the exit job (bn-2mxs)

CI runs 45205975206 and 45209076421 (2 of the first 3 runs of bn-1ud0's
layout): `exit tests` failed in lab
`m5_false_positives::every_clean_control_at_thorough_…` (79.6 s, 100.2 s):
scans refused with `job-not-recorded` ("job N's row was not written within
5 s, so it did not start; nothing was sent"). The test starts 7 engines and
48 thorough scans at once.

### Not reproduced; the margin measured instead

0 failures in 13 runs of the exit filter at 2 vCPUs: 5 at `taskset -c 0,32`
(212 to 218 s, the stores on tmpfs), 3 with the stores on ext4 and
`MemoryMax=7.7G` (223 to 254 s), 2 also slowed to the runner's speed
(`systemd-run --user --scope -p AllowedCPUs=0,32 -p CPUQuota=80% -p
IOWriteIOPSMax=… 1000 -p IOWriteBandwidthMax=… 60M`; 391 and 405 s, m5_exit
390 s against 346 s on the runner). The lab's stores are under `TMPDIR`
(tmpfs here, the runner's disk on CI); a `TMPDIR` inside `target/` makes the
control socket path too long (131 bytes, at most 107), so a short symlink
pointed there. So temporary `eprintln!` lines (not committed) timed every
start row and every `CaptureHandle::run_on_writer`, at the runner's speed:

- The worst start row waited 1.6 s (the suite beside m5_exit) and 2.2 s (the
  suite ALONE): m5_exit is not the load. It is a latency-bound scan, 8 CPU-s
  in 150 s; the load is the suite's own wide tests at once (the clean
  controls, both jitter tests with 50 scans each, the vulnerable section,
  the challenge test, the CLI's thorough scan).
- Where the wait went. A start row is a writer CONTROL call, not a capture
  record: `wait_for_work` answers a waiting control before queued capture,
  so it waits for at most the batch being written, and a "hurry" (bn-2ybe)
  is not what is missing. It waited in front of the writer: (1) in the
  `teapot-jobs` thread's queue, which made one `run_on_writer` trip per row
  write, so a burst of starts and counters waited a trip per row ahead
  (up to 1.1 s); (2) in the trip (up to 0.8 s): the writer has ONE control
  slot, and the findings recorder, the passive watermark, leads, authz and
  fuzz take it with synchronous `run_on_writer` calls made on the engine's
  2 runtime workers, retrying `Busy` every 10 ms (one call: 98 retries,
  1.05 s).
- What the runner adds: a core 2.0 to 2.7 times slower and a slower disk.
  Measured here 2.2 s of a 5 s bound; on the runner it passed 5 s.

### What changed

1. `.config/nextest.toml`: `threads-required = 4` for
   `m5_false_positives::` (default profile, so `ci` too). With 8 threads one
   runs at a time beside m5_exit (1 + 4 of 8). On the 64-thread workstation
   16 fit at once (no change); nextest clamps it to the thread count on a
   smaller machine. No `threads-required` for m5_exit: it is not the load.
2. Product, `teapot-engine` `jobs/record.rs`: the `teapot-jobs` thread
   applies every row write queued at the time (at most `OPS_PER_TRIP`, 256)
   in ONE trip to the writer, in order, each write on its own as before
   (its own result and acknowledgement; a flush still waits for all before
   it). Test: lab `m4_outcomes::queued_job_rows_go_to_the_store_writer_in_one_trip`
   holds the writer while 102 row writes queue, then sees all written in
   order in at most 2 trips (102 with a trip a row: checked, it fails).
3. No split of the job. Splitting puts m5_exit alone (140 to 150 s on the
   runner) and the suite alone on two runners for one more 1.5-minute
   setup, and the suite alone held start rows LONGER (2.2 s) than beside
   m5_exit: the overlap inside the suite is the cause, not m5_exit.

Worst start row at the runner's speed (one run each):

| code | layout | worst start row | run |
|---|---|---|---|
| main | all at once, beside m5_exit | 1.60 s | 405 s |
| main | the suite alone | 2.17 s | 169 s |
| main | `threads-required = 4` | 0.63 s | 358 s |
| rows in one trip | all at once, beside m5_exit | 0.80 s | 436 s |
| rows in one trip | `threads-required = 4` | under 0.5 s | 355 s |

### Numbers (2 vCPUs; `ci` profile; the `just exit-tests` filter)

- Before: 5 of 5 passed, 212.5 to 217.8 s (`taskset -c 0,32`).
- After: 10 of 10 passed, 159.9 to 165.2 s (`taskset -c 6,38`: another
  worker's CPU burners were pinned to 0,32 during a first series of 10,
  which had two 10-minute kills and is not counted). The suite runs one
  test at a time, 108 s in all; m5_exit, 165 s, bounds the run.
- Projected on the runner: before, this job's runner/emulation ratio was
  about 1.3 (364 to 374 s jobs, less 90 s of setup, against 215 s), not the
  slices' 2.0 to 2.7, because m5_exit is latency-bound. After, m5_exit runs
  nearly alone (140 to 150 s on the runner) and the serial suite is
  CPU-bound: 108 s × 2.0 to 2.7 = 216 to 292 s. The job: about 5.2 to 6.4
  minutes with setup (6.1 to 6.2 now).
- Workstation, unpinned (load about 24): `just exit-tests` 144.1 s before,
  144.6 s after (nextest Summary); `just check`'s tests 21.4 s before
  (5,840), 21.3 s after (5,841: the new test); 28 s for the whole check
  after (the before run rebuilt after a stash, 60 s).

What is left is a design question, bn-111t: `run_on_writer` blocks async
runtime workers and has one slot and no fairness; asupersync's `Timeout`
reads `Elapsed` when first polled after its deadline without polling the
row's acknowledgement, so a late-polled start would be refused over a written
row. `START_ROW_WAIT` stays 5 s: refusing is safe (nothing was sent; the end
row `not-recorded` follows) and is the signal that the writer cannot keep
up.

**On the runner (the lead, 2026-11-23).** CI run 45241488528 (main
`d8970634`, the first with this change): green, no `job-not-recorded`.

| | Before (run 45239884428, `b578f81e`) | After |
|---|---|---|
| exit tests, job | 364 s | 312 s |
| exit tests, nextest Summary | 330 s | 266 s |
| `m5_exit` | 330 s | 266 s |
| false-positive tests over 60 s | 3 (130 s, 154 s, 161 s) | none |
| tests 1/2, 2/2, jobs | 243 s, 299 s | 319 s, 290 s |
| build tests, job | 531 s | 628 s |

- The job is bounded by `m5_exit` alone, as projected (5.2 to 6.4 min
  projected; 5.2 min measured), and that test is faster with one
  false-positive test beside it than with all of them.
- One green run does not prove the refusal gone: the old layout failed two
  runs of four (45205975206, 45209076421) and passed two (45171217225,
  45239884428). The evidence is the measured start-row wait (under 0.5 s
  of 5 s at the runner's speed) and that no false-positive test is slow on
  the runner any more. If `job-not-recorded` appears again in this job, the
  next step is bn-111t (the writer's one control slot).
- Push to green in this run: the build (628 s) plus the longer slice
  (319 s), about 16 min; the exit job is no longer the long one after the
  build. The build job varied 444 to 628 s over the day's runs and is now
  the part to cut.

## Real-time floors (bn-1d92, 2026-11-24)

Focused debug-profile test times on this workstation. The earlier CI-profile
measurements used a different profile and load.

| Test | Baseline at `7193f49f` | Disposition |
|---|---:|---|
| `active_oscmd::planted_sleep_is_found_and_clean_and_jitter_controls_are_silent` | 15.92 s | Real loopback clocks |
| `active_sqli::all_three_planted_sql_injections_are_found_and_name_their_technique` | 12.35 s | Real loopback clocks |
| `passive_checks::checks_that_burn_their_budgets_fail_alone_and_capture_writes_the_same` | 11.07 s | Real Lua and capture clocks |
| `lua_stuck::a_stuck_hook_state_is_replaced_three_times_then_lua_is_off` | 7.06 s | 2.15, 2.16 and 2.19 s with virtual watchdog samples |
| `cli help_engine` (two cases) | 3.1 s each (earlier CI-profile run) | Real client handshake |

The first two rows stay on real loopback clocks. Their planted endpoint
delays run inside the testbed reactor, while the scan measures elapsed time
from the engine runtime; advancing only one clock would break the relationship
between request readiness, the endpoint sleep, and the response timestamp. A
shared virtual socket driver would be needed to preserve that end-to-end timing
case. The deterministic `scan_timing` tests still cover measurement over 100
jitter seeds.

The stuck-hook test parks each abandoned Lua thread in a FIFO read. Opening the
write end confirms native entry, and the test holds the four writers open and
unwritten through engine stop. That removes the four permanent CPU spins. The
intermediate version with passive FIFOs and the wall-clock watchdog took 6.70,
6.88 and 7.26 s. One intermediate run used 1.36 s user and 0.53 s system CPU in
6.81 s wall time, including Cargo and child processes. The virtual samples
reduced that wall time to 2.26–2.29 s including Cargo, with 1.03–1.06 s user
and 0.54–0.57 s system CPU over three repeats.

The test drives 50 ms watchdog samples from `teapot_lab::clock::ManualClock`
through the production observation and report functions. It checks every sample
before the existing 1.2 s bound and requires exactly one report at the bound.
The proxy still runs on real sockets and exercises the hook-call timeout, three
replacements, Lua shutdown on the fourth stuck state, script health, and engine
stop. Cargo enables the clock injection for the engine's integration test build
through a dev dependency. The default build uses the regular watchdog thread.
`STOP_BOUND` contributes to the detection threshold. The blocking stop-and-join
grace is exercised separately by the real detach tests in `lab/lua_faults.rs`.
That suite also exercises hook replacement with the real watchdog. The
`lua_stuck` check job cases and the `teapot-lua` watchdog thread test in `just
soak` keep the wall-clock scheduler in use.

The M5 false-positive timing lane in `just exit-tests` also keeps its real
loopback clocks. The fixture has its own runtime driver for endpoint delays,
and replay measures elapsed time from the engine runtime's `Cx`. The engine's
shared date and monotonic clock trait cannot advance these timers. A shared
virtual driver would need request and response readiness hand-offs to keep
the recorded delay independent of when the two reactors handle the socket.
`scan_timing` already checks the measurement over 100 deterministic jitter seeds.

The passive integration compares writer counters over 30 flows with actual
native string work and parsing on the live Lua thread. The production follower
uses the same runtime timer for idle polling, queue admission, execution and
cancellation grace. Advancing it around running native jobs would also spend
time on unrelated work. The lab unit tests can isolate the timer with a native
entry signal and a thread fence. They now cover a result published before the
engine polls its timer, both at the execution deadline and one nanosecond late.
The 30-flow integration keeps real native burn and writer pressure coverage.

The `help_engine` cases keep the client's real 3 s handshake bound against a
silent peer. The two tests already overlap.

## Lua hook thread hand-offs (bn-3u59, 2026-11-25)

The Lua lab runs on one OS thread, even when it simulates several workers.
The hook state runs on a separate, real thread. The lab now holds a queued
marker on the hook thread until the first poll of the production caller.
That poll registers the virtual deadline. The lab releases the marker and
blocks on the caller's wake notification while the virtual clock stays
still. The same hand-off serves the HTTP header, HTTP body, and WebSocket
fixtures. Deadline cases wait for the slow hook to enter a native hold,
then let the lab clock reach the deadline while the hook remains parked.

On base `b631e20a`, CPU 17 with two busy loops, the headers instruction
case (seed 6) finished in 24 steps but recorded 857–2,651 events and 19
fingerprints in 20 repetitions. The fifty-waiter test's recovery scenario
(seed 32) alternated between 47 and 49 events in 20 repetitions. The old
fixture let a reply race with the first poll, then polled again after
every real 20 μs sleep while it waited. Both changed the trace according
to when the OS ran the hook. The Lua stage fixture uses the lab's default
4,096-event trace buffer again.

The pinned tests each ran 100 times with two busy loops. The default
profile and the trial with `teapot-engine` and `teapot-lua` at
`opt-level = 1` produced these same schedules on every run.

| Scenario | Seed | Steps | Trace events | Fingerprint |
|---|---:|---:|---:|---|
| Headers instruction limit | 6 | 24 | 47 | `1f166c78d43b9729` |
| Headers deadline | 7 | 25 | 46 | `4b7594db9bbd4022` |
| Slow body hook | 4 | 357 | 754 | `229d445022dccacd` |
| Fifty flows behind one held hook | 31 | 413 | 880 | `de909663c68ecd5c` |
| Recovery after the held hook | 32 | 24 | 47 | `1f166c78d43b9729` |
| Stop held off the single worker | 10 | 23 | 48 | `cb94ed5cb0276bc3` |

The real-engine jobs fixtures now wait for job-region cancellation and
reuse the start row acknowledgement. Both passed 100 runs on CPU 19 with
two busy loops. The real cross-session lead fixture also passed all 100.
Its reported failure was fixed in bn-46z5, and its wait uses the engine's
completion barrier.

In a focused A/B run on CPU 21, two runs per profile in default, trial,
trial, default order, the 100,000-endpoint lead case went from 2.91–3.05 s
to 2.68–2.72 s. The 10,000-flow Lua case went from 1.10–1.11 s to
0.66–0.68 s. The first trial build of `lab_scripts` took 152.09 s from a
target with the default-profile artifacts. With both profiles cached, a
timestamp-only change to `teapot-engine/src/lib.rs` took 9.45 s to rebuild
`lab_scripts` on the default profile and 9.79 s on the trial profile.

The replay onto `1efe0bdf` also uses the shared hand-off for
`m6_ws_intercept::lua_edits_before_the_operator_rule_matches`. That fixture
used the same real-thread poll loop. The operator rule still matches the
post-hook message and the peer still receives the edited payload. On CPU 17
with two busy loops, all 100 default-profile runs of seed 211 recorded 27
steps, 50 trace events, and fingerprint `5e69319757af795f`. The header,
slow-body, fifty-waiter, and stop fixtures also repeated their schedules
above 100 times each with the default profile on the new base. Both jobs
and the lead case passed 100 runs each on CPU 19 with two busy loops.

The trial profile on `1efe0bdf` passed 88 focused tests. Its 100 pinned
WebSocket runs had the same schedule as the default profile. In a focused
A/B on CPU 21 with four runs per profile in default, trial, trial, default
order twice, the 100,000-endpoint lead case's median went from 3.527 s to
3.215 s. The 10,000-flow Lua case's median went from 1.240 s to 0.765 s.
The trial build took 320.22 s from the default-profile cache with two
Cargo build jobs.

The exact patch was then replayed on `29b92383` (patch SHA-256
`379b11902a1f4f27e62fd5cc2705e4140cd2025fa3e34151ebdf10be9959329c`).
The complete `lab_scripts` binary ran in default, trial, trial, default order
with two Cargo build jobs and 16 nextest processes. All four runs passed
652/652 tests with 10 tests excluded by the ordinary nextest filter. The
default test phases took 15.901 and 15.902 s; the trial with `teapot-engine`
and `teapot-lua` at opt-level 1 took 15.845 and 15.830 s. A 0.064 s (0.4%)
median difference is not a useful whole-suite speedup. The first trial build
also took 4m15s after the default artifacts, for a 271.88 s cold trial wall
time; the warm default wall times were 16.40 and 16.17 s and the warm trial
was 16.30 s.

Keep the existing dev profile. The deterministic hand-offs stand on their
own, but widening opt-level 1 to the engine and Lua crates does not pay for
its rebuild in the measured whole lab suite. The lead reserved the full
`just check` lane for merge candidates, so this replay intentionally did not
claim a full-gate A/B; the earlier default-profile gate on `b631e20a` is only
historical evidence and not qualification of this tree.

## Test scratch on disk (bn-1nnn, 2026-12-02)

The tests keep their projects, stores and sockets under `TMPDIR`. On the
workstation `/tmp` is tmpfs (RAM, with `usrquota`), often 75 % full with swap
full while several workers run. There the stores failed with SQLite
`disk I/O error` (extended code 778, a failed write) and `Disk quota
exceeded (os error 122)`. An injected `EDQUOT` on `pwrite64` (strace
`-e inject=pwrite64:error=EDQUOT:when=40`) gives the same failure,
`acquire: ... extended_code: 778 ... disk I/O error`, in lab
`intercept::an_intercept_filter_with_noise_terms_matches_the_flows_noise_class`.

Every recipe that runs tests (`test`, `doctests`, `test-impersonate`,
`test-slice`, `soak`, `exit-tests`, `_from-archive`, `browser-tests`) now
runs them under `scripts/test-tmp.sh`:

- `TMPDIR` is the checkout's `target/tmp`, on disk. Nothing is deleted
  there by the script; tempfile removes what a test made.
- Through a short symlink, `/tmp/tp-<10 hex of the path>`. A control socket
  is `TMPDIR` plus 74 bytes, and a Unix socket path holds at most 107.
  `target/tmp` itself is 49 bytes in a maw workspace (sockets 123 bytes:
  hundreds of tests failed before the run was stopped) and 42 on a CI
  runner; the symlink is 18 (92).
  Tests that canonicalize a socket directory (which gives the long
  spelling) keep `test_support::short_tempdir`, a small directory in /tmp.
- fsync is a no-op (`scripts/test-nofsync.c`, preloaded; built once per
  checkout with `cc`). On tmpfs fsync costs nothing; on this disk under the
  workers' builds it took 6 ms a call, and
  `budget::tests::a_collection_does_not_delay_commits_beyond_the_bound`
  (about 7,000 fsyncs) went from 3.8 s to 46-116 s; the whole suite from
  45 s to 190 s. With the shim it is 6 s under strace, no fsync reaches the
  disk, and the data still goes through the page cache, so a killed process
  loses nothing. `TEAPOT_TEST_FSYNC=1` keeps real fsync, for a run that
  injects fsync faults with strace (bn-24mr). CI's tests were on the
  runner's disk with real fsync before; they are not any more.

`enforce-tests` is unchanged: its tests run inside playpen, one at a time,
and could not be run here (no pinned playpen built).

The test step of `just check` (nextest and the doctests, warm build),
alternated with main's commands (`TMPDIR=/tmp`, real fsync) on the
workstation while other workers built (load 40 to 60 at each start):

| run | main's step | nextest | this step | nextest |
|---|---|---|---|---|
| 1 | 53 s | 45.5 s | 46 s | 39.2 s |
| 2 | 48 s | 40.8 s | 51 s | 43.8 s |
| 3 | 51 s | 40.0 s | 62 s | 46.4 s |

Medians: 51 s and 51 s for the step, 40.8 s and 43.8 s for nextest; the
spread of each is larger than the difference. What is still slower on disk
is directory work (an `openat` 122 µs, against 12 µs on tmpfs).

## E0275 on an incremental rebuild: deep `Send` proofs (bn-3tjt, 2026-12-04)

Symptom: after a teapot-core change, an incremental `cargo build` or
`cargo clippy` of teapot-engine failed with E0275, "overflow evaluating the
requirement `PollFn<{closure@asupersync::net::tcp::stream::wait_for_connect_fallback…}>: Send`",
at `commands/authz_compare.rs:864` (`try_spawn_with_cx`, which needs the
task's future to be `Send`). A clean build and `CARGO_INCREMENTAL=0` built.
Deleting `target/debug/incremental/teapot_engine-*` cleared it.

Cause: rustc proves `Send` for an `async` future by looking into every
future it holds, and `Box::pin(fut)` does not stop that (`Pin<Box<F>>` is
`Send` only if `F` is). The proof from the authz compare task went down
through authz, sessions, CSRF, replay, the connector, `TcpDialer::dial`,
`Permitted` and asupersync's connect and TLS handshake. bn-3a3c added
`Permitted<Pin<Box<…>>>` and `GateChecked`, and the proof reached 127 levels
of the 128 that rustc allows. The order in which an incremental rebuild
evaluates it can need one more level.

Measured: the lowest `#![recursion_limit]` at which teapot-engine's lib
checks (`CARGO_INCREMENTAL=0 cargo check -p teapot-engine --lib`, binary
search): 127 on main, 101 after the fix. A cut at the dialer alone
(`Permitted`) left it at 127: the TLS handshake branch is as deep.

Fix (no behaviour change): the connect is boxed as
`Pin<Box<dyn Future + Send + 'a>>` at two places, so `Send` is stated there
and not proved again through it:

- `Connector::run_negotiated` (every upstream connect: resolve, dial, proxy
  tunnel, TLS). Its three callers boxed it already; the box moved into it.
- `browser::gate::Permitted` (the gated TCP connect), which already boxed
  the connect future.

No allocation was added. A dial loop to a loopback listener (2,000 dials,
4 rounds, dev profile) took 6.85-7.50 µs a dial on main and 6.79-7.07 µs
after the fix.

Repro (on main before the fix): build, then roll teapot-core and the rest of
bn-13yf back, then lint again:

```
cargo clippy --workspace --all-targets
git diff 5911ce75 a477e138 -- crates | git apply -R
cargo clippy --workspace --all-targets   # E0275 before the fix, passes after
git diff 5911ce75 a477e138 -- crates | git apply
```

A small edit to one teapot-core function (`redact::cut_for_message`, its
body and then its signature) did not reproduce it. If E0275 comes back on a
`Send` bound, do not raise `recursion_limit`: put the next cut at the
common trunk of the chain the error prints (for example the replay
`exchange`, the next deepest at 100 levels).

## Redaction tests after bn-oex6 (bn-2v9p)

`just check` went from about 220 s to 360 s after bn-oex6 (8f9d66e0). Four
tests did it. Their time is the test's own, alone in the filter, warm build,
`CARGO_BUILD_JOBS=8`, machine load average 20-40 (so the numbers move by a
third from run to run). The redaction code is not slow: the tests read much
data in a debug build (13 bodies of 20 MiB; 5,000 clap parses).

| Test | Before | After (default) | Full (`TEAPOT_FULL_TESTS=1`) |
| --- | --- | --- | --- |
| core `redact_memory` hostile bodies | 30.5 s (67 s in the lead's check) | 3.3 s | 29.7 s |
| `a_clap_error_masks_every_field_by_its_kind` | 35.0 s (75 s in the check) | 5.0 s | 32.7 s |
| `a_clap_error_withholds_every_container_value` | 16.0 s | 4.3 s | 15.5 s |
| `a_clap_error_withholds_every_part_of_a_value` | 13.4 s | 1.9 s | 12.5 s |
| store `redact_memory` hostile bodies | 5.3 s | 0.6 s | 5.6 s |

The whole nextest run (7,488 tests, 8 build jobs, load 26-40) took 103 s
before (the lead's `just check`: 360 s, under heavier load). With the change,
`CARGO_BUILD_JOBS=8 just check` took 109 s, then 78 s on a quieter machine (lint and test side by side, load
average 25-45, warm build).

What changed (no assertion or bound was weakened; every case shape stays):

- The two `redact_memory` tests build their 13 bodies at 2 MiB, not 20 MiB.
  The bound is per byte (`memory_budget(len) + COPIES_PER_BYTE * len`), so
  the same inequality is asserted. `TEAPOT_FULL_TESTS=1` builds 20 MiB.
- `scan::sampled_field_cases` (the header-kind matrix, 5,000+ cases): every
  kind (field name spelling in one wrapper or form) is read once, with one
  of the 7 values chosen by the kind plus a rotating offset. The clap test
  asserts the sample holds every kind of the full set.
- The clap container test reads every 211th case of the four big matrices
  from a rotating start (every 53rd before), all the fragment cases, and
  asserts that withheld and kept cases are both in it. `name_matrix.rs` and
  the TUI log view still read every case of every matrix.
- The clap parts test reads 300 seeds from a rotating start (2,000 before)
  and asserts that some case checks the kept text.
- The offset is the day number, or `TEAPOT_SAMPLE_OFFSET=N`; the tests print
  it (`--no-capture`, or in a failure's output).

Where the full sizes run: `just soak` (the recipe of CI's "soak" job, on
pushes to main) runs these five tests once more after its stress runs, with
`TEAPOT_FULL_TESTS=1`, in the debug build of the test archive. Nothing else
sets the variable. A guard test (`crates/teapot/tests/cli/soak_full_guard.rs`)
fails if the recipe stops setting it or stops naming the five tests.

Full sizes by hand (all pass):

```
TEAPOT_FULL_TESTS=1 cargo nextest run -p teapot -p teapot-core -p teapot-store \
  -E 'binary(redact_memory) | test(/a_clap_error_(masks_every_field|withholds_every_container|withholds_every_part)/)'
```

Not mine to fix here, seen in the same run: `audit_redaction::a_legacy_crawl_row_is_recorded_when_it_is_read`
(31.6 s), `lab_scripts allocator::handed_never_exceeds_the_ledger_across_engines_and_kills`
(52.8 s), and `teapot-store budget::tests::a_collection_does_not_delay_commits_beyond_the_bound`
(41.3 s) were the slowest tests of that run (under load).

## bn-3383k: one clap tree for every parse

`cli::tests::the_cli_and_the_command_line_agree_on_every_help_example` took
150 s in a loaded `just check`, alone 161 s. It ran in one process, with no
sleep and no fixture. `Catalog::parse` built the whole clap tree on every call
(each command's help text, then clap's own build and its debug asserts): 170 ms
in a debug build, times the 1001 help lines. The `:` line side of the test
took 47 ms in all.

`Catalog` now builds the tree on the first `parse` and reuses it
(`try_get_matches_from_mut`, which clap documents for reuse; a unit test
checks that a reused tree answers like a fresh one, errors included). The same
cost was in ten tests of the `teapot` bin, all now under 0.5 s:

| test | before (loaded check) | after |
| --- | --- | --- |
| `cli::tests::the_cli_and_the_command_line_agree_on_every_help_example` | 148 s | 0.3 s |
| `guide::tests::every_example_and_workflow_step_parses_with_the_real_parser` | 148 s | 0.3 s |
| `tests::a_clap_error_reads_every_key_spelling_decoded` | 136 s | 0.3 s |
| `tests::a_clap_error_withholds_every_sensitive_value_in_every_form` | 126 s | 0.3 s |
| `tests::a_clap_error_reads_every_wrapped_key` | 118 s | 0.3 s |
| `tests::a_clap_error_masks_every_field_by_its_kind` | 116 s | 0.3 s |
| `tests::a_clap_error_withholds_every_container_value` | 99 s | 0.3 s |
| `guide::tests::every_guide_step_parses_and_names_a_command` | 66 s | 0.3 s |
| `tests::a_clap_error_never_repeats_a_userinfo_secret` | 61 s | 0.3 s |
| `tests::a_clap_error_withholds_every_part_of_a_value` | 55 s | 0.2 s |
| `cli::tests::every_command_help_has_an_example_a_workflow_and_json` | 48 s | 0.4 s |

The whole `teapot` bin suite went from 236 s to 1.1 s (`cargo nextest run -p
teapot --bin teapot`). A test that parses many lines with `Catalog::parse`
needs nothing special; one that renders help for many commands builds
`Catalog::command()` once, not once per command.

## check-all: check and the impersonate feature in one run (bn-2jvvh)

The owner, 2026-12-17: every worker whose change touches upstream, relay,
replay, challenge or clearance code ran `just check`, then `just
check-impersonate`: two clippy passes, two test builds and about 9,500 tests
twice, one after the other under the machine-wide check lock. With 5 or 6
workers the queue for the lock cost more than compiling.

All numbers: the workstation (64 cores), `CARGO_BUILD_JOBS=12`, under the
check lock, main at 733eba49c then 5ed2b60b8 (2026-12-17/18), with other
workers building (the load is the 1-minute load average at the start and the
end). Wall and CPU (user + sys of every process) from `/usr/bin/time`.

### What the feature changes

- **Dependencies.** `--features teapot/impersonate` adds wreq, tokio and
  BoringSSL, and changes the features of five shared dependencies (`bytes`,
  `futures-core`, `percent-encoding`, `smallvec`, `zstd-sys`). teapot-core
  depends on three of them, so every crate of ours and about 40 shared
  dependencies (url, idna, html5ever, rusqlite, mlua, ftui-*, ...) are built
  twice, once per feature set. The first `check-impersonate` in a workspace
  compiled 109 units (our 10 crates, BoringSSL, about 95 dependencies): 561 s,
  4,699 CPU-s. After that both sets sit in the target directory side by side
  and nothing of the dependencies is rebuilt.
- **Code.** 22 files use `cfg(feature = "impersonate")`, all in teapot-engine
  and teapot. With the feature every engine starts the impersonate backend
  (`engine.rs`), so every test that runs an engine (teapot-engine, teapot's
  CLI, teapot-lab, teapot-testbed, teapot-tui) runs other code. The packages
  that do not link teapot-impersonate (teapot-core, -store, -lua, -oob, -api,
  -test-support) differ only in those five dependencies' features.
- **Tests.** 9,503 tests without the feature, 9,639 with it: 137 exist only
  with it (teapot::cli 10, teapot-engine 6, teapot-engine::lab_transport 80,
  teapot-impersonate 39, teapot-impersonate::loopback_tls 2), 1 only without
  it (teapot::cli).
- **Where the time went, warm, no edit** (load 59 to 74): `check` 130 s
  (2,522 CPU-s), `check-impersonate` 94 s (2,562 CPU-s; clippy 0.3 s). The
  feature's suite split in two: the packages that link teapot-impersonate,
  5,931 tests, 102 s and 2,323 CPU-s; the rest, 3,708 tests, 20 s and 255
  CPU-s. After an edit, `check-impersonate` was clippy 44 to 56 s, then the
  test build 30 to 111 s, then the tests 89 to 98 s, all one after the other.
- **One target directory cannot run both.** Both test builds copy their
  `teapot` binary to `target/debug/teapot`, and the CLI tests run that path
  (`CARGO_BIN_EXE_teapot`, read from both `teapot::cli` binaries). Run side by
  side in one directory, one build's tests would run the other build's binary.

### What changed

- `just check-all` (`scripts/check.sh --impersonate`): the halves of `check`
  plus a third, side by side. lint (target/lint): fmt, clippy, then clippy
  with the feature (`just lint-impersonate`). test (target): as in `check`.
  test-impersonate (target/imp): `just test-impersonate`. On a pass the stamp
  `target/.check-ok` (it ran all of `check`) and
  `target/.check-impersonate-ok`, the same tree; any check removes both when
  it starts. `TEAPOT_CHECK=serial` runs the four one after the other.
- `just test-impersonate` runs `-E 'rdeps(teapot-impersonate)'`: the
  default-filter suite of every package that links teapot-impersonate,
  directly or through teapot-engine (teapot, teapot-engine,
  teapot-impersonate, teapot-lab, teapot-testbed, teapot-tui). It still builds
  with `--workspace`, so the features are those of the release build. It
  builds in target/imp (`TEAPOT_IMP_TARGET` overrides; CI sets `target`, so
  its cache and JUnit path are unchanged) and logs skips to
  `target/test-skips-impersonate.log`.
- `just check-impersonate` is clippy with the feature (in target/lint) and
  `test-impersonate`, the same directories as `check-all`, so either reuses
  the other's build.
- `just seed-refresh` also builds the feature's clippy (into lint/) and test
  build (into imp/). The seed is 4.4 GB instead of about 2.5 GB; a cold
  refresh took 1,108 s (clippy 196, tests 367, the feature's clippy 177, its
  tests 366).
- CI: the "impersonate feature" job also runs `just lint-impersonate`. Before,
  no CI job ran clippy with the feature (`lint` has no feature; the job ran
  only rustdoc on teapot-impersonate). The "impersonate tests" job runs the
  narrower `test-impersonate`; the 3,708 tests it no longer runs are in the
  test slices.
- `teapot-test-support pair::tests::beside_takes_a_new_port_when_the_other_address_holds_the_first`
  failed once in the first `check-all` (`the blocker: AddrInUse`): it bound
  a blocker at `127.0.0.2:P` with `expect`, and another test held that
  number. Another holder now counts as the blocker (that refusal is the one
  the test needs).

### The tests run with the feature, before and after

`cargo nextest list` with the feature, before (the whole workspace) and after
(`rdeps(teapot-impersonate)`): 9,639 and 5,931. Every one of the 137 tests
that exist only with the feature is in both. The 3,708 left out are
teapot-core 1,760, teapot-store 737, teapot-lua 775, teapot-api 261,
teapot-oob 100 and teapot-test-support 75; all 3,708 are in the default suite,
which `check-all` and CI still run. No test is new. Clippy with the feature
still covers the whole workspace.

### Before and after

A one-line change in teapot-engine (`const _: u32 = N;` appended to
`lib.rs`, a new N each round), rounds alternating, each round under its own
hold of the lock:

| Round | before: `check`, then `check-impersonate` | after: `check-all` |
|---|---|---|
| 1 | 143 + 164 = 308 s, 5,454 CPU-s (load 52 to 46) | 170 s, 5,282 CPU-s (33 to 106) |
| 2 | 122 + 172 = 294 s, 5,481 CPU-s (106 to 51) | 226 s, 5,454 CPU-s (51 to 115) |
| mean | 301 s, 5,468 CPU-s | 198 s, 5,368 CPU-s |

The halves of `check-all`: lint 164 and 215 s, test 167 and 226 s (build 31
and 53 s, tests 126 and 163 s), test-impersonate 170 and 214 s (build 40 and
54 s, tests 129 and 159 s). Wall under the lock: a third less. CPU: 2 % less,
within the noise. The 255 CPU-s of tests no longer run with the feature are
taken back by two suites at once, each test slower (126 to 163 s for a suite
that takes 93 s alone).

A new workspace, its first check of a change to the gated code:

| Start | wall | CPU |
|---|---|---|
| before: the old seed (no feature build), `check` then `check-impersonate` | 145 + 561 = 706 s | 7,555 CPU-s |
| no feature build in the seed, `check-all` (target/imp empty) | 589 s | 9,041 CPU-s |
| after: the new seed, `check-all` | 354 s (load 33 to 73) | 7,891 CPU-s |

Disk: a workspace after a first `check-all` held 51 GB (target/, lint/,
imp/, the incremental state of our crates three times over). A workspace that
ran `check` and `check-impersonate` held both test builds in target/ too
(this workspace: 50 GB in target/debug, 5 GB in target/lint).

Memory: three builds at once instead of two. The lock is still one check at
a time; `check-all` held the lock about 200 s where the pair held it 300 s.

### Rejected

- **cargo-hakari (a workspace-hack crate).** `cargo hakari generate` (0.9.39)
  made `teapot-hack` with 59 normal and 19 build dependencies, the five
  shared dependencies' features among them, and no tokio, wreq or BoringSSL
  (`default_workspace_dependency_tree_is_tokio_free` would still hold). Each
  build in a scratch worktree of its own target directory, 8 jobs:

  | Step | without | with |
  |---|---|---|
  | cold clippy | 217 s, 376 units | 261 s, 377 units |
  | then clippy with the feature (the second build) | 218 s, 110 units (11 ours) | 156 s, 56 units (6 ours) |
  | after a teapot-core change: clippy, then with the feature | 54 + 50 s; 40 + 48 s (10 + 10 of ours) | 66 + 51 s; 54 + 41 s (10 + 5 of ours) |
  | first `just lint-crates` | 935 s, 243 units (load 40) | 493 s, 71 units (load 21) |
  | second `just lint-crates` | 2 s, nothing rebuilt | 3 s, nothing rebuilt |

  Without hakari, `lint-crates` builds up to seven variants of a dependency
  (tempfile 7, scraper, html5ever, markup5ever and asupersync 6, ...), one per
  crate's own feature set, and our crates 47 times; the second run rebuilds
  nothing. With hakari the second build of a feature set shares our
  non-engine crates and most dependencies, but only within one target
  directory. `check-all` must build the two test sets in two directories (the
  `teapot` binary above), and the edit-to-check time is set by teapot-engine,
  which every feature set rebuilds: after a teapot-core change the clippy
  with the feature checked 5 crates instead of 10 in the same wall time. What
  hakari saves is a first build (covered by the seed) and a first
  `lint-crates` (an occasional recipe, not in `check`). Its cost: a generated
  crate, a dependency line in all 12 crates' manifests, `cargo hakari
  generate` after every dependency change, a verify step and one more tool
  in CI and for every worker. Not adopted. The generated patch was not kept
  in the repository.
- **Only the feature build.** The feature build compiles all but one
  `cfg(not(feature))` line and one test of the default build. But every
  engine in it starts the impersonate backend, the default build is what
  `cargo install` without features and CI's slices build, and a change that
  breaks only the default build would reach main untested. Not adopted.
- **Only the `cfg(feature)` tests with the feature.** The feature changes
  every engine (above), so the tests that start one run other code with it.
  Not adopted; the cut is at the packages that link teapot-impersonate.

### What the lead does differently

- A worker whose change touches the gated code runs `just check-all` instead
  of `just check`, and not `check` then `check-impersonate`.
- Merging such a change: `just check-all` once instead of the two recipes
  (the lead's merge script picks it when the workspace's justfile has it).
- `just seed-refresh` after this merges: until then a new workspace's first
  `check-all` builds the feature's dependencies itself (589 s above).
- The land script (`scripts/lead/land.sh`) reads `target/.check-ok` as
  before; `check-all` writes it.
