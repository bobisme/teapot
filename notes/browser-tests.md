# The real-browser tests (`just browser-tests`)

bn-1z1b. Some tests drive a real headless Chromium. They are `#[ignore]`d: they need a
browser, take 2 to 100 s each, and two need a private network namespace. `just check` and the
main CI run none of them, so `just browser-tests` runs them, and the M5 exit (bn-1vd4) runs it.
A test nobody runs guards nothing: on 2026-11-22 one was found failing on main by accident
(bn-2xy6).

## What it runs

Every test whose name contains `real_chromium_` and is `#[ignore]`d (`scripts/browser-tests.sh`,
through `cargo nextest run --run-ignored only -E 'test(/real_chromium_/)'`), one at a time. It
prints nextest's own output (the log is `target/browser-tests/run-<UTC time>.log`) and then a
summary table, one row per test, built from nextest's **JUnit report**
(`target/nextest/browser/junit.xml`, the `browser` profile in `.config/nextest.toml`) by
`scripts/browser-tests-verdict.sh`. The count and the verdict are never read from nextest's
text (bn-2g45: the first nightly run passed 14 of 14 and still failed, because on a CI runner
nextest's text carries colour codes and the plain-text count read 0). The verdict script is
tested on committed JUnit reports (`crates/teapot/tests/cli/browser_tests_verdict.rs`, in
`just check`): all passed, a failure, no test matched (the drift message), a test that cannot
run here, a run that died, no report. The report's own total must equal its rows, so a change
in nextest's format fails the run instead of passing it.

"cannot run here" counts the tests the recipe itself left out of the run with `not test(...)`
because the machine lacks what they need (see below); a test that ran and passed is never
counted there. On the hosted runner it is always `real_chromium_under_playpen` (no playpen), and
that is right.

**The naming rule:** an ignored test that needs a real browser is named `real_chromium_...`.
There is no list to keep. A guard test in the ordinary suite
(`crates/teapot/tests/cli/browser_tests_guard.rs`, so `just check` runs it) reads every
`#[ignore = "reason"]` in `crates/` and fails when the reason mentions a browser (chrom,
playwright, browser) and the test name does not follow the rule. An ignored helper whose reason
starts `a role of` is run by its parent test and is exempt. An `#[ignore]` with no reason also
fails the guard. The only rename in bn-1z1b: `ca::tests::real_clients_accept_leaves_for_a_name_and_a_bare_ip`
became `real_chromium_and_curl_accept_leaves_for_a_name_and_a_bare_ip` (its reason mentions
Chromium; with `TEAPOT_CHROME` set it drives chrome-headless-shell, which the recipe sets from
Playwright's install when present).

## Rules the recipe keeps

- Headless, sandbox on. No test passes `--no-sandbox` (or any sandbox-off switch):
  `browser.rs` and `interop.rs` assert the argv holds none, and the config refuses one.
- Loopback only, or the test's own private user+network namespace (`unshare -Urn...`, only
  loopback up). No sudo, no change to the system.
- No Chromium installed: the recipe exits 2 at once and says what to install. Never a silent skip.
- A test whose machine needs are missing is reported `cannot run here: <test>: <reason>` and the
  run exits 1, unless `BROWSER_TESTS_ALLOW_UNSUPPORTED=1`. The two cases: the private-network lab
  needs unprivileged user, network, PID and mount namespaces; `real_chromium_under_playpen`
  needs a working playpen (`TEAPOT_PLAYPEN`, else `playpen` in `PATH`; `doctor` must pass). The
  recipe also sets `TEAPOT_BROWSER_TESTS=1`, under which the two lab tests fail instead of
  printing `SKIP` and passing.
- It needs: Chromium (Playwright's `~/.cache/ms-playwright`, or on `PATH`), cargo-nextest,
  `unshare` and `ip` (util-linux, iproute2), `curl`.

## How long

About 5 to 6 minutes with a warm build, one test at a time (bn-2xy6 measured: 96 s, 41 s, 41 s,
21 s, 12 s, 11 s, 7 s, 7 s and the rest under 5 s each). The build adds a few minutes cold.

## Where it runs

- **The M5 exit** (bn-1vd4): the checklist runs `just browser-tests` and records its summary.
- **Nightly CI, on demand:** `.github/workflows/browser-tests.yml` (schedule plus
  `workflow_dispatch`, never on a push, not part of `CI ok`). See the workflow's comments for
  what is and is not known about the hosted runner: Ubuntu runners may restrict unprivileged
  user namespaces (AppArmor), so the job probes first, lifts the restriction for its own
  ephemeral VM only if needed, and fails with a clear message if user namespaces still do not
  work. A red nightly run is a real signal: a test failed, or the runner changed.
- By hand: `just browser-tests` on a workstation.

## When one fails

1. Read the failing test's output in the log (`target/browser-tests/run-*.log`), and rerun just
   it: `cargo nextest run -p teapot --test cli --run-ignored only --no-capture -E 'test(=<name>)'`
   (set `TEAPOT_BROWSER_TESTS=1`, and `TEAPOT_PLAYPEN` for the playpen test).
2. Decide: a product regression, a newer Chromium doing something new (the Chromium build is in
   the lab's log; `PLAYWRIGHT_BROWSERS_PATH` picks another), or a test that miscounts. bn-2xy6 is
   the worked example (a test counted a page-initiated request as the browser's own call).
3. File a bone for it (containment failures are urgent) with the test name and the log. Do not
   mark the test `#[ignore]` away or loosen it to turn the run green.
