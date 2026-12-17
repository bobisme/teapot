#!/usr/bin/env bash
# bn-1z1b: run the ignored real-browser tests (`just browser-tests`).
#
# The tests are found by NAME, not by a list: every test whose name contains
# `real_chromium_` (the one naming rule, notes/browser-tests.md). A guard test in
# the ordinary suite (crates/teapot/tests/cli/browser_tests_guard.rs) fails when
# an `#[ignore]`d test whose reason mentions a browser does not follow the rule,
# so a new real-browser test cannot be left out of this run.
#
# Rules: a headless Chromium with its sandbox ON (no test passes `--no-sandbox`);
# loopback only, or the test's own private network namespace. No sudo, no system
# change. No Chromium installed: the run fails at once, naming what is missing.
# A test whose machine needs are missing (unprivileged user namespaces, playpen)
# is reported as "cannot run here: <reason>" and the run exits 1, unless
# BROWSER_TESTS_ALLOW_UNSUPPORTED=1. Nothing passes silently by skipping.
#
# The count and the verdict are scripts/browser-tests-verdict.sh (tested in
# crates/teapot/tests/cli/browser_tests_verdict.rs on committed JUnit fixtures).
#
# Env: PLAYWRIGHT_BROWSERS_PATH (default ~/.cache/ms-playwright), TEAPOT_PLAYPEN
# (default: `playpen` in PATH), BROWSER_TESTS_ALLOW_UNSUPPORTED=1,
# BROWSER_TESTS_CHROMIUM=/abs/path/to/chrome (bn-3lki): the browser to test, which
# wins over every browser on PATH (the nightly names Playwright's build with it).
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

RULE='real_chromium_'

die() {
    echo "browser-tests: $*" >&2
    exit 2
}

# --- A Chromium (hard failure: no browser, no run) -------------------------
if [[ ${PLAYWRIGHT_BROWSERS_PATH:-} == /* ]]; then
    pw=$PLAYWRIGHT_BROWSERS_PATH
elif [[ ${HOME:-} == /* ]]; then
    pw=$HOME/.cache/ms-playwright
else
    pw=
fi
chromium_found=
shopt -s nullglob
if [ -n "${BROWSER_TESTS_CHROMIUM:-}" ]; then
    # Named explicitly (bn-3lki). Teapot's discovery takes the first of its names
    # (chromium first) from an absolute PATH directory before Playwright's cache,
    # and the tests inherit PATH, so a `chromium` link in a directory at the front
    # of PATH makes the named browser the one they find, whatever else is installed.
    case $BROWSER_TESTS_CHROMIUM in /*) ;; *) die "BROWSER_TESTS_CHROMIUM must be an absolute path, got: $BROWSER_TESTS_CHROMIUM" ;; esac
    [ -f "$BROWSER_TESTS_CHROMIUM" ] && [ -x "$BROWSER_TESTS_CHROMIUM" ] || die "BROWSER_TESTS_CHROMIUM is not an executable file: $BROWSER_TESTS_CHROMIUM. Nothing was run."
    chromium_found=$BROWSER_TESTS_CHROMIUM
    mkdir -p "$PWD/target/browser-tests/bin"
    ln -sfn "$BROWSER_TESTS_CHROMIUM" "$PWD/target/browser-tests/bin/chromium"
    export PATH="$PWD/target/browser-tests/bin:$PATH"
else
    # Ask the engine's Rust discovery implementation using this process's environment.
    if ! chromium_found=$(cargo run --quiet --locked -p teapot-engine --example browser-discover); then
        die "teapot browser discovery failed (see cargo diagnostics above); nothing was run."
    fi
fi
[ -n "$chromium_found" ] || die "teapot browser discovery returned no path; nothing was run."
echo "browser-tests: Chromium: $chromium_found"
command -v cargo-nextest >/dev/null 2>&1 || die "needs cargo-nextest: cargo install cargo-nextest --locked"

# The chrome-headless-shell the CA test also drives, when Playwright has one.
if [ -n "$pw" ]; then
    for s in "$pw"/chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell; do
        [ -x "$s" ] && export TEAPOT_CHROME=$s
    done
fi

# --- What this machine cannot run (reported, never skipped silently) -------
unsupported=()   # "test-name-substring|reason"
netns_why=
for tool in unshare ip; do
    command -v "$tool" >/dev/null 2>&1 || netns_why="$tool is not installed"
done
if [ -z "$netns_why" ] && ! unshare -Urnpm --fork --mount-proc true >/dev/null 2>&1; then
    netns_why="unprivileged user, network, PID and mount namespaces are refused (unshare -Urnpm fails; on Ubuntu 24.04+ AppArmor kernel.apparmor_restrict_unprivileged_userns=1 does this)"
fi
if [ -n "$netns_why" ]; then
    unsupported+=("real_chromium_in_a_private_network|$netns_why")
    unsupported+=("real_chromium_http2_in_a_private_network|$netns_why")
fi
playpen_why=$netns_why
if [ -z "$playpen_why" ]; then
    pp="${TEAPOT_PLAYPEN:-$(command -v playpen || true)}"
    if [ -z "$pp" ]; then
        playpen_why="no playpen: set TEAPOT_PLAYPEN or put playpen in PATH"
    elif ! "$pp" doctor --format json >/dev/null 2>&1; then
        playpen_why="$pp doctor fails"
    else
        export TEAPOT_PLAYPEN=$pp
    fi
fi
if [ -n "$playpen_why" ]; then
    unsupported+=("real_chromium_under_playpen|$playpen_why")
fi

# bn-1ct1r: the headed-browser test needs a display; without one it is
# reported here, not skipped (the test itself fails under TEAPOT_BROWSER_TESTS).
if [ -z "${DISPLAY:-}" ] && [ -z "${WAYLAND_DISPLAY:-}" ]; then
    unsupported+=("real_chromium_headed_session_passes_the_sandbox_gate_before_its_first_request|no DISPLAY or WAYLAND_DISPLAY for a headed browser")
fi

filter="test(/$RULE/)"
for u in "${unsupported[@]+"${unsupported[@]}"}"; do
    filter="$filter and not test(~${u%%|*})"
done

# A test that finds its machine unfit must fail, not print SKIP and pass
# (teapot_test_support::facility reads it as TEAPOT_REQUIRE_ALL_TESTS).
export TEAPOT_BROWSER_TESTS=1

mkdir -p target/browser-tests
log="target/browser-tests/run-$(date -u +%Y%m%dT%H%M%SZ).log"
# The result is read from the JUnit report of the `browser` profile
# (.config/nextest.toml), not from the text below, which a CI runner colours (bn-2g45).
junit=target/nextest/browser/junit.xml
rm -f "$junit"
echo "browser-tests: running tests named *$RULE* (ignored ones), one at a time; log: $log"
# bn-1nnn: TMPDIR on disk (scripts/test-tmp.sh), as for every test recipe.
scripts/test-tmp.sh cargo nextest run --workspace --locked --features teapot/impersonate --profile browser --run-ignored only --test-threads 1 --no-fail-fast \
    --status-level pass --final-status-level fail -E "$filter" 2>&1 | tee "$log"
status=${PIPESTATUS[0]}

cannot=()
for u in "${unsupported[@]+"${unsupported[@]}"}"; do
    cannot+=("${u%%|*}: ${u#*|}")
done
scripts/browser-tests-verdict.sh "$junit" "$status" "${cannot[@]+"${cannot[@]}"}"
