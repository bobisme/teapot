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
# Env: PLAYWRIGHT_BROWSERS_PATH (default ~/.cache/ms-playwright), TEAPOT_PLAYPEN
# (default: `playpen` in PATH), BROWSER_TESTS_ALLOW_UNSUPPORTED=1.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

RULE='real_chromium_'

die() {
    echo "browser-tests: $*" >&2
    exit 2
}

# --- A Chromium (hard failure: no browser, no run) -------------------------
pw="${PLAYWRIGHT_BROWSERS_PATH:-${HOME:-}/.cache/ms-playwright}"
chromium_found=
shopt -s nullglob
# The newest Playwright revision (as teapot's discovery picks it), unless one is on PATH.
for c in $(printf '%s\n' "$pw"/chromium-*/chrome-linux64/chrome "$pw"/chromium-*/chrome-linux/chrome | sort -V); do
    [ -x "$c" ] && chromium_found=$c
done
for n in chromium chromium-browser google-chrome google-chrome-stable chrome brave-browser microsoft-edge; do
    command -v "$n" >/dev/null 2>&1 && chromium_found=$(command -v "$n")
done
[ -n "$chromium_found" ] || die "no Chromium found. Install one: \`npx playwright install chromium chromium-headless-shell\` (into $pw), or put chromium on PATH. Nothing was run."
echo "browser-tests: Chromium: $chromium_found"
command -v cargo-nextest >/dev/null 2>&1 || die "needs cargo-nextest: cargo install cargo-nextest --locked"

# The chrome-headless-shell the CA test also drives, when Playwright has one.
for s in "$pw"/chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell; do
    [ -x "$s" ] && export TEAPOT_CHROME=$s
done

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

filter="test(/$RULE/)"
for u in "${unsupported[@]+"${unsupported[@]}"}"; do
    filter="$filter and not test(~${u%%|*})"
done

# A test that finds its machine unfit must fail, not print SKIP and pass.
export TEAPOT_BROWSER_TESTS=1

mkdir -p target/browser-tests
log="target/browser-tests/run-$(date -u +%Y%m%dT%H%M%SZ).log"
echo "browser-tests: running tests named *$RULE* (ignored ones), one at a time; log: $log"
cargo nextest run --workspace --locked --run-ignored only --test-threads 1 --no-fail-fast \
    --status-level pass --final-status-level fail -E "$filter" 2>&1 | tee "$log"
status=${PIPESTATUS[0]}

echo
echo "=== browser-tests summary ==="
rows=$(grep -E '^ +[A-Z]+ +\[ *[0-9.]+s\] +\( *[0-9]+/[0-9]+\)' "$log" | sed 's/^ */  /' | sort -u -k5)
printf '%s\n' "$rows"
ran=$(printf '%s\n' "$rows" | grep -c '^  PASS' || true)
for u in "${unsupported[@]+"${unsupported[@]}"}"; do
    echo "  cannot run here: ${u%%|*}: ${u#*|}"
done
echo "  (nextest exit $status; $ran passed; ${#unsupported[@]} cannot run here)"

if [ "$status" -eq 0 ] && [ "$ran" -eq 0 ]; then
    echo "browser-tests: FAIL: no test matched *$RULE*; the rule and the tests have drifted apart" >&2
    exit 1
fi
if [ "$status" -ne 0 ]; then
    echo "browser-tests: FAIL: a test failed (see above; notes/browser-tests.md)" >&2
    exit 1
fi
if [ "${#unsupported[@]}" -gt 0 ]; then
    if [ "${BROWSER_TESTS_ALLOW_UNSUPPORTED:-}" = 1 ]; then
        echo "browser-tests: ok, but ${#unsupported[@]} test(s) cannot run here (BROWSER_TESTS_ALLOW_UNSUPPORTED=1)"
        exit 0
    fi
    echo "browser-tests: FAIL: ${#unsupported[@]} test(s) cannot run here; set BROWSER_TESTS_ALLOW_UNSUPPORTED=1 to accept that" >&2
    exit 1
fi
echo "browser-tests: ok"
