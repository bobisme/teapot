#!/usr/bin/env bash
# bn-2g72: run the enforcement tests against a real, pinned playpen
# (`just enforce-tests [PLAYPEN]`).
#
# The tests are found by NAME: every test whose name contains `real_playpen_`
# (the one naming rule, docs/limits.md). They are `#[ignore]`d, so `just check`
# and CI report them as skipped, never as passed. A guard test in the ordinary
# suite (crates/teapot/tests/cli/enforce_tests_guard.rs) fails when an ignored
# test whose reason mentions playpen does not follow the rule, so a new one
# cannot be left out of this run.
#
# Each of these tests FAILS when it cannot run (no playpen, no user
# namespaces, `playpen doctor` failing). This script checks the machine first
# and exits 2 with the reason, before it builds or runs anything.
#
# The playpen: with no argument, the pinned build below (PLAYPEN_REV, built
# once with `cargo install --locked` into target/playpen/<rev>). An argument
# names another playpen program to test instead; it is printed, so a run
# against something other than the pin is visible. TEAPOT_PLAYPEN from the
# caller's environment is ignored: the tests get the playpen this script chose.
#
# Env: PLAYPEN_GIT (default the public repository) to build the pin from a
# local clone, for example PLAYPEN_GIT=file://$HOME/src/playpen.
#
# Needs Linux, `unshare` and `ip`, unprivileged user and network namespaces,
# and what `playpen doctor` checks (nft, pasta, Landlock). Reaches nothing
# outside the machine: every test runs in its own private network namespace.
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2

RULE='real_playpen_'
# The pinned playpen: 0.2.0, origin/main of github.com/bobisme/playpen on
# 2026-12-02. It advertises pass-broker-v1 with the Hallpass revision teapot
# bundles (crates/teapot-engine/src/enforce/broker.rs). Bump it on purpose.
PLAYPEN_REV=998eefbf9162d841150ee325a26f05403918cd80
PLAYPEN_VERSION=0.2.0
PLAYPEN_GIT=${PLAYPEN_GIT:-https://github.com/bobisme/playpen.git}

die() {
    echo "enforce-tests: FAIL: $*" >&2
    exit 2
}

# --- The machine (hard failures: nothing is skipped) -----------------------
[ "$(uname -s)" = Linux ] || die "playpen runs only on Linux"
for tool in unshare ip sh; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool is not installed"
done
unshare -Urn true >/dev/null 2>&1 ||
    die "unprivileged user and network namespaces are refused (unshare -Urn fails; on Ubuntu 24.04+ AppArmor kernel.apparmor_restrict_unprivileged_userns=1 does this)"
[ -d "${XDG_RUNTIME_DIR:-}" ] || die "XDG_RUNTIME_DIR is not set to a directory"
command -v cargo-nextest >/dev/null 2>&1 || die "needs cargo-nextest: cargo install cargo-nextest --locked"

# --- The playpen -----------------------------------------------------------
if [ $# -gt 0 ]; then
    pp=$1
    case $pp in /*) ;; *) pp=$(command -v "$pp" || true) ;; esac
    [ -n "$pp" ] && [ -f "$pp" ] && [ -x "$pp" ] || die "no playpen at '$1'"
    echo "enforce-tests: playpen given on the command line, NOT the pin: $pp"
else
    root=$PWD/target/playpen/$PLAYPEN_REV
    pp=$root/bin/playpen
    if [ ! -x "$pp" ]; then
        echo "enforce-tests: building the pinned playpen $PLAYPEN_REV from $PLAYPEN_GIT"
        cargo install --locked --git "$PLAYPEN_GIT" --rev "$PLAYPEN_REV" \
            --root "$root" --target-dir "$PWD/target/playpen/build" playpen ||
            die "the pinned playpen $PLAYPEN_REV did not build from $PLAYPEN_GIT"
    fi
    shown=$("$pp" --version 2>&1) || die "$pp --version fails: $shown"
    [ "$shown" = "playpen $PLAYPEN_VERSION" ] ||
        die "$pp says '$shown', not 'playpen $PLAYPEN_VERSION' (delete target/playpen/$PLAYPEN_REV and rerun)"
    echo "enforce-tests: pinned playpen $PLAYPEN_VERSION ($PLAYPEN_REV): $pp"
fi
doctor=$("$pp" doctor --format json 2>&1) || die "$pp doctor fails on this machine: $doctor"
export TEAPOT_PLAYPEN=$pp

# --- The tests ---------------------------------------------------------------
mkdir -p target/enforce-tests
log="target/enforce-tests/run-$(date -u +%Y%m%dT%H%M%SZ).log"
echo "enforce-tests: running the ignored tests named *$RULE*, one at a time; log: $log"
# --no-tests=fail: a filter that matches nothing is a failure, not a pass.
cargo nextest run --workspace --locked --run-ignored only --no-tests fail \
    --test-threads 1 --no-fail-fast --status-level pass --final-status-level fail \
    -E "test(/$RULE/)" 2>&1 | tee "$log"
status=${PIPESTATUS[0]}
if [ "$status" -ne 0 ]; then
    echo "enforce-tests: FAIL (nextest exit $status; see above and $log)" >&2
    exit 1
fi
echo "enforce-tests: ok against $pp"
