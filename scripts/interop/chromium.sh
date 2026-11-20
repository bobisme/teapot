#!/bin/sh
# Interoperability runs with a real headless Chromium (bn-3mn, plan 14).
#
# The curl, Python, Node and Bun runs are ordinary tests and run in CI
# (`just check`: crates/teapot/tests/cli/interop.rs). The Chromium runs are
# manual, because they need:
#   - a Chromium: Playwright's Chrome for Testing (~/.cache/ms-playwright, or
#     $PLAYWRIGHT_BROWSERS_PATH) or one on PATH. Nothing is downloaded;
#   - unprivileged user, network, PID and mount namespaces (`unshare -Urnpm`).
#     The runs happen in a private network so Chromium's own requests to
#     Google cannot leave the machine, and the browser's sandbox must start
#     there; teapot never turns it off. Hosted Ubuntu runners restrict
#     unprivileged user namespaces with AppArmor, so the browser sandbox does
#     not start there;
#   - for the playpen run, TEAPOT_PLAYPEN naming a playpen whose `doctor`
#     passes (nft, pasta, Landlock).
#
# The private-network run also measures the browser's own background
# requests (bn-2bfz): a minute idle and every page above, with each request to
# a host the test did not navigate to listed in the log ("the browser's own
# requests") and checked to be refused on the session's listener, tagged
# browser-own, never dialled. Its results are the measurement behind
# crates/teapot-engine/src/browser/own_traffic.rs. To measure another
# Chromium, point PLAYWRIGHT_BROWSERS_PATH at a directory holding only it.
#
# Usage: scripts/interop/chromium.sh [PLAYPEN]
# Writes the log, which names the Chromium build used, to
# target/interop/chromium-<UTC time>.log.
set -eu
cd "$(dirname "$0")/../.."
if [ $# -gt 0 ]; then
    TEAPOT_PLAYPEN=$1
    export TEAPOT_PLAYPEN
fi
mkdir -p target/interop
log="target/interop/chromium-$(date -u +%Y%m%dT%H%M%SZ).log"
set +e
cargo test -p teapot --test cli --locked interop_lab::real -- --ignored --nocapture --test-threads=1 >"$log" 2>&1
status=$?
set -e
cat "$log"
echo "log: $log"
grep -E '^(Chromium used|SKIP)' "$log" || true
exit "$status"
