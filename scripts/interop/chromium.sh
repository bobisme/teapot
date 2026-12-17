#!/bin/sh
# Interoperability runs with a real headless Chromium (bn-3mn, plan 14).
#
# `just check` runs the interop and m6_http2_interop CLI tests. A client that
# is not installed skips its case with a SKIPPED-ENV line (bn-1ct1r). The
# HTTP/2 qualification requires every client case (3/3): install curl built
# with HTTP/2, Python with httpx and h2, and Node with node:http2, then run:
#   TEAPOT_HTTP2_INTEROP_REQUIRE_ALL=1 cargo test -p teapot --test cli --locked m6_http2_interop -- --nocapture
# (TEAPOT_REQUIRE_ALL_TESTS=1, as in CI, requires them too, and the five
# HTTP/1.1 clients of `interop`, Bun included.)
# The Chromium runs cover both legs with HTTP/1.1 in the WebSocket lab and
# with HTTP/2 in the focused lab. They require:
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
# Set TEAPOT_BROWSER_TESTS=1 to fail if a Chromium case cannot run.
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
grep -E '^(Chromium used|Chromium interop verified|SKIP)' "$log" || true
exit "$status"
