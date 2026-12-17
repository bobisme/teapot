#!/usr/bin/env bash
# test-skips.sh report [LOG] (bn-1ct1r): one line counting the tests that
# skipped for the environment in the last test run, from the skip log that
# teapot_test_support::facility appends to (TEAPOT_SKIP_LOG; `just test`
# points it at target/test-skips.log and empties it first). Each log line is
# `<facility>\t<test>\t<why>`; a test that skipped twice (a retry) counts once.
#
#   tests skipped for the environment: 0
#   tests skipped for the environment: 3 (sshd 2, pty 1); see target/test-skips.log
#
# The skips are what this machine did not cover. CI fails them instead
# (TEAPOT_REQUIRE_ALL_TESTS=1, .github/workflows/ci.yml).
set -euo pipefail
top=$(cd "$(dirname "$0")/.." && pwd -P)
case "${1:-}" in
  report) ;;
  *) echo "usage: scripts/test-skips.sh report [LOG]" >&2; exit 2 ;;
esac
log=${2:-$top/target/test-skips.log}
if [ ! -s "$log" ]; then
  echo "tests skipped for the environment: 0"
  exit 0
fi
# unique (facility, test) pairs; then the count per facility
pairs=$(cut -f1,2 "$log" | sort -u)
total=$(printf '%s\n' "$pairs" | wc -l)
per=$(printf '%s\n' "$pairs" | cut -f1 | sort | uniq -c | sort -rn | awk '{printf "%s%s %s", (NR>1 ? ", " : ""), $2, $1}')
echo "tests skipped for the environment: $total ($per); see ${log#"$top"/}"
