#!/bin/bash
# check.sh [--impersonate] : `just check` (bn-2024), or with --impersonate
# `just check-all` (bn-2jvvh). The same checks as `just lint` then `just test`
# (fmt --check, clippy -D warnings on all targets, the whole nextest suite, the
# doctests), and on success the stamp target/.check-ok.
#
# --impersonate adds the checks of the release feature set (bn-28v3), as
# `just check-impersonate` runs them: clippy with `--features
# teapot/impersonate` (in the lint half, after the plain clippy) and a third
# half, `just test-impersonate` (the feature's tests, in target/imp). One run
# instead of `just check` then `just check-impersonate`: the three halves
# overlap (notes/build-speed.md, "check-all").
#
# The stamp is one line: the tree of the working directory as `git add -A` would
# commit it (uncommitted and untracked files included, ignored ones not). It is
# removed when the check starts and written only when the check passed AND the
# tree was the same before and after it. scripts/lead/land.sh skips its own
# check when the tree it is about to merge is that tree. --impersonate also
# writes target/.check-impersonate-ok (the same line) when it passed; any check
# removes both when it starts.
#
# The halves run side by side by default (TEAPOT_CHECK=parallel): clippy in
# target/lint, the tests in target, the feature's tests in target/imp (its own
# directory: both test builds copy their `teapot` binary to <target>/debug/teapot,
# which the CLI tests run, so in one directory one build would replace the
# binary the other build's tests are running). Their output is kept in
# target/check-logs/ and printed whole when all are done, a failing half last.
# All halves always run to the end; the check fails if any fails.
# TEAPOT_CHECK=serial: lint, then test (then the feature's lint and tests).
set -uo pipefail

imp=0
case "${1:-}" in
  "") ;;
  --impersonate) imp=1 ;;
  *) echo "usage: scripts/check.sh [--impersonate]" >&2; exit 2 ;;
esac

top=$(git rev-parse --show-toplevel) || exit 1
cd "$top" || exit 1
mode=${TEAPOT_CHECK:-parallel}
stamp="$top/target/.check-ok"
stamp_imp="$top/target/.check-impersonate-ok"
mkdir -p "$top/target"
rm -f "$stamp" "$stamp_imp"

# The tree of the working directory (lock.sh's wt_tree, unchanged): a private copy
# of the index, everything added to it, written as a tree. The real index is untouched.
wt_tree() {
  local idx t rc
  idx="$top/target/.stamp-index.$$"
  cp "$(git rev-parse --git-path index)" "$idx" 2>/dev/null || return 1
  t=$(GIT_INDEX_FILE="$idx" git add -A >/dev/null 2>&1 && GIT_INDEX_FILE="$idx" git write-tree)
  rc=$?
  rm -f "$idx"
  [ "$rc" = 0 ] && printf '%s\n' "$t"
}

t0=$(wt_tree) || t0=

# The lint half: fmt and clippy, then (--impersonate) clippy with the feature.
# Both clippy runs, even when the first fails, so one run shows every failure.
lint_half() {
  local r
  just lint; r=$?
  if [ "$imp" = 1 ]; then
    just lint-impersonate || r=1
  fi
  return "$r"
}

case "$mode" in
  serial)
    # lint, then test; stops at the first failure
    lint_half && just test && { [ "$imp" = 0 ] || just test-impersonate; }
    rc=$?
    ;;
  parallel)
    just _nextest || exit 1
    logs="$top/target/check-logs"
    mkdir -p "$logs"
    rm -f "$logs/lint.log" "$logs/test.log" "$logs/test-impersonate.log"
    set -m   # each half in its own process group, so an interrupt stops all of them whole
    pl=; pt=; pi=
    trap 'kill -TERM -- "-$pl" "-$pt" ${pi:+"-$pi"} 2>/dev/null; wait; echo "check: interrupted, no stamp"; exit 130' INT TERM
    start=$SECONDS
    # clippy in its own target directory: cargo's build lock is per directory, so
    # the builds do not wait for each other (notes/build-speed.md, bn-2024)
    ( t=$SECONDS; export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$top/target}/lint"; lint_half; r=$?
      echo "(lint: $((SECONDS - t)) s)"; exit $r ) >> "$logs/lint.log" 2>&1 &
    pl=$!
    ( t=$SECONDS; just test; r=$?; echo "(test: $((SECONDS - t)) s)"; exit $r ) >> "$logs/test.log" 2>&1 &
    pt=$!
    halves="lint test"
    if [ "$imp" = 1 ]; then
      # `just test-impersonate` builds in target/imp itself
      ( t=$SECONDS; just test-impersonate; r=$?; echo "(test-impersonate: $((SECONDS - t)) s)"; exit $r ) \
        >> "$logs/test-impersonate.log" 2>&1 &
      pi=$!
      halves="$halves test-impersonate"
    fi
    wait "$pl"; rl=$?
    wait "$pt"; rt=$?
    ri=0
    [ -n "$pi" ] && { wait "$pi"; ri=$?; }
    trap - INT TERM
    # each half whole, the failing one(s) last, then one line
    code() { case "$1" in lint) echo "$rl" ;; test) echo "$rt" ;; *) echo "$ri" ;; esac; }
    show() { echo "======== $1 ($2) ========"; cat "$logs/$1.log"; }
    for h in $halves; do [ "$(code "$h")" = 0 ] && show "$h" ok; done
    for h in $halves; do [ "$(code "$h")" = 0 ] || show "$h" FAILED; done
    word() { [ "$1" = 0 ] && echo ok || echo FAILED; }
    line="lint $(word $rl), test $(word $rt)"
    [ "$imp" = 1 ] && line="$line, test-impersonate $(word $ri)"
    echo "check: $line, $((SECONDS - start)) s"
    rc=$(( rl != 0 || rt != 0 || ri != 0 ))
    ;;
  *) echo "TEAPOT_CHECK: parallel (the default) or serial"; exit 2 ;;
esac

# bn-1ct1r: what this machine did not cover (the test halves wrote the logs).
echo "check: $(scripts/test-skips.sh report)"
[ "$imp" = 1 ] && echo "check (impersonate): $(scripts/test-skips.sh report "$top/target/test-skips-impersonate.log")"

if [ "$rc" = 0 ] && [ -n "$t0" ] && [ "$t0" = "$(wt_tree)" ]; then
  printf '%s\n' "$t0" > "$stamp"
  echo "check: passed; stamp target/.check-ok = $t0"
  if [ "$imp" = 1 ]; then
    printf '%s\n' "$t0" > "$stamp_imp"
    echo "check: the impersonate feature passed too; stamp target/.check-impersonate-ok = $t0"
  fi
elif [ "$rc" = 0 ]; then
  echo "check: passed, but the files changed while it ran (or the tree could not be read): no stamp"
else
  echo "check: FAILED, no stamp"
fi
exit "$rc"
