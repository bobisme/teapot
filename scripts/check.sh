#!/bin/bash
# check.sh : `just check` (bn-2024). The same checks as `just lint` then `just test`
# (fmt --check, clippy -D warnings on all targets, the whole nextest suite, the
# doctests), and on success the stamp target/.check-ok.
#
# The stamp is one line: the tree of the working directory as `git add -A` would
# commit it (uncommitted and untracked files included, ignored ones not). It is
# removed when the check starts and written only when the check passed AND the
# tree was the same before and after it. scripts/lead/land.sh skips its own
# check when the tree it is about to merge is that tree.
#
# The two halves run side by side by default (TEAPOT_CHECK=parallel): clippy in
# target/lint, the tests in target. Their output is kept in target/check-logs/
# and printed whole when both are done, a failing half last. Both always run to
# the end; the check fails if either fails. TEAPOT_CHECK=serial: lint, then test.
set -uo pipefail

top=$(git rev-parse --show-toplevel) || exit 1
cd "$top" || exit 1
mode=${TEAPOT_CHECK:-parallel}
stamp="$top/target/.check-ok"
mkdir -p "$top/target"
rm -f "$stamp"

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

case "$mode" in
  serial)
    # lint, then test; stops at the first failure
    just lint && just test
    rc=$?
    ;;
  parallel)
    just _nextest || exit 1
    logs="$top/target/check-logs"
    mkdir -p "$logs"
    rm -f "$logs/lint.log" "$logs/test.log"
    set -m   # each half in its own process group, so an interrupt stops both whole
    pl=; pt=
    trap 'kill -TERM -- "-$pl" "-$pt" 2>/dev/null; wait; echo "check: interrupted, no stamp"; exit 130' INT TERM
    start=$SECONDS
    # clippy in its own target directory: cargo's build lock is per directory, so
    # the two builds do not wait for each other (notes/build-speed.md, bn-2024)
    ( t=$SECONDS; CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$top/target}/lint" just lint; r=$?
      echo "(lint: $((SECONDS - t)) s)"; exit $r ) >> "$logs/lint.log" 2>&1 &
    pl=$!
    ( t=$SECONDS; just test; r=$?; echo "(test: $((SECONDS - t)) s)"; exit $r ) >> "$logs/test.log" 2>&1 &
    pt=$!
    wait "$pl"; rl=$?
    wait "$pt"; rt=$?
    trap - INT TERM
    # each half whole, the failing one(s) last, then one line
    show() { echo "======== $1 ($2) ========"; cat "$logs/$1.log"; }
    for h in lint:$rl test:$rt; do [ "${h#*:}" = 0 ] && show "${h%%:*}" ok; done
    for h in lint:$rl test:$rt; do [ "${h#*:}" = 0 ] || show "${h%%:*}" FAILED; done
    word() { [ "$1" = 0 ] && echo ok || echo FAILED; }
    echo "check: lint $(word $rl), test $(word $rt), $((SECONDS - start)) s"
    rc=$(( rl != 0 || rt != 0 ))
    ;;
  *) echo "TEAPOT_CHECK: parallel (the default) or serial"; exit 2 ;;
esac

# bn-1ct1r: what this machine did not cover (the test half wrote the log).
echo "check: $(scripts/test-skips.sh report)"

if [ "$rc" = 0 ] && [ -n "$t0" ] && [ "$t0" = "$(wt_tree)" ]; then
  printf '%s\n' "$t0" > "$stamp"
  echo "check: passed; stamp target/.check-ok = $t0"
elif [ "$rc" = 0 ]; then
  echo "check: passed, but the files changed while it ran (or the tree could not be read): no stamp"
else
  echo "check: FAILED, no stamp"
fi
exit "$rc"
