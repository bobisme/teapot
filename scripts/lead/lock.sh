#!/bin/sh
# lock.sh <command...> : run a heavy build in one of five slots (64 cores; three
# made a dozen workers queue: the owner, 2026-11-21, asked for faster iteration).
# Slot 1 is the old single lock, so workers using plain flock still count.
# A merge check (called from land.sh, which is itself serialized) has a slot
# of its own, so merges do not wait behind workers' builds.
#
# The stamp target/.check-ok that land.sh reads is written by `just check`
# itself now (scripts/check.sh, bn-2024), however it is run.
locks=${TEAPOT_LOCK_DIR:-/tmp/claude-1000}
mkdir -p "$locks" || exit 1
L=$locks/teapot-build.lock
case "$(ps -o args= -p "$PPID" 2>/dev/null)" in
  *land.sh*) exec 9>>"$L.land"; flock 9; "$@"; exit $? ;;
esac
while :; do
  for s in "$L" "$L.2" "$L.3" "$L.4" "$L.5"; do
    exec 9>>"$s"
    if flock -n 9; then "$@"; exit $?; fi
    exec 9>&-
  done
  sleep 5
done
