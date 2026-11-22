#!/usr/bin/env bash
# Stops what notes/m4-exit/world.sh started, by the PIDs it recorded in
# $ROOT/pids, and removes the runtime directory. Kills nothing else: no
# pattern matching, no other project's engine.
#
#   notes/m4-exit/teardown.sh          # stop; keep $ROOT (the evidence)
#   CLEAN=1 notes/m4-exit/teardown.sh  # stop and remove $ROOT

set -uo pipefail

WS=$(cd "$(dirname "$0")/../.." && pwd)
ROOT="$WS/target/scratch/${M4X_WORLD:-m4-exit}"
BIN="$WS/target/release/teapot"
PIDS="$ROOT/pids"
[ -f "$PIDS" ] || { echo "nothing recorded in $PIDS" >&2; exit 0; }

RUN=$(sed -n 's/^run //p' "$PIDS")
ENGINE=$(sed -n 's/^engine //p' "$PIDS")

alive() { [ -n "$1" ] && [ -d "/proc/$1" ] && ! grep -q ') Z ' "/proc/$1/stat" 2>/dev/null; }

# The engine: a clean stop through its own project first.
if [ -n "$RUN" ] && [ -d "$RUN" ]; then
    env -i PATH="/usr/bin:/bin" HOME="$ROOT/home" TERM=xterm NO_COLOR=1 \
        XDG_RUNTIME_DIR="$RUN" XDG_DATA_HOME="$ROOT/data" \
        XDG_STATE_HOME="$ROOT/state" XDG_CONFIG_HOME="$ROOT/config" \
        XDG_CACHE_HOME="$ROOT/cache" \
        "$BIN" proxy stop --timeout 10 --project "$ROOT/p" || true
fi
if [ "$ENGINE" != unknown ] && alive "$ENGINE"; then
    # Only if the recorded PID is still our engine (its cwd or args name ROOT).
    if tr '\0' ' ' <"/proc/$ENGINE/cmdline" | grep -qF "$ROOT"; then
        kill "$ENGINE" 2>/dev/null
        sleep 2
        alive "$ENGINE" && kill -9 "$ENGINE" 2>/dev/null
    fi
fi

for name in testbed counter; do
    pid=$(sed -n "s/^$name //p" "$PIDS")
    if alive "$pid"; then
        kill "$pid" 2>/dev/null
        for _ in $(seq 20); do alive "$pid" || break; sleep 0.1; done
        alive "$pid" && kill -9 "$pid" 2>/dev/null
    fi
    alive "$pid" && echo "$name ($pid) still running" >&2 || echo "$name ($pid) stopped"
done

[ -n "$RUN" ] && [ -d "$RUN" ] && rm -rf "$RUN"
mv "$PIDS" "$PIDS.stopped"
if [ "${CLEAN:-0}" = 1 ]; then
    rm -rf "$ROOT"
fi
echo "torn down"
