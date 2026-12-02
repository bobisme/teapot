#!/usr/bin/env bash
# test-tmp.sh CMD [ARG...]: run CMD with the tests' scratch on disk (bn-1nnn).
#
# The tests keep their projects, stores and sockets under TMPDIR. On the
# workstation /tmp is tmpfs: RAM, often 75 % full with swap full while several
# workers run, and there the stores failed with SQLite "disk I/O error" and
# "Disk quota exceeded" (os error 122). So the test recipes run under this
# script, which points TMPDIR at this checkout's target/tmp (on disk, one per
# workspace, gone with `cargo clean`). Nothing in it is deleted here: tempfile
# removes what a test made, and another run of this checkout may be using it.
#
# Sockets: a test's control socket is TMPDIR/.tmpXXXXXX/run/teapot/<project
# key>/control.sock, 74 bytes more than TMPDIR, and a Unix socket path holds
# at most 107 bytes. target/tmp is too long for that in a maw workspace (49
# bytes: 123 in all) and on a CI runner (42). So TMPDIR is a SHORT symlink to
# target/tmp: /tmp/tp-<10 hex of the directory's path> (18 bytes; sockets at
# 92). The symlink is made once per checkout and checked on every run (ours,
# pointing here). Tests that canonicalize a socket directory (the long
# spelling) keep using test_support::short_tempdir, a small directory in /tmp.
set -euo pipefail
[ $# -gt 0 ] || { echo "usage: scripts/test-tmp.sh CMD [ARG...]" >&2; exit 2; }

top=$(cd "$(dirname "$0")/.." && pwd -P)
dir=$top/target/tmp
mkdir -p "$dir"
link=/tmp/tp-$(printf '%s' "$dir" | sha256sum | cut -c1-10)
if [ "$(readlink "$link" 2>/dev/null)" != "$dir" ]; then
    # A new link renamed over the old one, so a test of a run already going
    # never sees the name missing.
    ln -sfn "$dir" "$link.$$"
    mv -fT "$link.$$" "$link" 2>/dev/null || rm -f "$link.$$"
fi
if [ ! -L "$link" ] || [ "$(stat -c %u "$link")" != "$(id -u)" ] ||
    [ "$(readlink "$link")" != "$dir" ]; then
    echo "test-tmp: $link is not this user's symlink to $dir; remove it and rerun" >&2
    exit 2
fi
export TMPDIR=$link

# fsync: free on tmpfs, about 6 ms a call on this disk under load (a store test
# went from 4 s to 116 s). scripts/test-nofsync.c makes it free again, as it
# was; built once per checkout, with the C compiler if there is one (without
# one, the tests run as they are, only slower). TEAPOT_TEST_FSYNC=1: real
# fsync (to inject fsync faults with strace).
if [ "${TEAPOT_TEST_FSYNC:-}" != 1 ]; then
    src=$top/scripts/test-nofsync.c
    lib=$top/target/test-nofsync/libtest-nofsync.so
    if [ ! -f "$lib" ] || [ "$src" -nt "$lib" ]; then
        mkdir -p "${lib%/*}"
        if command -v cc >/dev/null 2>&1 &&
            cc -O2 -shared -fPIC -o "$lib.$$" "$src" 2>/dev/null; then
            mv -f "$lib.$$" "$lib"
        else
            echo "test-tmp: could not build $lib; the tests run with real fsync (slower)" >&2
        fi
    fi
    [ -f "$lib" ] && export LD_PRELOAD="$lib${LD_PRELOAD:+ $LD_PRELOAD}"
fi
exec "$@"
