#!/bin/sh
# nextest-test-owner.sh: the nextest setup script that names every test the
# owner of the `teapot` processes it starts (bn-1zne, .config/nextest.toml,
# crates/teapot-engine/src/test_owner.rs).
#
# It writes TEAPOT_TEST_OWNER=pgid to $NEXTEST_ENV only where pidfd_open
# works: a debug teapot given an owner it cannot watch with a pidfd refuses
# to run. It asks the kernel itself (pidfd_open on its own pid, syscall 434
# on every Linux architecture, through perl), in the same environment and
# seccomp filter the tests run in, so it agrees with
# test_owner::pidfd_supported(). Anywhere it does not work (an old kernel, a
# filter, no perl, not Linux) it warns once and sets nothing, so the tests
# run as they did before bn-1zne (the Drop guards are all there is).
#
# TEAPOT_TEST_PIDFD_PROBE=ok|fail forces the probe's answer (tests of this
# script: crates/teapot/tests/cli/owner_watch.rs).
set -eu

probe() {
  case "${TEAPOT_TEST_PIDFD_PROBE:-}" in
    ok) return 0 ;;
    fail) why="forced by TEAPOT_TEST_PIDFD_PROBE"; return 1 ;;
  esac
  if [ "$(uname -s)" != Linux ]; then
    why="not Linux"
    return 1
  fi
  if ! command -v perl >/dev/null 2>&1; then
    why="no perl to probe it"
    return 1
  fi
  # `$$ + 0`: syscall() passes a string as a pointer, and $$ alone is one.
  if why=$(perl -e 'syscall(434, $$ + 0, 0) >= 0 or die "$!\n"' 2>&1); then
    return 0
  fi
  why="pidfd_open: ${why:-failed}"
  return 1
}

why=
if probe; then
  echo "TEAPOT_TEST_OWNER=pgid" >> "$NEXTEST_ENV"
else
  echo "test-owner: pidfd_open unavailable ($why): test processes are not tied to their test; leaked engines possible" >&2
fi
