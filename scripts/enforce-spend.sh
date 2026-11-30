#!/bin/sh
# enforce-spend.sh [PLAYPEN] : the bn-ppz acceptance test that needs a real
# playpen, run by hand (automated tests never start one).
#
# A real hallpass spend (default state directory) inside playpen, in the unprivileged
# lab namespace of bn-wzw: the engine's production allocator reserves one
# unit, and the test checks from outside that the ledger beside the pass
# recorded the block and that the witness was written under the run's own
# $XDG_STATE_HOME/hallpass.
#
# Needs Linux, unprivileged user and network namespaces (`unshare -Urn true`
# must work), `ip`, and playpen: give its path as the first argument, or set
# TEAPOT_PLAYPEN, or have it in PATH. Reaches nothing outside the machine;
# leaves nothing running. Exit 0 means the criterion is met.
set -eu
if [ $# -gt 0 ]; then
    TEAPOT_PLAYPEN=$1
    export TEAPOT_PLAYPEN
fi
cd "$(dirname "$0")/.."
exec cargo test -p teapot --test cli --locked \
    enforce_spend::a_real_spend_inside_playpen_writes_the_ledger_and_the_witness \
    -- --exact --ignored --nocapture --test-threads=1
