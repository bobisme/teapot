#!/usr/bin/env bash
# Runs "$@" (normally `playpen run ...`) inside a private, unprivileged lab
# network namespace that has a dummy interface d0 with 10.99.0.1/24 (the
# address pasta copies into the sandbox) and a dummy d1 with 10.99.1.1/32
# (the origin's address, reached through pasta), plus spike 1's TLS origin on
# 10.99.1.1:8443. Nothing in the lab can reach the real network, and the
# namespace, interface and origin vanish when this script exits.
#
#   ./lab.sh <command...>     e.g. ./lab.sh "$PLAYPEN" run --pass lab.pass.toml -- ...
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
exec unshare -Urn --kill-child "$here/lab-inner.sh" "$@"
