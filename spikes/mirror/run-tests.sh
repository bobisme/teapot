#!/usr/bin/env bash
# Builds, then runs the tests in a network namespace that has only loopback:
# gnutls-serv listens on every interface, and nothing may reach the internet.
#
#   run-tests.sh [arguments of cargo test]
set -euo pipefail
cd "$(dirname "$0")"
nice cargo test --offline --no-run
exec unshare -Urn sh -c 'ip link set lo up && exec cargo test --offline "$@"' sh "$@"
