#!/usr/bin/env bash
# Inside the lab namespace (root in a user namespace mapped to the caller).
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
scr="$here/scratch"
s1="$here/../s1/target/release"
ip link set lo up
ip link add d0 type dummy
ip addr add 10.99.0.1/24 dev d0
ip link set d0 up
# The origin's address sits on a second interface: pasta copies every address
# of the default-route interface (d0) into the sandbox, which would make
# 10.99.1.1 local inside the sandbox instead of reaching the origin.
ip link add d1 type dummy
ip addr add 10.99.1.1/32 dev d1
ip link set d1 up
ip route add default via 10.99.0.254 dev d0 onlink
"$s1/origin" --listen 10.99.1.1:8443 --ca-out "$scr/origin-ca.pem" --name origin.s5.test \
  2>>"$scr/origin.log" &
opid=$!
trap 'kill "$opid" 2>/dev/null; wait "$opid" 2>/dev/null || true' EXIT
for _ in $(seq 50); do [ -s "$scr/origin-ca.pem" ] && break; sleep 0.05; done
# Back to the caller's own uid for playpen (it refuses to run as root).
unshare -U --map-user=1000 --map-group=1000 "$@"
