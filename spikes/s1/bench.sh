#!/usr/bin/env bash
# Spike-1 load test: teapot spike proxy vs mitmdump, same origin, same oha load shapes.
# Usage: [PROXY_EXTRA="--no-platform-reactor"] [MITM=0] [CACHE_MODES="on off"] [TAG=x] ./bench.sh [workers] [n] [conns]
#        (run from spikes/s1 after `cargo build --release`)
# Loopback only. Leaves no process running (trap).
set -euo pipefail
cd "$(dirname "$0")"
WORKERS=${1:-4}
N=${2:-10000}
C=${3:-50}
OUT=scratch/bench-w${WORKERS}${TAG:+-$TAG}
read -r -a EXTRA <<<"${PROXY_EXTRA:-}"
mkdir -p "$OUT"
S=$PWD/scratch
OPORT=19443 PPORT=18080 APORT=18081 MPORT=18090
pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap cleanup EXIT

target/release/origin --listen "127.0.0.1:$OPORT" --listen "[::1]:$OPORT" --ca-out "$S/origin-ca.pem" --body 1024 >"$OUT/origin.log" 2>&1 &
pids+=($!)
sleep 0.5
URL="https://localhost:$OPORT/"

stats() { curl -s "http://127.0.0.1:$APORT/stats"; echo; }

load() { # name proxy cacert extra-oha-args...
  local name=$1 proxy=$2 ca=$3; shift 3
  oha --no-tui -n 500 -c "$C" -x "$proxy" --cacert "$ca" "$@" "$URL" --output-format quiet >/dev/null 2>&1 # warm-up
  oha --no-tui -n "$N" -c "$C" -x "$proxy" --cacert "$ca" "$@" "$URL" --output-format json >"$OUT/$name.json"
  python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); s=d["summary"]; p=d["latencyPercentiles"]; print(f"{sys.argv[2]:<28} rps={s["requestsPerSec"]:9.1f} ok={s["successRate"]*100:6.2f}% p50={p["p50"]*1000:7.2f}ms p99={p["p99"]*1000:7.2f}ms", d.get("statusCodeDistribution"))' "$OUT/$name.json" "$name"
}

for cache in ${CACHE_MODES:-on off}; do
  flag=(); [[ $cache == off ]] && flag=(--no-cert-cache)
  target/release/proxy --listen 127.0.0.1:$PPORT --admin 127.0.0.1:$APORT --workers "$WORKERS" \
    --ca-out "$S/ca.pem" --extra-root "$S/origin-ca.pem" "${flag[@]}" "${EXTRA[@]}" >"$OUT/proxy-cache-$cache.log" 2>&1 &
  ppid=$!; pids+=($ppid)
  sleep 0.5
  echo "== teapot spike proxy, workers=$WORKERS, cert cache $cache, pid $ppid"
  head -1 "$OUT/proxy-cache-$cache.log"
  echo "baseline: $(stats)"
  load "spike-keepalive-cache-$cache" "http://127.0.0.1:$PPORT" "$S/ca.pem"
  sleep 1; echo "after keep-alive: $(stats)"
  load "spike-newconn-cache-$cache" "http://127.0.0.1:$PPORT" "$S/ca.pem" --disable-keepalive
  sleep 1; echo "after new-conn:   $(stats)"
  kill "$ppid"; wait "$ppid" 2>/dev/null || true
done

[[ ${MITM:-1} == 0 ]] && exit 0
echo "== mitmdump"
rm -rf "$S/mitm-conf"; mkdir -p "$S/mitm-conf"
~/.local/bin/mitmdump -q --listen-host 127.0.0.1 -p $MPORT --set confdir="$S/mitm-conf" \
  --set ssl_verify_upstream_trusted_ca="$S/origin-ca.pem" >"$OUT/mitmdump.log" 2>&1 &
mpid=$!; pids+=($mpid)
for _ in $(seq 50); do [[ -f $S/mitm-conf/mitmproxy-ca-cert.pem ]] && break; sleep 0.2; done
sleep 1
load "mitmdump-keepalive" "http://127.0.0.1:$MPORT" "$S/mitm-conf/mitmproxy-ca-cert.pem"
load "mitmdump-newconn" "http://127.0.0.1:$MPORT" "$S/mitm-conf/mitmproxy-ca-cert.pem" --disable-keepalive
# The mitmdump binary is a launcher; measure the process that owns the listening socket too.
for p in $mpid $(pgrep -P $mpid); do
  echo "mitmdump pid $p ($(cat /proc/$p/comm)): $(grep -E 'VmHWM|VmRSS' /proc/$p/status | tr -s ' \t\n' ' ') fds=$(ls /proc/$p/fd | wc -l)"
done
