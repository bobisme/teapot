#!/usr/bin/env bash
# Item 1, runs INSIDE playpen (lab namespace): proxy resolves a pinned name
# through the system resolver; a client in the same sandbox uses it.
set -u
. "$(dirname "$0")/env.sh"
out="$SCR/t1"; mkdir -p "$out"; rm -f "$out/spike-ca.pem"
echo "--- /etc/hosts:"; cat /etc/hosts
echo "--- getent hosts origin.s5.test: $(getent hosts origin.s5.test; echo "exit=$?")"
echo "--- getent hosts example.com: $(getent hosts example.com; echo "exit=$?")"
echo "--- ip -br addr:"; ip -br addr
SPIKE_LOG_DIAL=1 SPIKE_LOG_ERRORS=1 "$S1/proxy" --listen 127.0.0.1:18080 --admin 127.0.0.1:18081 \
  --ca-out "$out/spike-ca.pem" ${EXTRA_ROOT:+--extra-root "$EXTRA_ROOT"} 2>"$out/proxy.log" &
ppid=$!
for _ in $(seq 100); do [ -s "$out/spike-ca.pem" ] && break; sleep 0.05; done
for url in "$@"; do
  echo "--- curl through the proxy: $url"
  rm -f "$out/body"; curl -sS -o "$out/body" -x http://127.0.0.1:18080 --cacert "$out/spike-ca.pem" "$url" \
    -w 'http=%{http_code} bytes=%{size_download} time=%{time_total}s\n'
  head -c 120 "$out/body"; echo
done
sleep 0.2; kill "$ppid"; wait "$ppid" 2>/dev/null
echo "--- proxy log:"; cat "$out/proxy.log"
