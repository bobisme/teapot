#!/usr/bin/env bash
# Items 5 and 6, runs INSIDE playpen (web pass: example.com's two addresses,
# tcp/443). Nothing here reaches a listed destination; every packet below is
# dropped inside the sandbox, so no traffic leaves the machine.
set -u
. "$(dirname "$0")/env.sh"
out="$SCR/t5"; mkdir -p "$out"; rm -f "$out/spike-ca.pem"

echo "--- 5: deliberate stray requests straight from curl / bash"
curl -sS --max-time 5 -o /dev/null http://192.0.2.99:8080/ -w 'curl 192.0.2.99:8080 http=%{http_code} time=%{time_total}s\n'
curl -sS --max-time 5 -o /dev/null https://104.20.23.154:8443/ -w 'curl 104.20.23.154:8443 http=%{http_code} time=%{time_total}s\n'
echo x 2>&1 >/dev/udp/203.0.113.5/53 && echo "udp send to 203.0.113.5:53 returned ok"

echo "--- 6: connect(2) errors and timing, Python (blocking socket)"
python3 -I - <<'PY'
import socket, time, errno
for host, port in [("192.0.2.50", 443), ("104.20.23.154", 8443), ("2001:db8::1", 443), ("104.20.23.154", 443)]:
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_STREAM); s.settimeout(10)
    t = time.monotonic()
    try:
        s.connect((host, port)); r = "CONNECTED (listed destination)"
    except OSError as e:
        r = f"errno={e.errno} ({errno.errorcode.get(e.errno)}) {e.strerror}"
    print(f"connect {host}:{port}: {r} in {(time.monotonic()-t)*1000:.2f} ms")
    s.close()
PY

echo "--- 6: what spike 1's proxy (asupersync TcpStream::connect) sees"
SPIKE_LOG_DIAL=1 SPIKE_LOG_ERRORS=1 "$S1/proxy" --listen 127.0.0.1:18080 --admin 127.0.0.1:18081 \
  --ca-out "$out/spike-ca.pem" 2>"$out/proxy.log" &
ppid=$!
for _ in $(seq 100); do [ -s "$out/spike-ca.pem" ] && break; sleep 0.05; done
for url in https://192.0.2.50/ https://104.20.23.154:8443/ "https://[2001:db8::1]/"; do
  curl -sS -o /dev/null -x http://127.0.0.1:18080 --cacert "$out/spike-ca.pem" "$url" \
    -w "curl via proxy $url: http=%{http_code} time=%{time_total}s\n" 2>&1
done
sleep 0.2; kill "$ppid"; wait "$ppid" 2>/dev/null
grep -E '^(dial|conn error)' "$out/proxy.log"
