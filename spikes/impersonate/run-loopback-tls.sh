#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

port="${1:-38443}"
proxy_port="${2:-38444}"
scratch=$(mktemp -d)
server_pid=""
proxy_pid=""
cleanup() {
    if [[ -n "$server_pid" ]]; then
        kill "$server_pid" 2>/dev/null || true
        wait "$server_pid" 2>/dev/null || true
    fi
    if [[ -n "$proxy_pid" ]]; then
        kill "$proxy_pid" 2>/dev/null || true
        wait "$proxy_pid" 2>/dev/null || true
    fi
    rm -rf "$scratch"
}
trap cleanup EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
    -subj '/CN=sni.test' -addext 'subjectAltName=DNS:sni.test' \
    -keyout "$scratch/key.pem" -out "$scratch/cert.pem" >/dev/null 2>&1

openssl s_server -accept "127.0.0.1:$port" \
    -cert "$scratch/cert.pem" -key "$scratch/key.pem" \
    -alpn 'h2,http/1.1' -www -tlsextdebug -trace >"$scratch/server.log" 2>&1 &
server_pid=$!

for _ in {1..50}; do
    if grep -q 'ACCEPT' "$scratch/server.log"; then
        break
    fi
    sleep 0.05
done
grep -q 'ACCEPT' "$scratch/server.log"

nc -l -n 127.0.0.1 "$proxy_port" >"$scratch/proxy.log" 2>&1 &
proxy_pid=$!
sleep 0.05
kill -0 "$proxy_pid"

ua='Mozilla/5.0 (X11; Linux x86_64; rv:151.0) Gecko/20100101 Firefox/151.0'
env \
    HTTP_PROXY="http://127.0.0.1:$proxy_port" \
    HTTPS_PROXY="http://127.0.0.1:$proxy_port" \
    ALL_PROXY="http://127.0.0.1:$proxy_port" \
    http_proxy="http://127.0.0.1:$proxy_port" \
    https_proxy="http://127.0.0.1:$proxy_port" \
    all_proxy="http://127.0.0.1:$proxy_port" \
    NO_PROXY='' \
    no_proxy='' \
    strace -f -e trace=network -o "$scratch/strace.log" \
    target/release/impersonate fetch https sni.test "127.0.0.1:$port" \
    host-is-separate.example / "$ua" >"$scratch/client.log"

grep -q 'status=200 resolver_calls=1 worker=teapot-impersonate-tokio' "$scratch/client.log"
grep -q 'TLS client extension "server name"' "$scratch/server.log"
grep -q 'sni.test' "$scratch/server.log"
grep -q 'TLS client extension "application layer protocol negotiation"' "$scratch/server.log"
grep -q 'ALPN protocols advertised by the client: http/1.1' "$scratch/server.log"
grep -q 'ALPN protocols selected: http/1.1' "$scratch/server.log"
grep -q 'extension_type=application_layer_protocol_negotiation(16)' "$scratch/server.log"
if grep -Eq '(^|[^[:alnum:]/])h2([^[:alnum:]/]|$)' "$scratch/server.log"; then
    echo 'HTTP/1-only client unexpectedly advertised or negotiated h2:' >&2
    grep -Ei 'h2|application layer protocol negotiation|http/1.1' "$scratch/server.log" >&2
    exit 1
fi
kill -0 "$proxy_pid"
if [[ -s "$scratch/proxy.log" ]]; then
    echo 'unchecked proxy listener received request bytes' >&2
    exit 1
fi

if grep -Eq 'sin_port=htons\(53\)|:53[^0-9]' "$scratch/strace.log"; then
    echo 'unexpected DNS traffic in strace' >&2
    exit 1
fi

connects=$(grep 'connect(' "$scratch/strace.log" || true)
if [[ -z "$connects" ]]; then
    echo 'no connect syscall captured' >&2
    exit 1
fi
if grep 'connect(' "$scratch/strace.log" | grep -Fv "sin_port=htons($port)"; then
    echo 'unexpected connect target in strace' >&2
    exit 1
fi

mkdir -p artifacts
cp "$scratch/client.log" artifacts/loopback-client.log
cp "$scratch/server.log" artifacts/loopback-server.log
cp "$scratch/strace.log" artifacts/loopback-strace.log

printf 'PASS: SNI=sni.test, ALPN=http/1.1-only (h2 server-capable), address=127.0.0.1:%s, DNS=none, ambient_proxy=ignored\n' "$port"
printf 'Evidence copied to spikes/impersonate/artifacts/ (gitignored).\n'

