#!/usr/bin/env bash
# Runs INSIDE playpen. Starts spike 1's proxy on loopback, then Chromium
# through it, driven over --remote-debugging-pipe by cdp.py: load URL, then
# stay open SECS seconds so background traffic after start-up is counted.
# Chromium's own sandbox stays on (no --no-sandbox anywhere).
#
#   chrome-inside.sh OUTDIR URL SECS [extra Chromium flags...]
# Env: EXTRA_ROOT=origin CA for the lab; HEADED=1 drops --headless;
#      FLAGSET=name of a flag array in flags.sh.
set -u
. "$(dirname "$0")/env.sh"
out=$1 url=$2 secs=$3
shift 3
# FLAGSET=NAME prepends the array NAME from flags.sh to the extra flags.
if [ -n "${FLAGSET:-}" ]; then
  . "$S5/flags.sh"
  eval 'set -- "${'"$FLAGSET"'[@]}" "$@"'
fi
mkdir -p "$out"
rm -f "$out/spike-ca.pem"
SPIKE_LOG_DIAL=1 SPIKE_LOG_ERRORS=1 "$S1/proxy" --listen 127.0.0.1:18080 --admin 127.0.0.1:18081 \
  --ca-out "$out/spike-ca.pem" ${EXTRA_ROOT:+--extra-root "$EXTRA_ROOT"} 2>"$out/proxy.log" &
ppid=$!
for _ in $(seq 100); do [ -s "$out/spike-ca.pem" ] && break; sleep 0.05; done
# Trust the spike CA by SPKI pin only: base64(sha256(SubjectPublicKeyInfo)).
pin=$(openssl x509 -in "$out/spike-ca.pem" -pubkey -noout | openssl pkey -pubin -outform der |
  openssl dgst -sha256 -binary | base64)
echo "spki pin: $pin"
prof=$(mktemp -d "$SCR/profile.XXXXXX")
mode=(--headless=new --disable-gpu)
[ "${HEADED:-0}" = 1 ] && mode=()
base=("${mode[@]}" --user-data-dir="$prof" --proxy-server=http://127.0.0.1:18080
  --ignore-certificate-errors-spki-list="$pin")
echo "chrome flags: ${base[*]} $*"

(
  sleep 6
  echo "chromium processes inside playpen (6 s in):"
  for p in $(pgrep -f "^$CHROME_BIN"); do
    t=$(tr '\0' ' ' <"/proc/$p/cmdline" | grep -o -m1 -- '--type=[a-z-]*' | head -1)
    case $t in --type=utility) t=--type=$(tr '\0' ' ' <"/proc/$p/cmdline" | grep -o -- '--utility-sub-type=[a-zA-Z.]*' | sed 's/.*=//;s/\.mojom//');; esac
    [ -n "$t" ] || t=--type=browser
    printf '  pid=%-4s %-22s seccomp=%s no_new_privs=%s %s %s %s\n' "$p" "${t#--type=}" \
      "$(awk '/^Seccomp:/{print $2}' "/proc/$p/status")" "$(awk '/^NoNewPrivs:/{print $2}' "/proc/$p/status")" \
      "$(readlink "/proc/$p/ns/pid")" "$(readlink "/proc/$p/ns/net")" "$(readlink "/proc/$p/ns/user")"
  done
  echo "  this shell: $(readlink /proc/self/ns/pid) $(readlink /proc/self/ns/net) $(readlink /proc/self/ns/user)"
) &
watcher=$!
python3 -I "$S5/cdp.py" "$CHROME" "$url" "$secs" "${base[@]}" "$@" 2>"$out/chrome.log"
echo "cdp.py exit=$?"
wait "$watcher"
curl -s http://127.0.0.1:18081/stats >"$out/stats.json"
echo "proxy stats: $(cat "$out/stats.json")"
echo "proxy CONNECT targets (count host:port result):"
sed -n 's/^dial \([^ ]*\) .*\(resolve FAILED\|connected\|FAILED\).*/\1 \2/p' "$out/proxy.log" |
  sort | uniq -c | sed 's/^/  /'
kill "$ppid"; wait "$ppid" 2>/dev/null
# The throwaway profile stays in scratch/ (git-ignored) for inspection.
exit 0
