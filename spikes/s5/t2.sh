#!/usr/bin/env bash
# Item 2, run on the HOST. Starts spike 1's proxy under playpen with a
# control socket at SOCKDIR/ctl.sock and its TCP listener on 0.0.0.0:18080,
# then, from the host, connects to the control socket and exchanges a line,
# and tries the proxy's TCP listener. Variants:
#   exposed   SOCKDIR=$XDG_RUNTIME_DIR/teapot-s5-ctl, passed with --expose
#   hidden    same directory, not exposed (the runtime dir is private inside)
#   home      SOCKDIR=scratch/ctl-home (under $HOME), not exposed
set -u
. "$(dirname "$0")/env.sh"
variant=$1
case $variant in
  exposed|hidden) dir="$XDG_RUNTIME_DIR/teapot-s5-ctl" ;;
  home) dir="$SCR/ctl-home" ;;
  *) echo "variant?"; exit 2 ;;
esac
mkdir -p -m 700 "$dir"; rm -f "$dir/ctl.sock" "$dir/host.sock"
expose=(); [ "$variant" = exposed ] && expose=(--expose "$dir")
out="$SCR/t2-$variant"; mkdir -p "$out"

# A host-side socket in the same directory, to check the other direction
# (sandbox -> host) at the same time.
python3 -I - "$dir/host.sock" <<'PY' &
import socket, sys, os
s = socket.socket(socket.AF_UNIX); s.bind(sys.argv[1]); s.listen(4); s.settimeout(8)
try:
    c, _ = s.accept(); c.sendall(b"hello from host\n"); c.close()
except Exception as e:
    pass
os.unlink(sys.argv[1])
PY
hpid=$!

"$PLAYPEN" run --pass "$S5/web.pass.toml" "${expose[@]}" --report "$out/report.json" -- \
  bash -c '
    echo "inside: ls of the socket dir: $(ls -la "$1" 2>&1 | tr "\n" " ")"
    echo "inside: connect to the host socket: $(python3 -I -c "import socket,sys; s=socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); print(s.recv(100))" "$1/host.sock" 2>&1 | tail -1)"
    exec "$2/proxy" --listen 0.0.0.0:18080 --admin 127.0.0.1:18081 --control "$1/ctl.sock"
  ' _ "$dir" "$S1" >"$out/playpen.log" 2>&1 &
ppid=$!
for _ in $(seq 60); do [ -S "$dir/ctl.sock" ] && break; sleep 0.1; done
sleep 0.5
echo "host: socket path: $(ls -la "$dir/ctl.sock" 2>&1)"
echo "host: control exchange: $(python3 -I -c '
import socket, sys, time
t = time.monotonic()
s = socket.socket(socket.AF_UNIX); s.settimeout(3)
s.connect(sys.argv[1]); s.sendall(b"ping from host\n")
print(repr(s.recv(200)), "in %.1f ms" % ((time.monotonic() - t) * 1000))
' "$dir/ctl.sock" 2>&1 | tail -1)"
for a in 127.0.0.1 172.16.0.35; do
  echo "host: TCP connect to the proxy at $a:18080: $(python3 -I -c '
import socket, sys
try:
    socket.create_connection((sys.argv[1], 18080), timeout=3).close(); print("CONNECTED")
except Exception as e:
    print(type(e).__name__, e)
' "$a")"
done
# Stop the sandbox through playpen (SIGTERM is forwarded to the command).
kill -TERM "$ppid"; wait "$ppid"; echo "playpen exit=$?"
kill "$hpid" 2>/dev/null; wait "$hpid" 2>/dev/null
cat "$out/playpen.log"
rm -f "$dir/ctl.sock" "$dir/host.sock"; rmdir "$dir" 2>/dev/null
echo "host: listeners on 18080 afterwards: $(ss -Hltn 'sport = :18080' | wc -l)"
