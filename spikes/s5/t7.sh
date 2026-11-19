#!/usr/bin/env bash
# Item 7, run on the HOST: what the sandboxed process sees when the pass is
# revoked, and when the pass's window ends. The command is sigwatch.sh, which
# logs every signal with a timestamp and ignores SIGTERM.
#   t7.sh revoke | expire
set -u
. "$(dirname "$0")/env.sh"
what=$1
pass="$SCR/t7-$what.pass.toml"
log="$SCR/t7-$what.sig.log"
: >"$log"
if [ "$what" = expire ]; then
  until_ts=$(date -u -d '+8 seconds' +%Y-%m-%dT%H:%M:%SZ)
else
  until_ts=2026-11-20T06:00:00Z
fi
sed -e "s/^valid_until = .*/valid_until = $until_ts/" -e 's/^id = .*/id = "teapot-s5-t7"/' \
  "$S5/web.pass.toml" >"$pass"
chmod 600 "$pass"
"$PLAYPEN" run --pass "$pass" --report "$SCR/t7-$what-report.json" -- "$S5/sigwatch.sh" "$log" \
  >"$SCR/t7-$what.out" 2>&1 &
ppid=$!
sleep 3
if [ "$what" = revoke ]; then
  # Edit in place (same inode), as an owner would.
  python3 -I -c 'import sys; p=sys.argv[1]; t=open(p).read().replace("revoked = false", "revoked = true\nrevoked_reason = \"spike 5 revocation test\""); open(p,"w").write(t)' "$pass"
  echo "$(date +%s.%N) host: pass edited to revoked = true" >>"$log"
else
  # Timestamped at the window end itself, so the times below are relative to it.
  echo "$(date -d "$until_ts" +%s).000000000 host: window ends ($until_ts)" >>"$log"
fi
wait "$ppid"
rc=$?
echo "$(date +%s.%N) host: playpen exited $rc" >>"$log"
python3 -I - "$log" <<'PY'
import sys
lines = sorted((l.split(" ", 1) for l in open(sys.argv[1]).read().splitlines()), key=lambda x: float(x[0]))
t0 = next(float(t) for t, m in lines if m.startswith("host:"))
for t, m in lines:
    print(f"{float(t) - t0:+8.3f} s  {m}")
PY
cat "$SCR/t7-$what.out"
python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); print({k: r[k] for k in ("outcome","exit_code","signal","stopped_by_pass","stopped_by_until","stop_reason","playpen_exit_status")})' "$SCR/t7-$what-report.json"
