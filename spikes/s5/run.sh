#!/usr/bin/env bash
# Wrapper so every test is one literal command:
#   ./run.sh NAME [lab] -- playpen-run-args... -- command...
# Writes stdout+stderr to scratch/NAME.out (and prints it); playpen's report
# goes to scratch/NAME-report.json via --report, added here.
set -u
. "$(dirname "$0")/env.sh"
name=$1; shift
lab=0; [ "${1:-}" = lab ] && { lab=1; shift; }
[ "${1:-}" = -- ] && shift
cd "$S5"
log="$SCR/$name.out"; : >"$log"
if [ $lab = 1 ]; then
  ./lab.sh "$PLAYPEN" run --report "$SCR/$name-report.json" "$@" >>"$log" 2>&1
else
  "$PLAYPEN" run --report "$SCR/$name-report.json" "$@" >>"$log" 2>&1
fi
echo "playpen exit=$?" >>"$log"
cat "$log"
python3 -I -c 'import json,sys; r=json.load(open(sys.argv[1])); print("REPORT outcome=%s exit=%s signal=%s stopped_by_pass=%s reason=%s dropped=%s" % (r["outcome"], r["exit_code"], r["signal"], r["stopped_by_pass"], r["stop_reason"], json.dumps(r["dropped"])))' "$SCR/$name-report.json" | tee -a "$log"
