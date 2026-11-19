#!/usr/bin/env bash
# Runs inside playpen: logs when it starts and every signal it receives, with
# a timestamp, and ignores SIGTERM so playpen's SIGKILL is what ends it.
log=$1
echo "$(date +%s.%N) start pid=$$" >>"$log"
trap 'echo "$(date +%s.%N) got SIGTERM (ignored)" >>"$log"' TERM
trap 'echo "$(date +%s.%N) got SIGHUP" >>"$log"' HUP
while :; do sleep 0.1; done
