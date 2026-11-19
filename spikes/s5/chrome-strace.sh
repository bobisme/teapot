#!/usr/bin/env bash
# Stand-in for the Chromium binary (CHROME=.../chrome-strace.sh) that records
# every connect/sendto/sendmsg of every Chromium process, including ones to
# loopback, which playpen's drop counter does not see.
. "$(dirname "$0")/env.sh"
exec strace -f -qq -e trace=connect,sendto,sendmsg,sendmmsg -e signal=none \
  -o "$SCR/strace-chrome.log" "$CHROME_BIN" "$@"
