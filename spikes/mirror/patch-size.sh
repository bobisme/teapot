#!/usr/bin/env bash
# Lines the fork adds to rustls, by file: patch-size.sh < rustls.patch
set -euo pipefail
awk '
  function report() {
    if (file) printf "%-30s +%-4d -%-3d comments or empty %d\n", file, add, del, soft
    all += add; gone += del; softs += soft; add = del = soft = 0
  }
  /^--- / { next }
  /^\+\+\+ / { report(); file = substr($2, 3); next }
  /^\+/ { add++; line = substr($0, 2); gsub(/^ +/, "", line); if (line == "" || line ~ /^\/\//) soft++ }
  /^-/ { del++ }
  END { report(); printf "%-30s +%-4d -%-3d comments or empty %d\n", "all", all, gone, softs }
'
