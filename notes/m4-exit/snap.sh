#!/bin/sh
# snap.sh AGENT FILE: wait for a stable screen, save it to FILE (trailing
# spaces trimmed), print it without blank rows. As in the M2 exit.
vessel wait "$1" --stable 400 --timeout 15 >/dev/null 2>&1
vessel snapshot "$1" | sed 's/[[:space:]]*$//' >"$2"
grep -v '^[[:space:]│]*$' "$2"
