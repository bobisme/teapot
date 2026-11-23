#!/usr/bin/env bash
set -euo pipefail

rustc=$1
shift
crate=unknown
previous=""
for argument in "$@"; do
    if [[ "$previous" == "--crate-name" ]]; then
        crate=$argument
        break
    fi
    previous=$argument
done

exec /usr/bin/time -f "$crate %M" -a -o "$RUSTC_RSS_LOG" "$rustc" "$@"

