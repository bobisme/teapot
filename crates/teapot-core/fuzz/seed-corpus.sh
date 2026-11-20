#!/usr/bin/env bash
# Fills fuzz/corpus/<target>/ from tests/corpus/{heads,bodies,regress}/ (bn-24k).
#
# The corpus directory is gitignored, so this is how a fresh checkout gets its
# seeds. Safe to run again: it overwrites its own files (names are
# <target>-<kind>-<method>-<source file>) and removes nothing else, so inputs
# the fuzzer found stay. Needs bash and coreutils only, not cargo.
#
# Every target but filter_parse and serialize takes a control byte first (see
# each target's docs); `roundtrip` and `raw` take two. A seed is the control
# bytes, then the file. Responses are seeded once per method they can answer
# (GET, HEAD, CONNECT, POST), requests once.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
src="$here/../tests/corpus"
out="$here/corpus"

# put <target> <name> <control bytes as printf escapes> <file>
put() {
    local dest="$out/$1/$2"
    mkdir -p "$out/$1"
    { printf "$3"; cat "$4"; } >"$dest"
}

count=0
for dir in heads bodies regress; do
    [ -d "$src/$dir" ] || continue
    for file in "$src/$dir"/*.http "$src/$dir"/*.bin; do
        [ -f "$file" ] || continue
        base=$(basename "$file")
        name="$dir-$base"
        case "$base" in
            resp_*) response=1 ;;
            *) response=0 ;;
        esac
        if [ "$response" = 0 ]; then
            # control: bit 0 = response, 1 = small limits, 4 = proxy, 5 = close
            put head "head-req-$name" '\x00' "$file"
            put head "head-req-small-$name" '\x02' "$file"
            put framing "framing-req-$name" '\x00' "$file"
            put framing "framing-req-small-$name" '\x02' "$file"
            put chunked "chunked-$name" '\x00' "$file"
            for control in 00 10 20 02; do
                put roundtrip "roundtrip-req-$control-$name" "\\x$control\\x03" "$file"
                put raw "raw-req-$control-$name" "\\x$control\\x03" "$file"
            done
        else
            put head "head-resp-$name" '\x01' "$file"
            put head "head-resp-small-$name" '\x03' "$file"
            for method in 0 1 2 3; do
                # control: bit 0 = response, bits 2-3 = method, bit 5 = close
                m=$(printf '\\x%02x' $((1 | method << 2)))
                s=$(printf '\\x%02x' $((3 | method << 2)))
                c=$(printf '\\x%02x' $((1 | method << 2 | 32)))
                put framing "framing-resp$method-$name" "$m" "$file"
                put framing "framing-resp$method-small-$name" "$s" "$file"
                put roundtrip "roundtrip-resp$method-$name" "$m\\x03" "$file"
                put roundtrip "roundtrip-resp$method-close-$name" "$c\\x03" "$file"
                put raw "raw-resp$method-$name" "$m\\x03" "$file"
            done
        fi
        count=$((count + 1))
    done
done
echo "seeded $count corpus files into $out"
