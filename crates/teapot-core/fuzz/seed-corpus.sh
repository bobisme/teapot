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

# The points target (bn-2iui) takes: control byte, request, 0xFF, --at text,
# 0xFF, payload, 0xFF, raw template. Its own seeds are written with bare LF
# (so they are readable); the request gets CRLF here. The codec's request
# heads are seeded too (as they are). `points/*.bin` are whole inputs the
# fuzzer found and are copied as they are.
points_tail="$(printf '\xffall\xff\x27"><&;%%+\\/ x\xffGET /?q=\xc2\xa7a\xc2\xa7 HTTP/1.1\r\n\r\n')"
for file in "$src/points"/*.http "$src/heads"/req_*.http; do
    [ -f "$file" ] || continue
    base=$(basename "$file")
    case "$file" in
        */points/*) crlf=1 ;;
        *) crlf=0 ;;
    esac
    # control: bit 0 = write in JWTs, 1 = session cookie, 2 = hostile header
    # names, 3-5 = marker weave, 6 = no request line
    for control in 00 01 02 0f 11 29 40; do
        dest="$out/points/points-$control-$base"
        mkdir -p "$out/points"
        {
            printf "\\x$control"
            if [ "$crlf" = 1 ]; then sed 's/$/\r/' "$file"; else cat "$file"; fi
            printf '%s' "$points_tail"
        } >"$dest"
    done
    count=$((count + 1))
done
for file in "$src/points"/*.bin; do
    [ -f "$file" ] || continue
    mkdir -p "$out/points"
    cp "$file" "$out/points/points-regress-$(basename "$file")"
    count=$((count + 1))
done
# Whole inputs the fuzzer found for the correlate target, copied as they are.
for file in "$src/correlate"/*.bin; do
    [ -f "$file" ] || continue
    mkdir -p "$out/correlate"
    cp "$file" "$out/correlate/correlate-regress-$(basename "$file")"
    count=$((count + 1))
done
echo "seeded $count corpus files into $out"
