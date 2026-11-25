#!/usr/bin/env bash
# Exercise the archive builder with a small stand-alone fixture.
set -euo pipefail

script=$(cd -- "$(dirname -- "$0")" && pwd)/package-release.sh
work=$(mktemp -d)
trap 'rm -r -- "$work"' EXIT
fixture="$work/staged files"
first=$work/first
second=$work/second
stem=example-1.2.3-x86_64-unknown-linux-gnu
archive=$stem.tar.gz

mkdir -- "$fixture"
printf '%s\n' '#!/bin/sh' 'printf "%s\n" fixture' > "$fixture/example"
chmod 0755 "$fixture/example"
for doc in THIRD-PARTY-NOTICES LICENSE-MIT LICENSE-APACHE README.md INSTALL; do
    printf 'fixture %s\n' "$doc" > "$fixture/$doc"
done

export SOURCE_DATE_EPOCH=1234567890
bash "$script" example 1.2.3 x86_64-unknown-linux-gnu "$fixture" "$first"
touch -- "$fixture/example"
bash "$script" example 1.2.3 x86_64-unknown-linux-gnu "$fixture" "$second"
cmp "$first/$archive" "$second/$archive"
cmp "$first/$archive.sha256" "$second/$archive.sha256"
(
    cd -- "$first"
    if command -v sha256sum >/dev/null; then
        sha256sum -c "$archive.sha256"
    else
        shasum -a 256 -c "$archive.sha256"
    fi
)
mkdir -- "$work/unpacked"
tar -xzf "$first/$archive" -C "$work/unpacked"
diff -r "$first/$stem" "$work/unpacked/$stem"
[[ $("$work/unpacked/$stem/example") == fixture ]]
for doc in THIRD-PARTY-NOTICES LICENSE-MIT LICENSE-APACHE README.md INSTALL; do
    cmp "$fixture/$doc" "$work/unpacked/$stem/$doc"
done

if bash "$script" example 1.2.3 x86_64-unknown-linux-gnu "$fixture" "$first"; then
    printf '%s\n' 'packager accepted an existing destination' >&2
    exit 1
fi
cmp "$first/$archive" "$second/$archive"
mv -- "$fixture/THIRD-PARTY-NOTICES" "$work/notices"
if bash "$script" example 1.2.4 x86_64-unknown-linux-gnu "$fixture" "$first"; then
    printf '%s\n' 'packager accepted missing notices' >&2
    exit 1
fi
[[ ! -e "$first/example-1.2.4-x86_64-unknown-linux-gnu.tar.gz" ]]
