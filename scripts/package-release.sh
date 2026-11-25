#!/usr/bin/env bash
# Assemble an already built program and prepared notices into a release archive.
set -euo pipefail
umask 022

fail() {
    printf 'package-release: %s\n' "$*" >&2
    exit 1
}

[[ $# == 5 || ($# == 6 && $6 == --check) ]] ||
    fail 'usage: package-release.sh NAME VERSION TARGET STAGING OUTPUT [--check]'
name=$1
version=$2
target=$3
staging=$4
out=$5
export LC_ALL=C
unset TAR_OPTIONS GZIP
[[ $name =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ ]] || fail "invalid program name: $name"
[[ $version =~ ^[0-9][a-zA-Z0-9.+-]*$ ]] || fail "invalid version: $version"
[[ $target =~ ^[a-zA-Z0-9][a-zA-Z0-9_-]*$ ]] || fail "invalid target: $target"
epoch=${SOURCE_DATE_EPOCH:-0}
[[ $epoch =~ ^[0-9]+$ ]] || fail 'SOURCE_DATE_EPOCH must be a nonnegative integer'

docs=(THIRD-PARTY-NOTICES LICENSE-MIT LICENSE-APACHE README.md INSTALL)
[[ -f "$staging/$name" && -s "$staging/$name" && -x "$staging/$name" ]] ||
    fail "missing executable: $staging/$name"
for doc in "${docs[@]}"; do
    [[ -f "$staging/$doc" && -s "$staging/$doc" ]] || fail "missing or empty: $staging/$doc"
    [[ ! "$staging/$name" -ef "$staging/$doc" ]] || fail "executable conflicts with $doc"
done

tar_cmd=tar
if command -v gtar >/dev/null; then
    tar_cmd=gtar
fi
tar_version=$("$tar_cmd" --version) || fail 'GNU tar is required'
[[ $tar_version == *'GNU tar'* ]] || fail 'GNU tar is required (gtar on macOS)'
if command -v sha256sum >/dev/null; then
    checksum=(sha256sum)
elif command -v shasum >/dev/null; then
    checksum=(shasum -a 256)
else
    fail 'sha256sum or shasum is required'
fi

mkdir -p -- "$out"
out=$(CDPATH='' cd -- "$out" && pwd -P)
stem=$name-$version-$target
archive=$stem.tar.gz
lock=$out/.$stem.lock
mkdir -- "$lock" || fail "another packaging run owns $stem"
trap 'rmdir -- "$lock"' EXIT
for product in "$stem" "$archive" "$archive.sha256"; do
    [[ ! -e "$out/$product" && ! -L "$out/$product" ]] ||
        fail "output already exists: $out/$product"
done

work=$(mktemp -d "$out/.$stem.XXXXXX")
cleanup() {
    rm -r -- "$work"
    rmdir -- "$lock"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

mkdir -- "$work/$stem"
install -m 0755 -- "$staging/$name" "$work/$stem/$name"
for doc in "${docs[@]}"; do
    install -m 0644 -- "$staging/$doc" "$work/$stem/$doc"
done
(
    cd -- "$work"
    "$tar_cmd" --sort=name --format=ustar --mtime="@$epoch" --owner=0 --group=0 \
        --numeric-owner -cf - -- "$stem" | gzip -n > "$archive"
    "${checksum[@]}" -- "$archive" > "$archive.sha256"
)

if [[ ${6:-} == --check ]]; then
    python3 "$(dirname -- "$0")/package_check.py" "$work/$archive" --target "$target"
fi

mv -- "$work/$stem" "$out/$stem"
mv -- "$work/$archive" "$out/$archive"
mv -- "$work/$archive.sha256" "$out/$archive.sha256"
printf '%s\n' "$out/$stem" "$out/$archive" "$out/$archive.sha256"
