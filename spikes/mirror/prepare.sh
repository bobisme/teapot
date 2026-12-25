#!/usr/bin/env bash
# Makes ./rustls from cargo's unpacked copy of rustls and rustls.patch. Offline.
#
#   prepare.sh           make ./rustls (it must not exist yet)
#   prepare.sh diff      print the patch for what ./rustls is now
set -euo pipefail
cd "$(dirname "$0")"

version=0.23.49
original=$(echo "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/rustls-$version)
[ -d "$original" ] || {
  # teapot itself uses the fork since bn-143a1 and no longer fetches this crate
  echo "no unpacked rustls $version: run 'cargo fetch' in a checkout of teapot 299156c1d" >&2
  exit 1
}

if [ "${1:-}" = diff ]; then
  # Without the dates and the home directory, so the patch is the same anywhere.
  diff -ruN "$original/src" rustls/src |
    sed -E -e '/^diff /d' \
      -e "s|^--- $original/([^[:space:]]*).*|--- a/\\1|" \
      -e 's|^\+\+\+ rustls/([^[:space:]]*).*|+++ b/\1|' || true
  exit
fi

[ ! -e rustls ] || {
  echo "./rustls exists" >&2
  exit 1
}
cp -r "$original" rustls
patch --directory=rustls --strip=1 --forward <rustls.patch
