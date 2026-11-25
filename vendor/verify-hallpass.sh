#!/bin/sh
# Check that vendor/hallpass is the archive of the pinned revision plus the one documented
# Cargo.toml change.
# Usage: vendor/verify-hallpass.sh /path/to/hallpass/checkout
# Creates a new temporary directory, prints it, and leaves it in place.
set -eu

REV=7c06ea837ab6aa98858dc18e4be1fbaf6f3e85ff
here=$(cd "$(dirname "$0")" && pwd)

if [ $# -ne 1 ]; then
    echo "usage: $0 <hallpass checkout>" >&2
    exit 1
fi

tmp=$(mktemp -d)
echo "extracting $REV into $tmp"
git -C "$1" archive --format=tar "$REV" | tar -x -C "$tmp" --exclude='.bones'

# The one deliberate change: the trailing [workspace] table (vendor/README.md).
printf '\n# teapot: make hallpass its own workspace root so a surrounding workspace (a maw\n# workspace under another teapot checkout) cannot claim it. See vendor/README.md.\n[workspace]\n' >> "$tmp/Cargo.toml"

if diff -r "$tmp" "$here/hallpass"; then
    echo "OK: vendor/hallpass matches $REV"
else
    echo "MISMATCH: vendor/hallpass differs from $REV" >&2
    exit 1
fi
