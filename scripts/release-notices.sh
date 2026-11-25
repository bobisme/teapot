#!/usr/bin/env bash
# Generate notices for the exact feature and target graph shipped by release.sh.
set -euo pipefail

fail() {
    printf 'release-notices: %s\n' "$*" >&2
    exit 1
}

[[ $# == 1 ]] || fail 'usage: release-notices.sh OUTPUT'
[[ $(cargo about --version) == 'cargo-about 0.9.3' ]] ||
    fail 'cargo-about 0.9.3 is required'
output=$1
target=${TEAPOT_RELEASE_TARGET:-}
if [[ -z $target ]]; then
    target=$(rustc -vV | sed -n 's/^host: //p')
fi
[[ -n $target ]] || fail 'rustc did not report a host target'

cargo about generate \
    --manifest-path crates/teapot/Cargo.toml \
    --features impersonate \
    --target "$target" \
    --locked \
    about.hbs -o "$output"
perl -pi -e 's/\r$//' "$output"
