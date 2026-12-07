#!/usr/bin/env bash
# Build and qualify the release feature set, then assemble its archive.
set -euo pipefail
umask 022

fail() {
    printf 'release: %s\n' "$*" >&2
    exit 1
}

for tool in cargo git jq python3 rustc; do
    command -v "$tool" >/dev/null || fail "$tool is required"
done
target=${TEAPOT_RELEASE_TARGET:-}
if [[ -z $target ]]; then
    target=$(rustc -vV | sed -n 's/^host: //p')
fi
[[ -n $target ]] || fail 'rustc did not report a host target'
version=$(cargo pkgid --manifest-path crates/teapot/Cargo.toml | sed -E 's/.*[#@]//')
[[ $version =~ ^[0-9][a-zA-Z0-9.+-]*$ ]] || fail "invalid Cargo version: $version"
head=$(git rev-parse --verify HEAD)
commit=${TEAPOT_GIT_COMMIT:-$head}
[[ $commit =~ ^[0-9a-f]{40}$ ]] || fail 'TEAPOT_GIT_COMMIT must be a full Git object id'
[[ $commit == "$head" ]] || fail 'TEAPOT_GIT_COMMIT must identify the checked-out HEAD'

if [[ ${TEAPOT_RELEASE_ALLOW_DIRTY:-0} != 1 ]] && [[ -n $(git status --porcelain --untracked-files=normal) ]]; then
    fail 'Git worktree is dirty; commit the exact source or set TEAPOT_RELEASE_ALLOW_DIRTY=1 for development only'
fi

time_cmd=
if command -v gtime >/dev/null && gtime -f '%e' -o /dev/null true 2>/dev/null; then
    time_cmd=gtime
elif [[ -x /usr/bin/time ]] && /usr/bin/time -f '%e' -o /dev/null true 2>/dev/null; then
    time_cmd=/usr/bin/time
else
    fail 'GNU time is required (gtime on macOS)'
fi

work=$(mktemp -d)
cleanup() {
    rm -r -- "$work"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
stage=$work/stage
mkdir -- "$stage"
repo=$(pwd -P)

TEAPOT_RELEASE_TARGET=$target bash scripts/release-notices.sh "$stage/THIRD-PARTY-NOTICES"

metrics=$work/build-metrics
"$time_cmd" -f 'wall_seconds=%e\npeak_rss_kib=%M' -o "$metrics" \
    env "TEAPOT_GIT_COMMIT=$commit" CARGO_INCREMENTAL=0 \
    cargo build --release --locked --target "$target" -p teapot --features impersonate
binary=target/$target/release/teapot
[[ -x $binary ]] || fail "release build did not produce $binary"
binary_bytes=$(wc -c < "$binary")
printf 'binary_bytes=%s\n' "$binary_bytes" >> "$metrics"
printf 'target=%s\ncommit=%s\nfeatures=impersonate\n' "$target" "$commit" >> "$metrics"

version_json=$(cd "$work" && "$repo/$binary" version --json)
jq -e --arg version "$version" --arg target "$target" --arg commit "$commit" '
    .version.version == $version and
    .version.target == $target and
    .version.profile == "release" and
    .version.commit == $commit and
    .version.features.impersonate == true
' >/dev/null <<<"$version_json" || fail 'release binary reports unexpected build metadata'

install -m 0755 -- "$binary" "$stage/teapot"
install -m 0644 -- LICENSE-MIT LICENSE-APACHE README.md "$stage/"
cat > "$stage/INSTALL" <<'INSTALL'
In the download directory, run sha256sum -c with the adjacent .tar.gz.sha256
filename. This checks for corruption or a mismatched download. The checksum
comes from the same release as the archive, so it does not prove who published
the archive. Unpack the checked archive and copy teapot to a directory on PATH
(for example ~/.local/bin). Keep THIRD-PARTY-NOTICES with the binary.

Run teapot version --json to confirm the target, revision, release profile
and impersonate feature. Run teapot guide start for the first-use guide.
INSTALL

epoch=${SOURCE_DATE_EPOCH:-$(git show -s --format=%ct "$commit")}
export SOURCE_DATE_EPOCH=$epoch
metrics_out=dist/teapot-$version-$target.build-metrics
[[ ! -e $metrics_out && ! -L $metrics_out ]] || fail "output already exists: $metrics_out"
bash scripts/package-release.sh teapot "$version" "$target" "$stage" dist --check
install -m 0644 -- "$metrics" "$metrics_out"
printf 'release build metrics:\n'
cat -- "$metrics_out"
