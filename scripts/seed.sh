#!/bin/bash
# seed.sh : the built dependencies that a new workspace starts from (bn-2024,
# notes/build-speed.md "Workspace cold start").
#
#   seed.sh refresh        build or refresh the seed from main (a heavy build)
#   seed.sh into [DIR]     copy the current seed into DIR/target (DIR: default .)
#   seed.sh status [DIR]   which commit the seed is, and whether it is stale
#
# Layout, under $TEAPOT_SEED_ROOT (default ~/.cache/teapot-seed; never /tmp, which is RAM):
#   src/                   a clone of the repository at main; nothing else builds in it
#   target.<UTC time>Z/    seed targets; each holds .teapot-seed (written when it is created)
#   current -> target.X    the seed to copy; switched atomically (rename of a symlink)
#   .lock                  `into` holds it shared while it copies; `refresh` removes
#                          old seeds only while it holds it exclusively
#   .refresh.lock          one refresh at a time
#
# What a seed holds: the builds of `just check-all` (clippy with and without the
# impersonate feature in lint/, the tests in debug/, the feature's tests in
# imp/; bn-2jvvh) of every DEPENDENCY. Our own crates (the path packages:
# crates/* and any under vendor/) and rustc's incremental state are left out: a
# new checkout rebuilds our crates anyway, and measured, the 13 GB of their
# incremental state made a first check no faster (notes/build-speed.md).
#
# Safety: cargo decides that a path package is fresh from file times, and its
# fingerprints hold no absolute path, so a checkout whose files are OLDER than a
# seed's build of our crates would reuse that build although the sources differ
# (shown with a compile_error! in teapot-core: the seeded build passed). That is
# why our crates are never copied. Dependencies are keyed by name, version,
# features and profile, so a stale seed is never wrong, only less of it is reused.
set -euo pipefail

root=${TEAPOT_SEED_ROOT:-$HOME/.cache/teapot-seed}
case "$root" in
  /tmp/*) echo "seed: TEAPOT_SEED_ROOT is under /tmp (RAM); use a directory on disk" >&2; exit 1 ;;
esac

die() { echo "seed: $*" >&2; exit 1; }

# The path packages of the checkout in $1: every [[package]] of Cargo.lock without a source.
path_packages() {
  awk '/^\[\[package\]\]/{n="";s=0} /^name = /{n=$3} /^source = /{s=1}
       /^$/{if(n!="" && !s){gsub(/"/,"",n); print n}; n=""}
       END{if(n!="" && !s){gsub(/"/,"",n); print n}}' "$1/Cargo.lock"
}

# rsync excludes that leave out our crates and the incremental state ($1: a checkout).
# cargo 1.100 keeps a unit in <profile>/build/<package>/<hash>/; older cargo used
# <profile>/.fingerprint/<package>-<hash>/ (left out too, for any older toolchain).
# TEAPOT_SEED_COPY=full (measurement only) copies them, except our fingerprints.
EXCL=()
set_excludes() {
  local p r
  EXCL=()
  for p in $(path_packages "$1"); do
    for r in /debug /lint/debug /imp/debug; do
      if [ "${TEAPOT_SEED_COPY:-deps}" = full ]; then
        EXCL+=(--exclude "$r/build/$p/*/fingerprint/" --exclude "$r/.fingerprint/$p-*")
      else
        EXCL+=(--exclude "$r/build/$p/" --exclude "$r/.fingerprint/$p-*")
      fi
    done
  done
  [ ${#EXCL[@]} -gt 0 ] || die "found no path packages in $1/Cargo.lock"
  [ "${TEAPOT_SEED_COPY:-deps}" = full ] || EXCL+=(--exclude /debug/incremental/ --exclude /lint/debug/incremental/ --exclude /imp/debug/incremental/)
  EXCL+=(--exclude /.teapot-seed)
}

# Files that decide what the dependencies are built from.
DEP_FILES=(Cargo.lock Cargo.toml rust-toolchain.toml vendor .cargo)

seed_commit() { sed -n 's/^commit=//p' "$1/.teapot-seed" 2>/dev/null; }

status() {
  local dir=${1:-.} cur commit main behind deps when
  cur=$(readlink -f "$root/current" 2>/dev/null) && [ -d "$cur" ] || { echo "no seed at $root/current (build one: just seed-refresh)"; return 1; }
  commit=$(seed_commit "$cur")
  when=$(sed -n 's/^built=//p' "$cur/.teapot-seed")
  main=$(git -C "$dir" rev-parse --verify -q main) || main=
  echo "seed: $cur"
  echo "  built $when from main at ${commit:0:12}, $(du -sh "$cur" 2>/dev/null | cut -f1)"
  [ -n "$main" ] && [ -n "$commit" ] || return 0
  if ! git -C "$dir" cat-file -e "$commit^{commit}" 2>/dev/null; then
    echo "  STALE: its commit is not in this repository"; return 0
  fi
  behind=$(git -C "$dir" rev-list --count "$commit..$main")
  deps=$(git -C "$dir" diff --name-only "$commit" "$main" -- "${DEP_FILES[@]}" | tr '\n' ' ')
  if [ -n "$deps" ]; then
    echo "  STALE: main changed what dependencies are built from since then ($deps): a new workspace rebuilds the changed ones. Refresh: just seed-refresh"
  elif [ "$behind" -gt 0 ]; then
    echo "  $behind commits behind main; the dependencies are unchanged, so it is as good as a new one"
  else
    echo "  up to date with main"
  fi
}

into() {
  local dir=${1:-.} cur tmp t0
  [ -f "$dir/Cargo.toml" ] && [ -d "$dir/crates/teapot-core" ] || die "$dir is not a teapot checkout"
  dir=$(cd "$dir" && pwd)
  if [ -e "$dir/target" ]; then
    # an empty target/ is fine (rmdir removes nothing else); anything in it is the workspace's own build
    rmdir "$dir/target" 2>/dev/null || { echo "seed: $dir/target exists and is not empty; nothing copied"; return 0; }
  fi
  tmp="$dir/target.seeding"
  [ -e "$tmp" ] && die "$tmp exists (an earlier copy was interrupted); remove it, then run this again"
  set_excludes "$dir"
  mkdir -p "$root"
  exec 8>>"$root/.lock"
  flock -s 8                       # a refresh never removes a seed while this is held
  # resolved once: a refresh that switches `current` during the copy cannot mix two seeds
  cur=$(readlink -f "$root/current" 2>/dev/null) && [ -f "$cur/.teapot-seed" ] \
    || { echo "seed: no seed at $root/current (just seed-refresh builds one); target/ left empty"; return 0; }
  t0=$SECONDS
  # -a keeps times and modes; into a temporary name, so an interrupted copy is never taken for a target
  rsync -a --whole-file "${EXCL[@]}" "$cur/" "$tmp/"
  exec 8>&-
  mv -T "$tmp" "$dir/target"
  echo "seed: copied $(basename "$cur") (main at $(seed_commit "$cur" | cut -c1-12), $(du -sh "$dir/target" | cut -f1)) into $dir/target in $((SECONDS - t0)) s"
  status "$dir" | sed -n '3,$p'
}

refresh() {
  local repo src main new cur old t0 t1 d p
  repo=$(git rev-parse --path-format=absolute --git-common-dir) || die "run it inside the teapot repository"
  mkdir -p "$root"
  exec 7>>"$root/.refresh.lock"
  flock -n 7 || die "a refresh is already running ($root/.refresh.lock)"
  src="$root/src"
  [ -d "$src/.git" ] || git clone -q --no-hardlinks "$repo" "$src"
  git -C "$src" fetch -q origin "+refs/heads/main:refs/remotes/origin/main"
  main=$(git -C "$src" rev-parse origin/main)
  [ -z "$(git -C "$src" status --porcelain)" ] || die "$src has local changes; nothing may edit it (look, then remove $src)"
  git -C "$src" checkout -q --detach "$main"
  cur=$(readlink -f "$root/current" 2>/dev/null || true)
  if [ -n "$cur" ] && [ "$(seed_commit "$cur")" = "$main" ] && [ "${FORCE:-0}" != 1 ]; then
    echo "seed: already built from main ${main:0:12} ($cur); FORCE=1 rebuilds"
  else
    new="$root/target.$(date -u +%Y%m%dT%H%M%SZ)"
    [ -e "$new" ] && die "$new exists"
    t0=$SECONDS
    set_excludes "$src"
    if [ -n "$cur" ] && [ -d "$cur" ]; then
      # start from the current seed: only dependencies that main changed are built
      rsync -a --whole-file "${EXCL[@]}" "$cur/" "$new/"
    else
      mkdir "$new"
    fi
    printf 'commit=\nbuilt=building\n' > "$new/.teapot-seed"
    echo "seed: building main ${main:0:12} into $new (copy: $((SECONDS - t0)) s)"
    t0=$SECONDS
    # the two builds of `just check` (scripts/check.sh): clippy in target/lint, the tests in target
    t1=$SECONDS
    ( cd "$src" && CARGO_TARGET_DIR="$new/lint" cargo clippy --workspace --all-targets --locked -q -- -D warnings ) \
      || die "clippy failed; $new is left for the next refresh to remove"
    echo "seed: clippy: $((SECONDS - t1)) s"
    t1=$SECONDS
    ( cd "$src" && CARGO_TARGET_DIR="$new" cargo nextest run --workspace --locked --no-run --cargo-quiet ) \
      || die "the test build failed; $new is left for the next refresh to remove"
    echo "seed: test build: $((SECONDS - t1)) s"
    # bn-2jvvh: and the two builds `just check-all` adds (scripts/check.sh --impersonate):
    # clippy with the feature in target/lint, its tests in target/imp. Without them a
    # workspace's first feature build compiled BoringSSL and about 95 dependency units
    # (561 s, notes/build-speed.md "check-all"). Needs cmake, clang and libclang.
    t1=$SECONDS
    ( cd "$src" && CARGO_TARGET_DIR="$new/lint" cargo clippy --workspace --all-targets --locked -q --features teapot/impersonate -- -D warnings ) \
      || die "clippy with the impersonate feature failed; $new is left for the next refresh to remove"
    echo "seed: clippy (impersonate): $((SECONDS - t1)) s"
    t1=$SECONDS
    ( cd "$src" && CARGO_TARGET_DIR="$new/imp" cargo nextest run --workspace --locked --no-run --cargo-quiet --features teapot/impersonate ) \
      || die "the test build with the impersonate feature failed; $new is left for the next refresh to remove"
    echo "seed: test build (impersonate): $((SECONDS - t1)) s"
    # keep the dependencies only: our crates' units and the incremental state (all ours) go
    for d in "$new/debug" "$new/lint/debug" "$new/imp/debug"; do
      for p in $(path_packages "$src"); do
        if [ -d "$d/build/$p" ]; then rm -r -- "$d/build/$p"; fi
      done
      if [ -d "$d/incremental" ]; then rm -r -- "$d/incremental"; fi
      # binaries and examples cargo copied up out of our units (target/debug/teapot, ...)
      if [ -d "$d/examples" ]; then rm -r -- "$d/examples"; fi
      find "$d" -maxdepth 1 -type f ! -name '.cargo-*' -delete
    done
    printf 'commit=%s\nbuilt=%s\nbuild_seconds=%s\n' "$main" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$((SECONDS - t0))" > "$new/.teapot-seed"
    ln -sfn "$(basename "$new")" "$root/current.tmp"
    mv -T "$root/current.tmp" "$root/current"
    echo "seed: current -> $(basename "$new") ($(du -sh "$new" | cut -f1), built in $((SECONDS - t0)) s)"
  fi
  # Remove old seeds: only target.<time>Z directories with our marker, never the current
  # one, and only while no copy is reading one (a copy holds .lock shared).
  cur=$(readlink -f "$root/current")
  exec 8>>"$root/.lock"
  if flock -n 8; then
    for old in "$root"/target.*Z; do
      [ -d "$old" ] && [ -f "$old/.teapot-seed" ] && [ "$(readlink -f "$old")" != "$cur" ] || continue
      rm -r -- "$old" || die "could not remove the old seed $old; remove it by hand"
      echo "seed: removed the old seed $(basename "$old")"
    done
    exec 8>&-
  else
    echo "seed: a copy is reading a seed; old seeds are left for the next refresh"
  fi
}

cmd=${1:-}; shift || true
case "$cmd" in
  refresh) refresh "$@" ;;
  into) into "$@" ;;
  status) status "$@" ;;
  *) echo "usage: $0 refresh | into [DIR] | status [DIR]" >&2; exit 2 ;;
esac
