# Default: list the available recipes.
default:
    @just --list

# Everything that must pass before a commit (and in CI). The tests run under
# cargo-nextest (.config/nextest.toml; about 7 times faster here than
# `cargo test`, notes/build-speed.md); nextest does not run doctests, so they
# run after it. CI runs `lint` and `test` as two jobs (bn-31ks).
# bn-2024 (scripts/check.sh): exactly `lint` and `test`, side by side, clippy in
# target/lint so the two cargo builds do not wait for each other; each half's
# output whole at the end, a failing half last; fails if either fails.
# TEAPOT_CHECK=serial runs lint, then test. A pass on a tree that did not change
# while it ran writes target/.check-ok (the tree's hash); the land script
# skips its own check of that same tree.
# NOT RUN BY `check` (.config/nextest.toml `default-filter`): the M5 exit
# demonstration `m5_exit::`, one test of about 125 s that would set `check`'s
# wall time. `just exit-tests` and CI's "exit tests" job run it. Run it before
# a commit that touches a check, the scan runner, the testbed catalogue or the
# passive runner. The false-positive suite `m5_false_positives::` is in `check`.
# fmt, clippy, the tests and the doctests; on a pass, the stamp target/.check-ok.
check: _nextest
    scripts/check.sh

# bn-2jvvh: `check` and `check-impersonate` in one run, for a change that
# touches the feature-gated code (AGENTS.md). Three halves side by side: lint
# (fmt, clippy, clippy with the feature; target/lint), test (target) and
# test-impersonate (target/imp). Measured against the two recipes one after the
# other in notes/build-speed.md ("check-all"). On a pass, the stamp
# target/.check-ok (it ran everything `check` runs) and
# target/.check-impersonate-ok, both the tree it passed on.
# Everything `check` runs, plus the impersonate feature's clippy and tests.
check-all: _nextest
    scripts/check.sh --impersonate

# bn-2024 (notes/build-speed.md, "Workspace cold start"): a new workspace starts
# from a built target in ~/.cache/teapot-seed (scripts/seed.sh).
# Build or refresh the seed from main, in a clone of its own (a heavy build).
seed-refresh:
    scripts/seed.sh refresh

# Copy the seed into DIR/target (DIR relative to the repository) when it has none.
seed-into dir=".":
    scripts/seed.sh into '{{dir}}'

# Which commit the seed was built from, and whether it is stale.
seed-status:
    scripts/seed.sh status

# Formatting and clippy: the first half of `check`.
lint:
    cargo fmt --all --check
    cargo clippy --workspace --all-targets --locked -- -D warnings

# bn-15k3p: clippy on each workspace crate alone, with the lint config of `lint`.
# `lint` runs the whole workspace, where cargo unifies features, so a lint that
# depends on a feature (a `cfg(not(feature = ..))` twin, `const fn` under
# `count-steps`) can pass there and fail for `cargo clippy -p <crate>`. This
# runs every crate on its own and lists the ones that fail. Not part of `check`:
# twelve separate clippy runs are slow (about one minute warm). Run it after a
# change that touches a `cfg(feature)` item or a crate's features.
lint-crates:
    #!/usr/bin/env bash
    set -euo pipefail
    failed=()
    # bn-odlj3: the inventory is read into a variable first, so a failing
    # cargo metadata or jq stops the recipe here (set -e, pipefail) instead of
    # leaving the loop with no crates to check.
    crates=$(cargo metadata --no-deps --format-version 1 --locked | jq -r '.packages[].name')
    if [ -z "$crates" ]; then
        echo "lint-crates: the crate inventory is empty; nothing was checked" >&2
        exit 1
    fi
    for crate in $crates; do
        echo "== cargo clippy -p $crate"
        cargo clippy -p "$crate" --all-targets --locked -- -D warnings || failed+=("$crate")
    done
    if [ "${#failed[@]}" -ne 0 ]; then
        echo "lint-crates: clippy failed for: ${failed[*]}" >&2
        exit 1
    fi

# The tests and doctests: the second half of `check`.
# bn-1nnn: every recipe that runs tests runs them under scripts/test-tmp.sh:
# TMPDIR on disk in target/tmp (through a short symlink, for the sockets'
# path limit), not on the RAM of /tmp.
# bn-1ct1r: a test that needs a facility this machine lacks (sshd, user
# namespaces, ...) skips and writes a line to target/test-skips.log; the last
# line counts them (scripts/test-skips.sh). CI sets TEAPOT_REQUIRE_ALL_TESTS=1,
# where such a test fails instead.
test: _nextest
    #!/usr/bin/env bash
    set -uo pipefail
    export TEAPOT_SKIP_LOG="$PWD/target/test-skips.log"
    rm -f "$TEAPOT_SKIP_LOG"
    scripts/test-tmp.sh cargo nextest run --workspace --locked &&
        scripts/test-tmp.sh cargo test --workspace --locked --doc
    rc=$?
    scripts/test-skips.sh report
    exit $rc

# bn-28v3: the tests of the binary users install. The release archive and
# `just install` build with `--features impersonate`; `check` builds with no
# feature, so the tests behind `cfg(feature = "impersonate")` run only here
# (and in CI's "impersonate tests" job, on every push). Clippy with the
# feature, then the feature's tests (`test-impersonate`). Not part of `check`
# (one more build of the tree). A change that touches
# crates/teapot-impersonate, crates/teapot-engine/src/upstream, relay, replay,
# challenge or clearance code runs `just check-all` (this and `check` in one
# run; AGENTS.md). Needs cmake, clang and libclang (BoringSSL).
# bn-2jvvh: the same directories as `check-all`, so either reuses the other's
# build: clippy in target/lint, the tests in target/imp.
# Clippy and the tests with the impersonate feature (the feature half of `check-all`).
check-impersonate: _nextest
    #!/usr/bin/env bash
    set -uo pipefail
    CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}/lint" just lint-impersonate
    r=$?
    just test-impersonate || r=1
    exit $r

# Clippy with the impersonate feature (the lint of `check-impersonate`).
lint-impersonate:
    cargo clippy --workspace --all-targets --locked --features teapot/impersonate -- -D warnings

# The tests the impersonate feature can change, with the feature (CI's
# "impersonate tests" job runs this). bn-2jvvh: the default-filter suite of
# every package that links teapot-impersonate, directly or through
# teapot-engine (`rdeps(teapot-impersonate)`: teapot, teapot-engine,
# teapot-impersonate, teapot-lab, teapot-testbed, teapot-tui). The other
# packages' test binaries never link the feature's code; they differ only in
# features of shared dependencies, and `test` runs them. Every
# `cfg(feature = "impersonate")` test is in that set (notes/build-speed.md,
# "check-all", has the list).
# Built in target/imp (TEAPOT_IMP_TARGET overrides): both test builds copy their
# `teapot` binary to <target>/debug/teapot, which the CLI tests run, so the two
# builds in one directory cannot run side by side, and each would replace the
# other's binary. Skips go to target/test-skips-impersonate.log.
# The tests of the packages that link teapot-impersonate, with the feature.
test-impersonate:
    #!/usr/bin/env bash
    set -uo pipefail
    export CARGO_TARGET_DIR="${TEAPOT_IMP_TARGET:-${CARGO_TARGET_DIR:-$PWD/target}/imp}"
    export TEAPOT_SKIP_LOG="$PWD/target/test-skips-impersonate.log"
    mkdir -p "$PWD/target"
    rm -f "$TEAPOT_SKIP_LOG"
    scripts/test-tmp.sh cargo nextest run --workspace --locked --features teapot/impersonate -E 'rdeps(teapot-impersonate)'
    rc=$?
    scripts/test-skips.sh report "$TEAPOT_SKIP_LOG"
    exit $rc

# bn-1sxt: one slice of `test` for CI, which runs the slices side by side (one
# job each). `slice` is `N/M`: the tests whose name hashes to N of M, so the M
# slices together run every test exactly once. Locally: `just test-slice 1/4`.
# bn-1r7e: with ARCHIVE (made by `just test-archive`) the slice runs the
# archived binaries and compiles nothing; see `_from-archive` for where.
test-slice slice archive="":
    #!/usr/bin/env bash
    set -euo pipefail
    if [ -z '{{archive}}' ]; then
        just _nextest
        exec scripts/test-tmp.sh cargo nextest run --workspace --locked --partition 'hash:{{slice}}'
    fi
    exec just _from-archive '{{archive}}' --partition 'hash:{{slice}}'

# bn-1r7e: build every test binary of the workspace once, into a nextest
# archive (zstd), for CI's slice jobs. Not part of `check`.
test-archive archive: _nextest
    cargo nextest archive --workspace --locked --archive-file '{{archive}}'

# The doctests alone (nextest does not run them); CI runs them in the job that
# builds the archive, which has already built the libraries they link.
doctests:
    scripts/test-tmp.sh cargo test --workspace --locked --doc

# bn-31ks: a property test that fails one run in a few passes a single `check`
# (points::tests::the_cap_is_never_exceeded failed one run in three on main).
# About 15 s a run on the workstation; CI runs it on pushes to main, from the
# archive (`just soak 5 <archive>`).
# The unit and property tests RUNS times over, each run with fresh random seeds.
#
# bn-2v9p: after the stress runs, the five tests that read a sample in `check`
# run once at their full sizes, TEAPOT_FULL_TESTS=1 (the 20 MiB hostile bodies
# of the core and store redact_memory tests, and the full clap case sets of
# teapot's three). About 35 s more, in the debug build the archive holds.
soak runs="5" archive="":
    #!/usr/bin/env bash
    set -euo pipefail
    filter='kind(lib) | binary(codec_props) | binary(discover)'
    full='binary(redact_memory) | (binary(teapot) & (test(=tests::a_clap_error_masks_every_field_by_its_kind) | test(=tests::a_clap_error_withholds_every_container_value) | test(=tests::a_clap_error_withholds_every_part_of_a_value)))'
    if [ -z '{{archive}}' ]; then
        just _nextest
        scripts/test-tmp.sh cargo nextest run --workspace --locked --stress-count '{{runs}}' -E "$filter"
        TEAPOT_FULL_TESTS=1 scripts/test-tmp.sh cargo nextest run --workspace --locked -E "$full"
        exit
    fi
    just _from-archive '{{archive}}' --stress-count '{{runs}}' -E "$filter"
    TEAPOT_FULL_TESTS=1 just _from-archive '{{archive}}' -E "$full"

# bn-1vd4: the milestone exit demonstration (notes/m5-exit.md): one real
# `scan start --wait` of the whole testbed against the catalogue, its budget
# and ledger, every finding's `--verify`, the coupon race and the exports.
# About 150 s, most of it the real delays of the timing checks taken one at a
# time, so it is not in `check` (.config/nextest.toml leaves it out of an
# ordinary run). CI runs it on every code change, from the archive
# (`just exit-tests <archive>`); run it before a milestone sign-off and after
# a change to the scan runner, the catalogue or a bundled check's identity.
# It also runs the false-positive suite (`m5_false_positives::`, the lab's and
# the CLI's: plan 14's M5 exit criteria). bn-1ud0 took that suite out of
# `check`; bn-jcn9 (2026-12-03) put it back, so it now runs in both places.
exit-tests archive="":
    #!/usr/bin/env bash
    set -euo pipefail
    filter='test(/^m5_exit::/) | test(/^m5_false_positives::/)'
    if [ -z '{{archive}}' ]; then
        just _nextest
        exec scripts/test-tmp.sh cargo nextest run --workspace --locked --ignore-default-filter -E "$filter"
    fi
    exec just _from-archive '{{archive}}' --ignore-default-filter -E "$filter"

# bn-1r7e (notes/build-speed.md, "Test archive"): run tests from ARCHIVE in
# this checkout, which must be the commit the archive was built from AND sit at
# the same absolute path: the binaries hold paths taken at compile time
# (`env!("CARGO_BIN_EXE_teapot")`, `env!("CARGO_MANIFEST_DIR")`,
# `env!("CARGO_TARGET_TMPDIR")`), and about 650 tests fail elsewhere. The
# archive is extracted to ./target, where it was built. cargo-nextest is called
# directly: no cargo, rustc or Rust toolchain is needed. insta would run
# `cargo metadata` to find the workspace; INSTA_WORKSPACE_ROOT tells it.
# ARGS go to nextest as given (positional, so a filter keeps its spaces).
[positional-arguments]
_from-archive archive *args:
    #!/usr/bin/env bash
    set -euo pipefail
    command -v cargo-nextest >/dev/null || { echo "needs cargo-nextest: cargo install cargo-nextest --locked"; exit 1; }
    archive=$1
    shift
    root=$PWD
    built=$(tar --zstd -xOf "$archive" target/nextest/cargo-metadata.json | grep -o '"workspace_root":"[^"]*"' | cut -d'"' -f4)
    if [ "$built" != "$root" ]; then
        echo "the archive was built in ${built:-?}; run it from a checkout at that path, not $root"
        exit 1
    fi
    mkdir -p target/tmp
    INSTA_WORKSPACE_ROOT=$root exec scripts/test-tmp.sh cargo-nextest nextest run --archive-file "$archive" \
        --workspace-remap "$root" --extract-to "$root" --extract-overwrite "$@"

_nextest:
    @cargo nextest --version >/dev/null 2>&1 || { echo "just check needs cargo-nextest: cargo install cargo-nextest --locked"; exit 1; }

# Hook throughput benchmark (bn-26qc, notes/m3-exit.md): slow, never part of `check`. Needs `oha`.
# Knobs: LUA_BENCH_SECS, LUA_BENCH_ROUNDS, LUA_BENCH_ONLY, LUA_BENCH_CALLS; run it on a quiet machine.
lua-bench:
    cargo test -p teapot-lua --release --locked --test limiter_bench -- --ignored --nocapture
    cargo test -p teapot-engine --release --locked --test lab_scripts lua_bench -- --ignored --nocapture --test-threads=1

# The heavy Lua fault cases (bn-a8jf): a 200 MB chunk stuck in the check state's compiler; about 1 GB of RAM.
lua-faults-slow:
    cargo test -p teapot-engine --locked --test lab_scripts lua_faults -- --ignored

# bn-1z1b (notes/browser-tests.md): the `#[ignore]`d real-Chromium tests, found by
# the name rule `real_chromium_` (a guard test in `just check` keeps the rule
# whole). Headless, sandbox on, loopback or a private network namespace; about
# 5 minutes warm. Fails with no Chromium, on a failing test, and on a test this
# machine cannot run (BROWSER_TESTS_ALLOW_UNSUPPORTED=1 accepts that). The M5
# exit runs it. Not part of `check`.
browser-tests:
    scripts/browser-tests.sh

# bn-2g72 (docs/limits.md): the `#[ignore]`d enforcement tests, found by the
# name rule `real_playpen_` (a guard test in `just check` keeps the rule
# whole), against a real playpen: the pinned build (scripts/enforce-tests.sh,
# built once into target/playpen/) or PLAYPEN, a program to test instead.
# Fails, naming the reason, on a machine that cannot run them: no playpen, no
# user namespaces, a failing `playpen doctor`. Run it before a release and
# after a change to enforcement code. Not part of `check`.
enforce-tests playpen="":
    scripts/enforce-tests.sh {{ if playpen == "" { "" } else { quote(playpen) } }}

# Build every fuzz target (stable toolchain, no sanitizer) so they cannot rot. Needs cargo-fuzz.
fuzz-build:
    cd crates/teapot-core && cargo fuzz build -s none --target "$(rustc -vV | sed -n 's/^host: //p')"

# Copy tests/corpus into the (gitignored) fuzz corpus; see crates/teapot-core/fuzz/README.md.
fuzz-seed:
    crates/teapot-core/fuzz/seed-corpus.sh

# Replay the seed corpus through every target, then fuzz each for SECONDS (default 10).
fuzz-smoke seconds="10": fuzz-seed
    cd crates/teapot-core && for t in head framing chunked filter_parse serialize roundtrip raw html shape correlate discover points socks5; do cargo fuzz run -s none --target "$(rustc -vV | sed -n 's/^host: //p')" "$t" -- -max_total_time={{seconds}} -timeout=10 -rss_limit_mb=2048 || exit 1; done

# Licence, advisory, ban and source policy from deny.toml; see docs/licensing.md.
# cargo-deny has no advisories for a crate from git: deny_forks.py checks those.
# The last line: the rustls our fork starts from is the one on crates.io.
deny:
    cargo deny check
    python3 -B scripts/deny_forks.py
    python3 -B scripts/rustls_fork.py check --published

# Regenerate notices for the exact shipped graph: teapot + impersonate on the
# selected target. TEAPOT_RELEASE_TARGET defaults to rustc's host triple.
notices:
    bash scripts/release-notices.sh THIRD-PARTY-NOTICES

# Our fork of rustls: move it to a new release, test it, pin it (notes/rustls-fork.md).
[positional-arguments]
rustls-fork *args:
    python3 scripts/rustls_fork.py "$@"

# Check a release archive or exercise the packager with the checked-in notices.
[positional-arguments]
package-check *archive:
    python3 scripts/package_check.py "$@"

# Build, qualify and package the release feature set into dist/.
release:
    bash scripts/release.sh

# Assemble a prebuilt program and accompanying notices into dist/.
[positional-arguments]
package-release name version target staging:
    bash scripts/package-release.sh "$1" "$2" "$3" "$4" dist

# Rewrite files in place to the canonical rustfmt style.
fmt:
    cargo fmt --all

# Install the same feature set shipped by `just release`. Like the release build
# (scripts/release.sh), it records HEAD in TEAPOT_GIT_COMMIT, so `teapot version`
# shows the commit; outside a git checkout the variable stays unset.
install:
    #!/usr/bin/env bash
    set -euo pipefail
    commit=$(git rev-parse --verify -q HEAD 2>/dev/null || true)
    if [ -n "$commit" ]; then
        export TEAPOT_GIT_COMMIT=$commit
    else
        unset TEAPOT_GIT_COMMIT
    fi
    exec cargo install --path crates/teapot --locked --features impersonate
