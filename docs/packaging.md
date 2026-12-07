# Release build

`just release` builds the `teapot` package with the `impersonate` feature,
generates notices from that exact target/feature graph, checks the finished
binary's JSON build metadata, and writes the release directory, archive,
checksum, and build metrics under `dist/`. `just install` uses the same feature
set. The default Cargo build intentionally remains free of the optional
impersonation backend.

The release profile strips symbols, keeps 16 code-generation units and no LTO,
and retains unwinding. M0 measured a 113 s cold release build with one rustc at
11.5 GiB and a 6.3 MiB stripped binary. LTO was rejected for the first release
because it raises the single-process memory risk while the release graph also
builds BoringSSL; unwinding is required by the shipped worker, index and UI
panic-containment paths. Every release records current wall time, peak RSS and
binary bytes in `dist/teapot-VERSION-TARGET.build-metrics` so this choice can be
revisited from comparable evidence.

Required tools are the pinned Rust toolchain, CMake and Clang (for BoringSSL),
`cargo-about` 0.9.3, Python 3.11 or newer, `jq`, GNU time (`time`, or `gtime` on
macOS), Bash, Perl, GNU tar (`gtar` on macOS), gzip, and either `sha256sum` or
`shasum`. Set
`TEAPOT_RELEASE_TARGET` to cross-build for a target already installed in Rust;
it defaults to rustc's host triple. A clean Git worktree is required so the
embedded revision identifies the packaged source exactly.

`just notices` regenerates the checked-in notice file for the same release
feature set and target. `just package-check` checks the committed notices in a
temporary fixture archive and compares them with fresh generation. To check a
real archive, run `just package-check dist/teapot-VERSION-TARGET.tar.gz` from
its matching source checkout. Set `TEAPOT_RELEASE_TARGET` if the archive was
cross-built. `just release` runs the same checks before it publishes files to
`dist/`.

## Publishing a release

Pushing a tag such as `v0.1.0` runs `.github/workflows/release.yml`. The tag
must match the Cargo version. The workflow runs `just release`, checks the
checksum, smoke-tests the installed binary, and creates a draft GitHub release
with the archive and its `.sha256` file. A tag with a hyphen, such as
`v0.1.0-rc.1`, makes a draft prerelease. The workflow never publishes: the
owner reviews the draft and publishes it. Users download the published archive
from the [GitHub Releases page](https://github.com/bobisme/teapot/releases) and
follow the install steps in the [README](../README.md).

### First M6 release-profile qualification

On 2026-11-25, a cold `x86_64-unknown-linux-gnu` build with two Cargo jobs on
the M0 machine completed in 666.91 s, peaked at 8,889,020 KiB RSS, and produced
a 62,924,928-byte stripped binary; the gzip archive was 24,351,539 bytes. The
host was concurrently running other builds and a stress test, so the wall time
is a contended upper-bound observation, not a clean performance baseline. The
archive checksum, executable mode, exact generated notices, and the packaged
binary's target, revision, release profile and `impersonate: true` metadata all
passed qualification.

## Archive assembly

The packaging helper takes an already built executable and pre-generated
notices. Put these files in a staging directory:

- The executable, with the program's name.
- `THIRD-PARTY-NOTICES`, generated for the build's target and feature set.
- `LICENSE-MIT`, `LICENSE-APACHE`, `README.md`, and a short `INSTALL`.

Run `just package-release NAME VERSION TARGET STAGING`. The recipe requires
Bash, GNU tar (`gtar` on macOS), gzip, and either `sha256sum` or `shasum`.
It writes `dist/NAME-VERSION-TARGET/`, a gzip-compressed tar archive of that
directory, and a `.tar.gz.sha256` file. Check the digest from inside `dist/`
with `sha256sum -c NAME-VERSION-TARGET.tar.gz.sha256` or
`shasum -a 256 -c NAME-VERSION-TARGET.tar.gz.sha256`. This is an integrity
check against corruption or a mismatched download. The checksum comes from the
same release as the archive, so it does not prove who published the archive.

With the same archive tools, identical input bytes and the same
`SOURCE_DATE_EPOCH` produce the same archive. The timestamp defaults to zero.
The recipe refuses to overwrite existing artifacts. If packaging is interrupted
during final output moves, inspect the output before retrying. A successful run
writes the checksum last.

Inspect a binary's build details with `teapot version --json`. Cargo builds can
set `TEAPOT_GIT_COMMIT` to record a source revision. The supplied build
metadata is distinct from the archive label.
