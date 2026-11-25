# vendor/

## ftui-core

A local patch of the crates.io `ftui-core` 0.7.0 package for bn-32iq. The
snapshot was extracted from Cargo's package archive whose SHA-256 is the
checksum recorded for `ftui-core` in the original, crates.io-based
`Cargo.lock` before this path override was added:

    87fc55a9f0b062eb7e00f3b1b7b0cbbdfa22016fde90ebd23535ac6e86e92558

The current lockfile intentionally has no registry source or checksum for
`ftui-core`, because `[patch.crates-io]` resolves it to this local directory.

The published probe opens `/dev/tty` through a `BufReader`. When a terminal
reply and the user's next key arrive in one kernel read, the reply parser
returns while the key is still inside the reader's private buffer; dropping
the reader drops the key. `src/caps_probe.rs` differs only by reading directly
from the nonblocking tty descriptor, so bytes after the reply remain queued
for the runtime input source. `crates/teapot-tui/tests/backend_pty.rs` proves
the real failure boundary by sending a synchronized-output reply and `q` in
one pty write and requiring the model to act on `q`.

`Cargo.toml` also has an empty `[workspace]` appended. As with hallpass below,
this prevents Cargo from assigning the path dependency to the surrounding
Maw checkout when formatting or testing it. The root `Cargo.toml` excludes the
directory and patches only `ftui-core`; every other frankentui crate remains
the locked crates.io 0.7.0 package.

The declared `LicenseRef-MIT-OpenAI-Anthropic-Rider` and its notice handling
are unchanged and remain covered by `deny.toml`, `about.toml`, `about.hbs` and
`docs/licensing.md`. Remove this snapshot when a reviewed frankentui release
contains the same fix; opening an upstream issue or pull request still needs
the owner's approval.

## hallpass

A read-only snapshot of `hallpass`, the engagement-rules library teapot's pass
gate depends on (`notes/hallpass-api.md`).

- Revision: `7c06ea837ab6aa98858dc18e4be1fbaf6f3e85ff` ("Report atomic batch
  ceiling refusals truthfully", 2026-11-25), version 0.2.0. Refreshed from
  `44f749ac` (2026-11-22) by bn-34h6 for atomic, all-or-none compound-job
  accounting. The latest review-fix validation reran 42 focused tests plus
  formatting and clippy; the full Hallpass suite was not run in this worker
  lane.
- Source: the owner's local checkout `~/src/hallpass`, whose `origin` is
  `https://github.com/bobisme/hallpass.git`. This local revision was not pushed
  by bn-34h6 and Hallpass is not on crates.io, so Teapot retains the read-only
  snapshot until the revision is published and reviewed for a pinned remote
  dependency.
- Licence: `MIT OR Apache-2.0` (declared in its `Cargo.toml`; since this
  revision the snapshot carries `LICENSE-MIT` and `LICENSE-APACHE`).
- Used as `hallpass = { path = "vendor/hallpass", default-features = false }`.
  `default-features = false` drops clap and the binary. Library
  dependencies: `rustix` (new at this revision), `serde`, `serde_json`, `sha2`,
  `thiserror`, `time`, `toml`. The directory is in the
  workspace `exclude`, so it is not a member and `just check` does not format or
  lint it.

**Do not edit anything under `vendor/hallpass`.** Fix hallpass in its own
repository and refresh the snapshot. One vendored file differs from the
revision: `vendor/hallpass/Cargo.toml` has these lines appended.

    +
    +# teapot: make hallpass its own workspace root so a surrounding workspace (a maw
    +# workspace under another teapot checkout) cannot claim it. See vendor/README.md.
    +[workspace]

Why: maw workspaces live under `/home/bob/src/teapot/.maw/workspaces/`, so cargo
walks past a workspace's own `exclude` to the parent checkout's workspace, and
`cargo fmt --all` (which also visits path dependencies) failed with "current
package believes it's in a workspace when it's not". Nothing else in the file
changes. After a refresh, re-append these lines (the verify script does the same
before it compares).

Dropped from the archive: `.bones/` (the only tool directory it contained; it
has no `.maw`, `.agents`, `.claude` or CI files). Kept: `Cargo.toml`,
`Cargo.lock`, `README.md`, `LICENSE-MIT`, `LICENSE-APACHE`, `rustfmt.toml`,
`.gitignore`, `src/`, `docs/`, `tests/`.

### Refresh

    git -C ~/src/hallpass archive --format=tar <revision> | tar -x -C vendor/hallpass --exclude='.bones'

into a new empty `vendor/hallpass`, append the lines above to its `Cargo.toml`. Then update the revision here and in
`vendor/verify-hallpass.sh`, the checksum below, `notes/hallpass-api.md`, and run
`cargo deny check` and, if the tree changed, `cargo about generate`.

### Verify

    vendor/verify-hallpass.sh ~/src/hallpass

It archives the revision into a new temporary directory (printed, left in place),
appends the same `[workspace]` lines, and runs `diff -r` against `vendor/hallpass`. It prints `OK` and exits 0 on a
match.

Checksum of the tracked tree, from the root of the repository:

    git ls-files -s vendor/hallpass | sha256sum
    9fe58cc1fcbee7bbdcb343d2eca02594fda065461c57253fbfa9de2ca1da107a

### Removal

The bone "Replace vendored hallpass with a pinned git or crates.io dependency"
removes `vendor/` once the pinned revision is published and that migration is
reviewed.
