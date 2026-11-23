# vendor/

## hallpass

A read-only snapshot of `hallpass`, the engagement-rules library teapot's pass
gate depends on (`notes/hallpass-api.md`).

- Revision: `44f749ac158e8378705bab80d855ed0a1f634a54` ("Close ten reviewed and
  integrated Hallpass improvements", 2026-11-22), version 0.2.0. Refreshed from
  `df90119` (2026-11-19) by bn-rf42 for the caller references on spends that
  bn-6e58 needs; hallpass's own suite passed in a clean export of this revision
  (256 tests, 0 failed). Nothing in teapot calls the new API yet.
- Source: the owner's local checkout `~/src/hallpass`. It has no git remote and
  is not on crates.io, so a git or registry dependency is not possible yet.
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
    b23b87402628cddbf67604a2f707e143f1733995f4df43f96af3d5788f476a7e

### Removal

The bone "Replace vendored hallpass with a pinned git or crates.io dependency"
removes `vendor/` once hallpass has a remote.
