# vendor/

## hallpass

A read-only snapshot of `hallpass`, the engagement-rules library teapot's pass
gate depends on (`notes/hallpass-api.md`).

- Revision: `df90119121e13205e2a3b69426b4221ae9ef043c` ("a destination can list
  the only host names it is approved for"), version 0.1.0.
- Source: the owner's local checkout `~/src/hallpass`. It has no git remote and
  is not on crates.io, so a git or registry dependency is not possible yet.
- Licence: `MIT OR Apache-2.0` (declared in its `Cargo.toml`; the snapshot has no
  licence files, see `docs/licensing.md`).
- Used as `hallpass = { path = "vendor/hallpass", default-features = false }`.
  `default-features = false` drops clap and the binary. The directory is in the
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
`Cargo.lock`, `README.md`, `rustfmt.toml`, `.gitignore`, `src/`, `docs/`, `tests/`.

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
    1d49834db7a3bdfb57599f50e2158a33184523134e1fe009aff7228dc4943c7d

### Removal

The bone "Replace vendored hallpass with a pinned git or crates.io dependency"
removes `vendor/` once hallpass has a remote.
