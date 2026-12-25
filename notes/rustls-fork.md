# Our fork of rustls

teapot is built with <https://github.com/bobisme/rustls>, branch `teapot-X`:
rustls's release `v/X` and a few commits on top (bn-143a1). They let a caller say
what a ClientHello looks like. [mirror-prototype.md](mirror-prototype.md) says why
teapot needs that and which other ways were tried.

- The commit is pinned in `[patch.crates-io]` of the root `Cargo.toml`.
- [rustls-fork.diff](rustls-fork.diff) is the whole difference from the release.
  Review the fork there: `just package-check` (also in CI and at a release)
  fails if the pinned commit is anything but the release and that diff.
  `just rustls-fork check` does only that. Both read the checkout cargo builds
  from, with its history, so they need no network after a build. If it is not
  there and cannot be fetched, or has no history, they fail.
- `just deny` (also in CI) and `pin` compare the release itself with the crate on
  crates.io: each file, and the dependencies it takes from the workspace. This
  needs the network if cargo has no copy of the crate. `package-check` does not do
  it, but the release's commit is in the diff, so another one shows in a review.
- The rules are in the fork's `rustls/src/client/shape.rs`, their tests in
  `shape_test.rs`. What a browser sends is not in the fork; teapot knows that.
- A shape may name a signature scheme twice, because Safari does. That is from
  wreq-util 3.0.0-rc.14, where every Safari profile has `rsa_pss_rsae_sha384`
  twice. We have not captured a hello of Safari.
- The answer to Chrome's extension 4832 (server padding, an experiment of
  BoringSSL's that no specification names) is ignored. It must have as many bytes as
  the hello asked for, and what they are does not matter: so does BoringSSL's client.
- Nothing in teapot sets a shape yet. `the_hello_is_the_one_of_the_published_rustls`
  (teapot-engine, `tls/client_config.rs`) holds teapot's own hello to the bytes
  recorded with rustls from crates.io.

## Advisories

`cargo deny` reports an advisory only for a crate from crates.io, so for the fork it
is silent. `just deny` therefore also checks the release each of our forks was made
from (`scripts/deny_forks.py`). When it fails for rustls, move the fork to the
release with the fix, as below.

## What may differ without a shape

Only how three errors look. What rustls refused is still refused.

- A TLS 1.3 certificate with an extension rustls does not know is refused one step
  after parsing. A message with a second fault may be refused for that one.
- If that certificate was compressed, the alert is `decode_error` instead of
  `bad_certificate`.
- A `record_size_limit` nobody asked for, with a body that is not two bytes, gets
  `decode_error` instead of `unsupported_extension`.

## A new rustls release

```sh
just rustls-fork move ~/src/rustls 0.23.50   # fetches the tag, checks it is the crate on crates.io
just rustls-fork test ~/src/rustls           # rustls's own tests on both, and what differs
git -C ~/src/rustls push origin teapot-0.23.50
just rustls-fork pin ~/src/rustls            # Cargo.toml and rustls-fork.diff, after the same check as `move`
cargo build                                  # Cargo.lock
just check-all
```

`~/src/rustls` is any clone of the fork. Push a new branch for each release and
never rewrite or force-push one: teapot's commits are pinned to it. A change to the
fork is a new commit on top, then `pin`. If a commit does not apply, `move` stops
there; resolve it as in any cherry-pick.

For another commit on the same release, the release need not run again. Its results
are kept in `~/.cache/teapot-rustls-suite/tag-0.23.49.results` (not in `/var/tmp`,
which is cleaned after 30 days):

```sh
just rustls-fork suite ~/src/rustls /var/tmp/teapot-<bone>/fork.results
just rustls-fork compare ~/.cache/teapot-rustls-suite/tag-0.23.49.results /var/tmp/teapot-<bone>/fork.results
```

They are from Rust 1.100.0, OpenSSL 4.1.1, Go 1.26.4 and btls-sys 0.5.6. With another
version of one of these, or without the file, run `test`, and keep its
`target/fork-test/release.results` there.

`test` takes about 40 minutes on a busy machine. It runs the steps of rustls's CI
that need no network, and BoringSSL's protocol tests (BoGo):

- BoGo's runner comes from cargo's copy of btls-sys, not from the commit rustls
  tests with, which would need the network. It wants other names for some errors,
  so about 210 tests fail on every rustls. `test` compares what rustls answered in
  those too.
- With OpenSSL 4.1, 4 of rustls's 11 OpenSSL tests fail on every rustls: it reports
  a connection that ends without a close_notify. With 3.5 all pass. To use another
  one than the system's, set `OPENSSL_INCLUDE_DIR` and `OPENSSL_LIB_DIR`.
- Not run: rustls's fuzzers, its valgrind and connect tests, other platforms, and
  Rust 1.71, the oldest it supports.
