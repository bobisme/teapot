# Licensing

teapot's own code is `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`, and
`license = "MIT OR Apache-2.0"` in every `Cargo.toml`, inherited from the
workspace). The decision and its reasons are in `notes/plan.md` section 1.1.

`asupersync` and the `ftui-*` crates (17 rider crates in M0; Cargo.lock now holds 18, 17 of them in the release build, the 18th being the dev-only `ftui-harness`; teapot uses the `ftui-*` crates directly and not the `ftui` facade, which would pull in crossterm) are `LicenseRef-MIT-OpenAI-Anthropic-Rider`:
MIT plus a rider. The rider stays out of teapot's own licence and travels only in
`THIRD-PARTY-NOTICES`, which ships with every binary.

## Vendored hallpass

`vendor/hallpass` is a read-only snapshot of the owner's own `hallpass` project
(`MIT OR Apache-2.0`), kept until it has a git remote (`vendor/README.md`). It
is outside the workspace members. `cargo deny check` and `cargo about` still see
it as a normal path dependency, so no `deny.toml` entry is needed: its licence is
on the allow-list and path sources are not "unknown registry" or "unknown git".
It is listed in `THIRD-PARTY-NOTICES`: it is a separate project from this
package, and listing it is the safe choice. Since revision `44f749ac` (bn-rf42)
the snapshot carries its own `LICENSE-MIT` and `LICENSE-APACHE`.

## Lua (M3)

teapot embeds Lua 5.4.9 through `mlua` 0.12 (`lua54`, `vendored`,
`serialize`; plan 8). `mlua`, `mlua-sys` and `lua-src` are MIT, already on the
allow-list, so `deny.toml` needs no entry. The vendored C sources are Lua's
own, MIT, "Copyright (C) 1994-2026 Lua.org, PUC-Rio" (the end of
`lua-5.4.9/lua.h` in `lua-src`). The `lua-src` package's `LICENSE` carries an
older copy of that notice (1994-2017) after its own, so `about.hbs` prints the
Lua 5.4.9 notice itself in section 3. On a bump of `mlua` or `lua-src`, check
the Lua version that `lua54` selects and update section 3 to its `lua.h`.

## HTML parsing (M4)

teapot-core parses captured HTML with `scraper` 0.29 (ISC), which builds on
`html5ever`, `markup5ever`, `tendril` and `web_atoms` (MIT OR Apache-2.0), and
joins crawled links with `url` 2.5 (MIT OR Apache-2.0); plan 5.3, bn-1d7b.
`scraper`'s CSS selector half is Servo's `selectors`, `cssparser`,
`cssparser-macros` and `dtoa-short`, which are MPL-2.0. MPL-2.0 is a
file-level copyleft: it covers those crates' own files (changes to them must be
published under MPL-2.0), not teapot's code that links them. teapot uses them
unmodified from crates.io, where their source stays available, and
`THIRD-PARTY-NOTICES` carries the MPL-2.0 text under their names. `deny.toml`
allows MPL-2.0 for those four crates by name only, so any other MPL-2.0 crate
still fails the check. A version bump of `scraper` that brings another MPL-2.0
crate needs that crate added there, after the same review.

## Public Suffix List (M6)

`publicsuffix` 2.3.0 and `psl-types` 2.0.11 are dual-licensed under MIT or
Apache-2.0, both allowed by `cargo deny check`. The Public Suffix List data
is separately licensed under MPL-2.0. The unmodified file lives at
`crates/teapot-core/src/names/public_suffix_list.dat` with its upstream notice.
Section 4 of `THIRD-PARTY-NOTICES` identifies the data and where to obtain its
source. The Rust crate's licence is listed in section 2.

The upstream snapshot is `2026-11-23_11-59-57_UTC`, commit
`763a4c200052f4cbc42fc123d2a80ff9437103c7` (SHA-256
`bfddd30f5dfe9c267ef732e3862ace9f1765e77582c2211c2667c933dbe18bde`). Refresh
it from the official download and update this record and the snapshot date
assertion. The build embeds the checked-in copy for offline use.
`teapot version --json` reports `public_suffix_list_date` from its header.
[Official Public Suffix List download](https://publicsuffix.org/list/public_suffix_list.dat)

## Optional impersonate backend (M6)

The `impersonate` feature uses exact release-candidate versions of `wreq` and
`wreq-util`, with Tokio confined to the private `teapot-impersonate` worker
thread. The default build leaves those optional dependencies disabled.
`webpki-root-certs` supplies Mozilla root-certificate data under
CDLA-Permissive-2.0, which is in the ordinary allow-list. `wreq`, `wreq-util`,
`btls` and the other Rust dependencies use already accepted permissive
licences.

`btls-sys 0.5.6` vendors BoringSSL. Cargo metadata reports only the Rust FFI
wrapper's MIT licence, so section 5 of `about.hbs` separately reproduces the
complete vendored `deps/boringssl/LICENSE` (Apache-2.0 plus notices for support
code). Recheck and replace that verbatim section whenever `btls-sys` changes.

## Checks

`cargo deny check` (config: `deny.toml`) fails if any crate has a licence that is
not on the allow-list. The rider is allowed only for the named `asupersync`,
`asupersync-macros`, `franken-*` and `ftui-*` crates. A new crate that declares
the rider, or any other unlisted licence, fails the check.

## Regenerate THIRD-PARTY-NOTICES

Install `cargo-about` at the version used in CI:

    cargo install --locked cargo-about --version 0.9.3 --features cli

Run `just notices` after any dependency change and commit the result. The
recipe generates from the locked, all-features workspace graph to cover
optional backends in the release notice set. It normalizes CRLF line endings
from registry licence files to LF. CI runs the same recipe and compares the
result byte-for-byte with the committed file.

The config is `about.toml`; the template is `about.hbs`. cargo-about cannot bundle
the text of a `LicenseRef-*` licence, so `about.hbs` holds the rider text itself
and lists the crates that declare it. Generation prints one "has no license file"
warning per rider crate; that is expected, since the template covers them.

Own crates (`publish = false`) are left out of the notices.

## Changing asupersync or frankentui

A version bump of either library, or of any `ftui-*`/`franken-*`/`asupersync-*`
crate, needs a fresh licence review first. A licence can change between releases.
Check that:

- the crates' `license` field is still the rider identifier;
- the `LICENSE` text still matches the text in `about.hbs` (the asupersync package
  ships it as `LICENSE`; frankentui has it at the repository root; both were
  byte-identical at 0.6.2 and 0.7.0);
- any new crates they pull in have an entry in `deny.toml` if they carry the rider.

Then update `deny.toml` and `about.hbs` if needed and regenerate the notices.
