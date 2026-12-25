# Licensing

teapot's own code is `MIT OR Apache-2.0` (`LICENSE-MIT`, `LICENSE-APACHE`, and
`license = "MIT OR Apache-2.0"` in every `Cargo.toml`, inherited from the
workspace). The decision and its reasons are in `notes/plan.md` section 1.1.

The Linux x86_64 release graph contains 17 crates under
`LicenseRef-MIT-OpenAI-Anthropic-Rider`. Five come from asupersync and twelve
from Frankentui. Cargo.lock also contains the dev-only `ftui-harness`, which
brings the lockfile count to 18. Teapot depends directly on the `ftui-*` crates
to avoid the `ftui` facade's crossterm dependency. The rider travels in
`THIRD-PARTY-NOTICES`, which ships with every release binary.

## ftui-core fork

`ftui-core` 0.7.0 comes from the owner's fork, `https://github.com/bobisme/frankentui`,
pinned by rev `cd10b2a2983f3e6567b89c182257904a8710f2db` in the root
`[patch.crates-io]`: tag v0.7.0 plus one fix to the terminal probe
(`caps_probe.rs` reads the tty directly instead of through a `BufReader`,
bn-32iq). The licence is the same rider as upstream.
`deny.toml` lists the fork in `allow-git` and keeps the `ftui-core` rider
exception, which is keyed on the crate name. `scripts/package_check.py`
accepts only that exact git source and rev for `ftui-core`.

## rustls fork

`rustls` comes from our fork, `https://github.com/bobisme/rustls`, pinned by rev
in the root `[patch.crates-io]`: the release on crates.io plus the few commits
in `notes/rustls-fork.diff` (bn-143a1, `notes/rustls-fork.md`). The licence is
the same, Apache-2.0 OR ISC OR MIT, for the added parts too. The fork keeps
rustls's licence files, says in `TEAPOT.md` that it is not rustls, and marks
each changed file, as section 4(b) of the Apache licence asks. The notices say
that it is a modified rustls. `deny.toml` lists the fork in `allow-git`, and
`scripts/package_check.py` accepts only the pinned commit, and only if it is
rustls's release and that diff.

## hallpass

`hallpass`, the owner's own engagement-rules library, comes from crates.io at
exactly `=0.2.0` with `default-features = false` (`notes/hallpass-api.md`).
It is `MIT OR Apache-2.0`, on the allow-list, and a crates.io source, so
`deny.toml` needs no entry for it. It is listed in `THIRD-PARTY-NOTICES` with
its `LICENSE-MIT`, which `just package-check` requires.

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

## Parameter word list (M6.5)

Hidden-parameter discovery (`core::param_candidates`, bn-39uj) tries the
names in `crates/teapot-core/wordlists/param-names.txt`, compiled into the
binary. The teapot authors wrote it for teapot. It is not copied or adapted
from any other word list (SecLists, Arjun, param-miner and the like), so it
carries teapot's own licence, `MIT OR Apache-2.0`, stated in
`param-names.LICENSE` beside it. Its header records its name, version,
date, provenance and count.

Section 6 of `THIRD-PARTY-NOTICES` names the list, its version and its
licence, so every data file in the binary is accounted for.
`teapot version --json` reports the same as `param_word_list`. A
teapot-core test keeps the header, the constants in `param_candidates`,
`about.hbs` and the notices in step, and `just package-check` requires
section 6. On a change to the names, raise the version and the date in the
header and in `param_candidates::WORD_LIST`, then run `just notices`. Never
add names from another list without a licence review.

## YAML parsing (M6.5)

`api import` reads YAML API descriptions with `saphyr-parser` 0.4.1
(bn-3hnr). It is `MIT OR Apache-2.0` and pulls in `arraydeque` 0.5.1 (`MIT
OR Apache-2.0`) and `thiserror`. All are on the allow-list, so `deny.toml`
needs no entry. `THIRD-PARTY-NOTICES` lists both crates.

It was chosen over the alternatives for these reasons:

- `serde_yaml` is archived and no longer maintained. `serde_yml` and
  `serde_norway` are forks of it with their own maintenance and `unsafe`
  questions.
- `saphyr-parser` is the maintained successor of `yaml-rust2`, by the same
  people, with releases in November 2026. It is pure Rust and has no
  `unsafe` code of its own. `arraydeque` has some, but teapot does not use
  the buffered input that needs it.
- teapot uses only its event parser. teapot builds the tree itself and
  enforces its own limits on size, nesting, values, string length and alias
  expansion (`core::api_doc`). It does not rely on the parser's defaults.

## QR codes (M6.5)

`teapot proxy qr` draws the setup URL with `qrcodegen` 1.8.0 (bn-2id7), the
reference encoder by Project Nayuki. It is `MIT`, one source file with
`#![forbid(unsafe_code)]` and no dependencies. `THIRD-PARTY-NOTICES` lists
it. The tests decode the code with `rqrr` 0.11.0 (`(MIT OR Apache-2.0) AND
ISC`), a dev-dependency with default features off, which pulls in `g2p`,
`g2gen` and `g2poly` (`MIT/Apache-2.0`). It is not shipped. All are on the
allow-list, so `deny.toml` needs no entry.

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

## TLS crypto: AWS-LC

teapot's own TLS takes its cryptography from `aws-lc-rs` 1.20.0, which
compiles AWS-LC through `aws-lc-sys` 0.48.0 (bn-3mmjy). It is there for the
post-quantum key exchange X25519MLKEM768, which `ring` does not have. The
licences are `ISC AND (Apache-2.0 OR ISC)` for `aws-lc-rs`, and for
`aws-lc-sys` the same with parts under Apache-2.0, MIT and BSD-3-Clause. The
one other new crate, `dunce` 1.0.5 (build only), is `CC0-1.0 OR MIT-0 OR
Apache-2.0`. All are on the allow-list, so `deny.toml` needs no entry.

cargo-about lists both crates but cannot fill in their copyright notices, so
section 7 of `about.hbs` reproduces the `LICENSE` of `aws-lc-sys` verbatim and
the ISC licence of `aws-lc-rs`. `just package-check` compares them with the
pinned crates. Replace that section whenever either crate changes.

`ring` stays in the tree: asupersync's `tls` feature, `rcgen` and `token sign`
use it.

## Checks

`cargo deny check` (config: `deny.toml`) fails if any crate has a licence that is
not on the allow-list. The rider is allowed only for the named `asupersync`,
`asupersync-macros`, `franken-*` and `ftui-*` crates. A new crate that declares
the rider, or any other unlisted licence, fails the check.

`cargo deny` reports advisories only for crates from crates.io. For the crates that
come from a fork, `just deny` also checks the releases the forks were made from
(`scripts/deny_forks.py`).

`just package-check` verifies archive documents, workspace licences, dependency
coverage, the rider exceptions in `deny.toml`, and the verbatim rider, hallpass,
BoringSSL and AWS-LC notices. With no archive argument it packages the committed
notices into a temporary fixture. CI runs that check and compares the notice
bytes against fresh generation. `just release` checks its finished archive
before moving the release outputs into `dist/`.

## Regenerate THIRD-PARTY-NOTICES

Install `cargo-about` at the version used in CI:

    cargo install --locked cargo-about --version 0.9.3 --features cli

Run `just notices` after any dependency change and commit the result. The
recipe generates from the locked Teapot package graph with the `impersonate`
feature for the release target. It normalizes CRLF line endings from registry
licence files to LF. CI uses `just package-check` to compare the result
byte-for-byte with the committed file.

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
- the root `LICENSE` text at every published revision still matches the text
  in `about.hbs`. The check reads asupersync's packaged `LICENSE` directly and
  verifies the source, version, repository and published revision of each
  rider crate. The three repository-root files share the SHA-256 pinned in
  `scripts/package_check.py`. Update those pins when reviewing a new revision.
  [asupersync 0.6.2](https://raw.githubusercontent.com/Dicklesworthstone/asupersync/a5d23e8dd2c8d776bd02e2da8e38e6296600e84c/LICENSE),
  [asupersync's 0.6.0 support crates](https://raw.githubusercontent.com/Dicklesworthstone/asupersync/f9e5c17e45939818eeb025f7c6ab440ca7f7174e/LICENSE),
  [Frankentui 0.7.0](https://raw.githubusercontent.com/Dicklesworthstone/frankentui/798efa0bb746601cea78b75ad8bc859f738a6456/LICENSE).
- any new crates they pull in have an entry in `deny.toml` if they carry the rider.

Then update `deny.toml` and `about.hbs` if needed and regenerate the notices.
