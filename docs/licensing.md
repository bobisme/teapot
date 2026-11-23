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
package, and listing it is the safe choice. The snapshot has no licence file of
its own, so the notices use the standard MIT text for it. Ask the hallpass
project to add `LICENSE-MIT` and `LICENSE-APACHE` before it is published.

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

## Checks

`cargo deny check` (config: `deny.toml`) fails if any crate has a licence that is
not on the allow-list. The rider is allowed only for the named `asupersync`,
`asupersync-macros`, `franken-*` and `ftui-*` crates. A new crate that declares
the rider, or any other unlisted licence, fails the check.

## Regenerate THIRD-PARTY-NOTICES

Needs `cargo-about` (`cargo install --locked cargo-about --features cli`).
Regenerate after any change to the dependency tree (and commit the result):

    cargo about generate about.hbs -o THIRD-PARTY-NOTICES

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
