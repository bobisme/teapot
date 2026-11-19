# hallpass API that teapot depends on

Pinned revision: `df90119121e13205e2a3b69426b4221ae9ef043c` ("a destination can list the only host names it is approved for"), version 0.1.0, `MIT OR Apache-2.0`, Unix only. Read on 2026-11-19 from `~/src/hallpass` (`src/`, `docs/spec.md`, `docs/PASS-FORMAT.md`). `spikes/hallpass-pin` builds against it on Rust 1.100.0 and has ten tests for the points below. hallpass declares no `rust-version`; edition 2024.

Dependency: `hallpass = { path = "vendor/hallpass", default-features = false }` in the root `[workspace.dependencies]`; `crates/teapot-engine` uses `hallpass.workspace = true`. `vendor/hallpass` is a read-only snapshot of the pinned revision (`vendor/README.md`; one appended `[workspace]` table in its `Cargo.toml`, checked by `vendor/verify-hallpass.sh`), excluded from the workspace members, so `just check` does not format or lint it. The `cli` feature (default) is only clap and the binary, so turning it off drops clap. Library dependencies: `serde`, `serde_json`, `sha2`, `thiserror`, `time`, `toml`. hallpass re-exports `time`; the `time::macros` need `time` as a direct dependency of the caller, so teapot should depend on `time` itself.

hallpass has no git remote and is not on crates.io, hence the snapshot (decided 2026-11-19). When it has a remote, bone bn-2pp "Replace vendored hallpass with a pinned git or crates.io dependency" swaps the path for a pinned git dependency and removes `vendor/`. `tests/hallpass_vendored.rs` in the engine proves the dependency links.

## Surface

| Item | Notes |
|---|---|
| `hallpass::load(&Path) -> Result<LoadedPass, Error>` | Refuses symlinks, non-regular files, group or other writable files, over 1 MiB (`MAX_PASS_BYTES`). `LoadedPass { pass, digest, path }` |
| `Digest` | SHA-256 of the exact file bytes, displayed `sha256:<hex>`; `Digest::of(bytes)`, `FromStr`. Any edit changes it. Re-reading is `load` again and comparing digests; there is no watcher type |
| `Target { ip: IpAddr, port: u16, protocol: Protocol }` | Public fields, built directly or parsed from `ADDR:PORT/PROTO` (`[v6]:port/proto`). `Protocol::{Tcp, Udp}` |
| `Pass::permits(&Target, now, needed) -> Decision` | `permits_named` with no name |
| `Pass::permits_named(&Target, Option<&HostName>, now, needed) -> Decision` | Pure. `now: OffsetDateTime` and `needed: Duration` come from the caller (`Duration::ZERO` for "now") |
| `Decision::{Allowed { label }, Refused(Refusal)}` | `Refusal { code: RefusalCode, message: String }` |
| `Pass::check_window(now, needed) -> Result<(), Refusal>`, `Pass::window_at(now) -> WindowState` | Window and revocation only |
| `Pass::destination_for(ip, port, protocol)` | Matching destination; ignores window and names |
| `spend(path, &SpendRequest, now) -> Result<SpendOutcome, Error>`, `spend_in(.., &StateDir)` | Locks, re-reads the pass, verifies the whole ledger and its witness, syncs. `SpendRequest { counter, amount (1..=MAX_CEILING), note, expect_digest, needed }`. A refusal comes back in `SpendOutcome.refusal`, nothing recorded; anything that prevents a sure decision is an `Err`. `spend` finds the witness directory from `XDG_STATE_HOME` or `HOME`; tests use `spend_in` with a temporary `StateDir` |
| `Pass` fields | `id`, `name`, `approval` (`owner`, `reference`, `operator`, `valid_from`, `valid_until`, `revoked`, `revoked_reason`), `destinations`, `ceilings`. `Pass`, `Destination`, `Approval` and `RefusalCode` are `#[non_exhaustive]`: they cannot be built outside hallpass except by `Pass::parse(text)`, and a `match` on `RefusalCode` needs a wildcard arm |

## Order of decisions

In `permits_named`, first refusal wins: the window (`revoked`, `not-yet-valid`, `expired`, `window-too-short`); an IPv6 form that carries IPv4 (`embedded-ipv4`); the network or directed broadcast address of a listed network of /30 or broader (`network-or-broadcast`, unless listed alone); then the destinations. The first destination, in file order, that contains the address and matches protocol and port, and that lists no names or lists the query's name, allows. If matching destinations exist but none passes the name check: `name-required` (no name given) or `name-not-listed`. If some destination contains the address but not with this protocol and port: `port-not-listed`. Otherwise `address-not-listed`. A name never grants.

## Refusal codes (`RefusalCode::as_str`)

`not-yet-valid`, `expired`, `revoked`, `window-too-short`, `embedded-ipv4`, `network-or-broadcast`, `address-not-listed`, `port-not-listed`, `name-required`, `name-not-listed`, `unknown-counter`, `ceiling-reached`, `pass-changed`. The last three come from `spend`.

## Canonical host names (`HostName`)

- Stored form: ASCII lower case, no trailing dot, at most 253 characters, labels of 1 to 63 characters made of letters, digits, `-`, `_`, not starting or ending with `-`. Single labels and underscores are valid.
- `HostName::canonical(text)`: the form a pass file must use. Refuses upper case and a trailing dot, naming the right spelling.
- `text.parse::<HostName>()`: the form a tool asks with. Accepts upper case and exactly one trailing dot and normalizes them. Refuses: empty, non-ASCII (write `xn--`), any `*` (no wildcards, in a pass or a query), an IP address in either family, a port (`a:443`), a second trailing dot, whitespace, a scheme or a path, empty labels, bad characters.
- hallpass has no IDNA conversion, does not split ports, and does not unmap IPv4-mapped addresses. teapot does those before asking.
- A pass lists at most `MAX_NAMES` = 64 names per destination, no duplicates, and an empty `names = []` is an error. Matching is on the whole name; no suffix or parent matching.
- IPv4-mapped IPv6 (`::ffff:a.b.c.d`), IPv4-compatible, NAT64, 6to4, Teredo, ISATAP and SIIT forms are refused with `embedded-ipv4` in a query and in a pass. teapot unmaps the mapped form with `IpAddr::to_canonical` and asks about the IPv4 address; the others fail the request.

## CLI exit codes

0 ok or allowed; 2 refused by the pass; 1 any other error, including usage errors. `--format json` prints one JSON object. playpen follows the same convention.

## Open questions for the hallpass project

1. Publish hallpass to a git remote or crates.io, so teapot can drop the vendored snapshot (decided for teapot on 2026-11-19: vendored at `df90119` until then; bn-2pp does the swap). Add licence files (`LICENSE-MIT`, `LICENSE-APACHE`): the snapshot has none.
2. Move playpen's pass-watch edit judgement (`pass::PassWatch`: what a re-read pass permits, changed `id` or owner, changed destination in use) into the hallpass library, so teapot and playpen apply one rule. teapot re-reads every second and playpen every two.
3. Exit codes: hallpass and playpen use 2 for "refused" and 1 for any other error. teapot uses 1 usage, 2 system error, 3 gate failed, 4 refused. Decided 2026-11-19: teapot keeps its five codes, and where it wraps hallpass or playpen it translates their 2 into 4. hallpass and playpen do not change. Closed.
4. Optional, not needed for M1: a `HostName` constructor that accepts a Unicode name and converts it to `xn--` form, or a statement that this stays the caller's job. Wildcards are not asked for; the plan lives with their absence.
