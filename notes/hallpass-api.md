# hallpass API that teapot depends on

Source: crates.io `hallpass` **0.2.0**, pinned exactly:
`hallpass = { version = "=0.2.0", default-features = false }` in the root
`[workspace.dependencies]`; `crates/teapot-engine` and `crates/teapot-lab`
(tests only) use `hallpass.workspace = true`. 0.2.0 was published on
2026-11-30 from the owner's `~/src/hallpass` commit
`c49daca22181193d5b0299a6767336c96d3707f8`
(`https://github.com/bobisme/hallpass.git`), `MIT OR Apache-2.0`, Unix only,
edition 2024, no `rust-version`. bn-2pp moved teapot to it from a vendored
snapshot of `7c06ea8` (also numbered 0.2.0, 168 commits earlier) and removed
`vendor/hallpass`; "Port to crates.io 0.2.0" below lists what changed for
teapot. `tests/hallpass_crate.rs` in the engine proves the dependency links.

**State from the vendored hallpass before crates.io 0.2.0 is not read.** It
kept the witness in `<pass id>.witness` and sibling files; 0.2.0 keeps one
`<pass id>.state`, and a ledger with entries and no state file is refused
(`ledger-unwitnessed`) until `hallpass ledger adopt`. Owner decision
2026-11-30: accepted with no migration, as teapot had no users yet.

The `cli` feature (default) is clap and the binary, so turning it off drops
clap. Library dependencies: `rustix`, `serde`, `serde_json`, `sha2`,
`thiserror`, `time`, `toml`. hallpass re-exports `time`; the `time::macros`
need `time` as a direct dependency of the caller, so teapot depends on `time`
itself. Ledger recovery (`ledger adopt`, `ledger repair`, `ledger
references`, `doctor`) is in the hallpass command line only; teapot never
does it and names the command instead.

## Surface

| Item | Notes |
|---|---|
| `hallpass::load(&Path) -> Result<LoadedPass, Error>` | Refuses symlinks, non-regular files, group or other writable files, files owned by another user (not root), over 1 MiB (`MAX_PASS_BYTES`). `LoadedPass { pass, digest, path, .. }` |
| `Digest` | SHA-256 of the exact file bytes, displayed `sha256:<hex>`; `Digest::of(bytes)`, `FromStr`. Any edit changes it. Re-reading is `load` again and comparing digests; there is no watcher type |
| `Target` | Fields private since crates.io 0.2.0: `Target::new(ip, port, protocol)` or `Target::tcp(ip, port)` (port 0 is an error), `ip()`, `port()`, `protocol()`, or parsed from `ADDR:PORT/PROTO` (`[v6]:port/proto`). `Protocol::{Tcp, Udp}` |
| `Pass::permits(&Target, now, needed) -> Decision` | `permits_named` with no name |
| `Pass::permits_named(&Target, Option<&HostName>, now, needed) -> Decision` | Pure. `now: OffsetDateTime` and `needed: Duration` come from the caller (`Duration::ZERO` for "now") |
| `Decision::{Allowed { label }, Refused(Refusal)}` | `Refusal { code: RefusalCode, message: String }` |
| `Pass::check_window(now, needed) -> Result<(), Refusal>`, `Pass::window_at(now) -> WindowState` | Window and revocation only |
| `Pass::parse(text)` | Also how teapot's tests read a network (`destinations[i].network`): the address parser is private |
| `Hallpass::open(pass)` | The one entry point for counting: `.state_dir(StateDir)` (default `StateDir::from_env()`), `.at(now)` (teapot's clock), then `.spend`, `.spend_batch`, `.receipt`, `.ledger`. teapot sets no lock timeout (the spend thread waits for the locks). Each call re-reads the pass, verifies the whole ledger against its state file, decides and syncs. A refusal comes back in `refusal`, nothing recorded; anything that prevents a sure decision is an `Err` |
| `SpendRequest::new(Charge::new(counter, amount))` | One owned, `#[non_exhaustive]` request with builders `.note`, `.digest` (refuse unless the pass still has these bytes), `.caller_ref`, `.require_new_ref()`, `.to(target)`. With one charge and no reference or target it writes a plain spend line (teapot's blocks: `requests`, `allocator::NOTE`, the gate's digest). A referenced send adds `.caller_ref(teapot/<project>/<REF>[/<n>])`, `.require_new_ref()` and `.to(target)` when the target is a listed IP address; a target is always recorded in the receipt (there is no separate `record_target` any more) |
| `SpendOutcome` | `refusal`, `charges[0]` (`spent`, `total`, `remaining`), `seq`, `digest`, `pass_id`, `warnings`, `receipt` |
| `Hallpass::spend_batch(&[SpendRequest])` | Atomically decides 1 to `MAX_DEBIT_BATCH_UNITS` (1024) referenced units under one lock; teapot's compound jobs send one charge of 1 on `requests` per unit. A refusal commits none and names the **0-based** `refused_unit` (teapot does not show it). Success: one `BatchUnitOutcome` per unit (`caller_ref`, `seq`, `receipt`), `charges[0].spent` after the batch. One synced `debit-batch` (version 2) line holds the batch |
| `Hallpass::receipt(caller_ref)` | `evidence::ReceiptLookup` (`result`, `matches[]` with `seq`, `time`, `digest`, `charges`, `receipt: ReceiptView`). It loads the pass itself; teapot refuses a lookup whose pass id differs from the pass it checked |
| `Hallpass::ledger()` | Read-only `LedgerView` (`debits`, `reconciliations`, `unreconciled_adoption`, `tally`, `witness`). teapot's job lookups require the witness status to be `fresh`, `matches` or `extended`; its `pass show` ceilings read `tally` |
| `Pass` fields | `id`, `name`, `approval` (`owner`, `reference`, `operator`, `valid_from`, `valid_until`, `revoked`, `revoked_reason`), `destinations`, `ceilings`. `Pass`, `Destination`, `Approval` and `RefusalCode` are `#[non_exhaustive]`: they cannot be built outside hallpass except by `Pass::parse(text)`, and a `match` on `RefusalCode` needs a wildcard arm |

Made crate-private in crates.io 0.2.0 and now teapot's own copies:
`display_safe` and `stamp` (`teapot_engine::text`), and the test for IPv6
forms that carry IPv4 (`gate::decide`, the relay's off-pass test). hallpass's
own `tally` is gone; tests read a ledger with `teapot_lab::ledger`.

### State directory for embedded engines

Set `EngineOptions::hallpass_state_dir` to `Some(hallpass::StateDir::new(path))`
to place Hallpass's state file (`<pass id>.state`) and lock file directly in `path`. The engine uses
that directory for block spends, referenced debits and receipt lookups. The
ledger stays beside the pass. Use the same directory for all accounting on the
same pass to preserve rollback detection. The lab passes a directory in its
temporary fixture. The default, `None`, uses `$XDG_STATE_HOME/hallpass`, or
`$HOME/.local/state/hallpass` when `XDG_STATE_HOME` is unset, empty or relative.

## Order of decisions

In `permits_named`, first refusal wins: the window (`revoked`, `not-yet-valid`, `expired`, `window-too-short`); an IPv6 form that carries IPv4 (`embedded-ipv4`); the network or directed broadcast address of a listed network of /30 or broader (`network-or-broadcast`, unless listed alone); then the destinations. The first destination, in file order, that contains the address and matches protocol and port, and that lists no names or lists the query's name, allows. If matching destinations exist but none passes the name check: `name-required` (no name given) or `name-not-listed`. If some destination contains the address but not with this protocol and port: `port-not-listed`. Otherwise `address-not-listed`. A name never grants.

## Refusal codes (`RefusalCode::as_str`)

`not-yet-valid`, `expired`, `revoked`, `window-too-short`, `embedded-ipv4`, `network-or-broadcast`, `address-not-listed`, `port-not-listed`, `name-required`, `name-not-listed`, `unknown-counter`, `ceiling-reached`, `pass-changed`. The last three come from `spend`.

New in 0.2.0, all from spends: `required-counter-missing` and `target-required` (only for a pass that sets `required_counters_v1` or `require_target_v1`, keys that 0.1.0 refused as unknown), `duplicate-reference` and `reference-inconclusive` (only for a spend with a caller reference, which teapot does not make yet). `gate::refusal::hallpass_fix` has no arm for them (its wildcard: no fix line; hallpass's message says what to do).

## Canonical host names (`HostName`)

- Stored form: ASCII lower case, no trailing dot, at most 253 characters, labels of 1 to 63 characters made of letters, digits, `-`, `_`, not starting or ending with `-`. Single labels and underscores are valid.
- `HostName::canonical(text)`: the form a pass file must use. Refuses upper case and a trailing dot, naming the right spelling.
- `text.parse::<HostName>()`: the form a tool asks with. Accepts upper case and exactly one trailing dot and normalizes them. Refuses: empty, non-ASCII (write `xn--`), any `*` (no wildcards, in a pass or a query), an IP address in either family, a port (`a:443`), a second trailing dot, whitespace, a scheme or a path, empty labels, bad characters.
- hallpass has no IDNA conversion, does not split ports, and does not unmap IPv4-mapped addresses. teapot does those before asking.
- A pass lists at most `MAX_NAMES` = 64 names per destination, no duplicates, and an empty `names = []` is an error. Matching is on the whole name; no suffix or parent matching.
- IPv4-mapped IPv6 (`::ffff:a.b.c.d`), IPv4-compatible, NAT64, 6to4, Teredo, ISATAP and SIIT forms are refused with `embedded-ipv4` in a query and in a pass. teapot unmaps the mapped form with `IpAddr::to_canonical` and asks about the IPv4 address; the others fail the request.

## CLI exit codes

0 ok or allowed; 2 refused by the pass; 1 any other error, including usage errors. `--format json` prints one JSON object. playpen follows the same convention.

## Port to crates.io 0.2.0 (bn-2pp)

What reaches teapot between the vendored `7c06ea8` and crates.io 0.2.0
(`c49daca`), from hallpass's CHANGELOG and code, checked by teapot's tests:

- **State layout (breaking, accepted):** one `<pass id>.state` per pass
  beside `<pass id>.lock`; the old `.witness`, `.recorded`, `.revisions`,
  `.pass-file`, `.revoked`, `.forks` and `.witness-damage` are not read. A
  ledger with entries and no state file here is `ledger-unwitnessed` on every
  spend, and a version 1 `debit-batch` line (written by teapot's compound
  jobs at `7c06ea8`) is `ledger-corrupt`, for spends and for `ledger`.
  teapot reports these as `spend-failed` with hallpass's message and a fix
  line: `hallpass ledger adopt --pass PASS --preview` (unwitnessed, changed or
  missing ledger) or `hallpass doctor --pass PASS` (damaged ledger or witness,
  a ledger elsewhere). `tests/lab/hallpass_disk.rs` covers both.
- **The same ledger from two hallpass versions:** playpen's pass broker
  (`--enforce`) still builds hallpass `7c06ea8` (playpen `Cargo.toml`), so an
  enforced run writes `.witness` and version 1 batch lines that this teapot
  then refuses. Until playpen moves to 0.2.0, do not mix enforced and
  unenforced runs on one pass.
- **A refused spend leaves no files:** no ledger, state or notes (except a
  revoked pass's note). The lock file is created.
- **Ledger readers before 0.2.0** cannot read a `debit-batch` version 2 line.
- **Pass parsing (stricter):** a pass must end with a newline; a single port
  is `ports = 443` or `[443]`, never `"443"`; `-0` is refused; a port listed
  twice in a destination, labels that differ only in case, and hidden or
  format characters anywhere in the file (and a leading byte order mark) are
  refused. A refused pass is `pass-invalid` in teapot.
- **Pass file checks:** a pass in a directory other users may write (without
  the sticky bit) is refused on spends as `shared-directory`; a revocation is
  remembered in the state file, and putting back a revision read before it is
  refused as `revoked-earlier`. The first read within 250 ms of a write to the
  pass waits up to 250 ms (2.25 s on file systems with whole-second times).
- **Gate decision:** an address listed on its own at a listed IPv4 network's
  network or broadcast address now allows only that destination's protocol,
  ports and names there (`network-or-broadcast` for the network's other
  services).
- **Spend text:** the batch ceiling refusal is reworded and no longer ends in
  "Nothing was recorded"; other ledger and witness messages are reworded and
  quote paths.
- **Indices:** `refused_unit` and `refused_target` are 0-based; teapot shows
  neither. playpen's broker wire keeps its own 1-based `refused_unit`.
- **Command line:** commands take `--pass PASS`; teapot's fix lines say
  `hallpass check --pass FILE`, `hallpass status --pass FILE` and `hallpass
  ledger receipt`.

## History

- 2026-11-19 (bn-32n): vendored at `df90119` (0.1.0) until hallpass had a
  remote or a release.
- 2026-11-23 (bn-rf42): refreshed to `44f749ac` (0.2.0 in development:
  `SpendRequest::new`, `spend_charges`, `evidence::lookup_receipt`).
- 2026-11-25 (bn-34h6): refreshed to `7c06ea8` for atomic compound-job
  batches.
- 2026-11-30 (bn-2pp): crates.io 0.2.0 (`c49daca`); `vendor/hallpass` removed.

## Open questions for the hallpass project

1. Publish hallpass so teapot can drop the vendored snapshot. Closed 2026-11-30: crates.io 0.2.0, used by bn-2pp.
2. Move playpen's pass-watch edit judgement (`pass::PassWatch`: what a re-read pass permits, changed `id` or owner, changed destination in use) into the hallpass library, so teapot and playpen apply one rule. teapot re-reads every second and playpen every two.
3. Exit codes: hallpass and playpen use 2 for "refused" and 1 for any other error. teapot uses 1 usage, 2 system error, 3 gate failed, 4 refused. Decided 2026-11-19: teapot keeps its five codes, and where it wraps hallpass or playpen it translates their 2 into 4. hallpass and playpen do not change. Closed.
4. Optional, not needed for M1: a `HostName` constructor that accepts a Unicode name and converts it to `xn--` form, or a statement that this stays the caller's job. Wildcards are not asked for; the plan lives with their absence.
