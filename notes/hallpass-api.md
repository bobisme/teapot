# hallpass API that teapot depends on

Pinned revision: `7c06ea837ab6aa98858dc18e4be1fbaf6f3e85ff` ("Report atomic batch ceiling refusals truthfully", 2026-11-25), version 0.2.0, `MIT OR Apache-2.0`, Unix only. First read on 2026-11-19 at `df90119` (version 0.1.0); refreshed on 2026-11-22 by bn-rf42 for caller references, then on 2026-11-25 by bn-34h6 for atomic multi-reference batches. Teapot calls `spend_charges` and `evidence::lookup_receipt`; its `Spender` now also exposes `spend_charges_batch` for the dependent compound-job integration. "Changes at 0.2.0" and "Atomic batches at 7c06ea8" below list what moved for the surface teapot uses. `spikes/hallpass-pin` builds against the original 0.2.0 surface on Rust 1.100.0 and has ten tests for those points. hallpass declares no `rust-version`; edition 2024.

Dependency: `hallpass = { path = "vendor/hallpass", default-features = false }` in the root `[workspace.dependencies]`; `crates/teapot-engine` uses `hallpass.workspace = true`. `vendor/hallpass` is a read-only snapshot of the pinned revision (`vendor/README.md`; one appended `[workspace]` table in its `Cargo.toml`, checked by `vendor/verify-hallpass.sh`), excluded from the workspace members, so `just check` does not format or lint it. The `cli` feature (default) is only clap and the binary, so turning it off drops clap. Library dependencies: `rustix` (new in 0.2.0: `geteuid` for the pass owner check, `accessat`), `serde`, `serde_json`, `sha2`, `thiserror`, `time`, `toml`. hallpass re-exports `time`; the `time::macros` need `time` as a direct dependency of the caller, so teapot should depend on `time` itself.

hallpass has a GitHub `origin` but this pinned local revision was not pushed by bn-34h6, and hallpass is not on crates.io. Teapot therefore keeps the snapshot. Once the revision is published and reviewed, bone bn-2pp "Replace vendored hallpass with a pinned git or crates.io dependency" swaps the path for a pinned git dependency and removes `vendor/`. `tests/hallpass_vendored.rs` in the engine proves the dependency links.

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
| `spend(path, &SpendRequest, now) -> Result<SpendOutcome, Error>`, `spend_in(.., &StateDir)` | Locks, re-reads the pass, verifies the whole ledger and its witness, syncs. `SpendRequest` is `#[non_exhaustive]` since 0.2.0: build it with `SpendRequest::new(counter, amount)` (amount 1..=MAX_CEILING), then set `note`, `expect_digest`, `needed`; teapot leaves `lock_timeout` (`None`: wait for the locks, as before), `target`, `name` and `additional_targets` (none: a block pays for requests the gate checks one by one) at their defaults. A refusal comes back in `SpendOutcome.refusal`, nothing recorded; anything that prevents a sure decision is an `Err`. `spend` finds the witness directory from `XDG_STATE_HOME` or `HOME`; tests use `spend_in` with a temporary `StateDir` |
| `spend_charges_batch(path, &SpendChargesBatchRequest, now)`, `_in`, `_with_clock_in` | Atomically decides 1 to `MAX_DEBIT_BATCH_UNITS` (1024) distinct referenced units under one witness/ledger lock. Each unit is a `SpendChargesRequest` with one charge of amount 1 on the common counter, `require_new_ref = true`, and zero or one target (retained when present). A refusal names the one-based `refused_unit` and commits none. A ceiling refusal separately reports actual pre-batch spend, full-batch projection and zero committed units. Success returns one `SpendChargesBatchUnitOutcome` per unit with its own logical sequence and ordinary receipt. One synced `debit-batch` JSON line contains the whole batch, so a short append is invalid rather than a paid prefix; after a synced-line/witness failure, reconcile each caller reference in the verified ledger. |
| `Pass` fields | `id`, `name`, `approval` (`owner`, `reference`, `operator`, `valid_from`, `valid_until`, `revoked`, `revoked_reason`), `destinations`, `ceilings`. `Pass`, `Destination`, `Approval` and `RefusalCode` are `#[non_exhaustive]`: they cannot be built outside hallpass except by `Pass::parse(text)`, and a `match` on `RefusalCode` needs a wildcard arm |

### State directory for embedded engines

Set `EngineOptions::hallpass_state_dir` to `Some(hallpass::StateDir::new(path))`
to place Hallpass's witness and lock files directly in `path`. The engine uses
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

## Changes at 0.2.0 (bn-rf42)

From `df90119` to `44f749ac`, for the surface above. teapot's behaviour is
unchanged for every pass and ledger that 0.1.0 accepted, except where marked
"stricter"; `crates/teapot-engine/tests/lab/hallpass_disk.rs` reads a pass,
ledger and witness that teapot wrote under `df90119` and requires the same
results (`tests/fixtures/hallpass-df90119/`).

- `SpendRequest`: `#[non_exhaustive]`, `SpendRequest::new`, new fields
  `lock_timeout`, `target`, `name`, `additional_targets`. The allocator
  (`allocator/mod.rs`) builds it with `new` and the same four values as before.
- `SpendOutcome`: new fields `now`, `labels`, `refused_target`, `seq`,
  `digest`, `pass_id`, `label`. teapot reads `refusal`, `spent`, `total` and
  `warnings`, as before.
- New `spend_charges*` (`SpendChargesRequest` with `caller_ref`), `permits_in`,
  `preview_spend*`, `export_checkpoint`, `evidence`, `review`, `archive_pass`.
  bn-6e58 uses `spend_charges` / `spend_charges_in` for each request of a
  `requests send --ref REF` (amount 1 on `requests`, `caller_ref`
  `teapot/<project-id>/<REF>[/<n>]`, `require_new_ref`, `expect_digest`,
  `record_targets` with the target when it is a listed IP address) and
  `evidence::lookup_receipt` to verify a lookup's accounting. The refusal
  codes `required-counter-missing`, `target-required`, `duplicate-reference`
  and `reference-inconclusive` have fix lines (`gate::refusal::hallpass_fix`).
  The rest is unused.
- Ledger: a plain spend still writes the 0.1.0 line (`seq`, `time`, `counter`,
  `n`, `digest`, `note`, `prev`), so a 0.1.0 reader can still read and extend a
  ledger teapot extends now. Only a versioned debit (`spend_charges`, or a spend
  with a receipt) writes a line a 0.1.0 reader refuses; teapot makes one for
  each request of a referenced send (bn-6e58), so a ledger with a referenced
  send needs a 0.2.0 reader.
- `load` (stricter): refuses a pass owned by a user other than the effective
  user or root (`Error::UntrustedOwner`; teapot: `pass-unreadable`, whose fix
  already says "owned by you"). The oversize error has a longer text.
- Pass parsing (stricter): numbers only in plain decimal (`0x10`, `0o17`,
  `0b110`, `1_000`, `+6` refused); no backslash escapes in strings or quoted
  keys except `\"` and `\\`; instants outside the years 1 to 9999 UTC refused;
  a `names` entry or `hostname` whose last label is a number refused (each
  checked: `hallpass check` at `df90119` accepts the sample, at `44f749ac`
  refuses it; `"192.0.2.10"` was silently `192.0.2.10` before). A pass
  that used one of these loads as `pass-invalid` and must be rewritten in the
  plain spelling. New optional top-level keys `required_counters_v1` and
  `require_target_v1`; with `require_target_v1 = true` every teapot block
  spend is refused `target-required` (teapot spends without a target), and
  with `required_counters_v1` naming any counter but `requests`, with
  `required-counter-missing`: teapot then refuses every metered request
  (fails closed).
- `HostName` parsing: a name whose last label is a number (all digits, or `0x`
  and hex digits) is refused. teapot's `CanonicalName` already reads exactly
  those as IPv4 addresses or `NumericHost` (`teapot_core::names`), so no name
  teapot asks about is newly refused.
- `Error`: new variants `UntrustedOwner`, `AppendUncertain` and
  `LockTimeout` (the last only with a `lock_timeout`, which teapot does not
  set). `stamp` no longer panics outside the years 1 to 9999 in UTC.

## Atomic batches at 7c06ea8 (bn-34h6)

- `SpendChargesBatchRequest` validates the whole compound reservation before
  creating a ledger, then re-evaluates every reference, destination, window,
  digest and progressively projected ceiling under the shared writer locks.
  Input order fixes both refusal order and per-unit evidence order.
- Success appends and syncs one `event = "debit-batch"` record and publishes a
  witness for its final logical sequence. Every unit still appears to ledger
  and receipt readers as an ordinary one-unit `LedgerDebit` with a distinct
  sequence and receipt. Older Hallpass builds fail closed on the new line
  shape.
- A refusal leaves every unit unrecorded. A complete append followed by a
  witness failure leaves every unit visible and counted; every strict byte
  prefix of the serialized batch is ledger damage, never a valid paid prefix.
  The upstream focused test enumerates every byte cut deterministically.
- A ceiling refusal does not call prospective units "already spent": it names
  the durable pre-batch spend, full-batch projection, first crossing unit and
  that `0/N` batch units committed.

## Open questions for the hallpass project

1. Push the pinned Hallpass revision to its git remote or publish it to crates.io, so teapot can drop the vendored snapshot (decided for teapot on 2026-11-19: vendored until then, now at `7c06ea8`; bn-2pp does the swap). Licence files: done; the snapshot carries `LICENSE-MIT` and `LICENSE-APACHE`.
2. Move playpen's pass-watch edit judgement (`pass::PassWatch`: what a re-read pass permits, changed `id` or owner, changed destination in use) into the hallpass library, so teapot and playpen apply one rule. teapot re-reads every second and playpen every two.
3. Exit codes: hallpass and playpen use 2 for "refused" and 1 for any other error. teapot uses 1 usage, 2 system error, 3 gate failed, 4 refused. Decided 2026-11-19: teapot keeps its five codes, and where it wraps hallpass or playpen it translates their 2 into 4. hallpass and playpen do not change. Closed.
4. Optional, not needed for M1: a `HostName` constructor that accepts a Unicode name and converts it to `xn--` form, or a statement that this stays the caller's job. Wildcards are not asked for; the plan lives with their absence.
