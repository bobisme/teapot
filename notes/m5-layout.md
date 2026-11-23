# M5 layout: modules, owners, slots and merge waves

Written by bn-2qw2 (2026-11-21) for the M5 bones (parent bn-64io and the
M5-labelled bones of bn-142). It does for M5 what `notes/m4-layout.md` did
for M4: every module and test module M5 needs exists as a stub that holds
only a `//!` doc naming its bone and contract; every shared file has one
slot per bone; the M5 store migration is written; `notes/plan.md` carries
the lead's decisions and the fixes of `notes/m5-plan-fixes.md`.

Path shorthand: `core/` is `crates/teapot-core/src/`, `store/`
`crates/teapot-store/src/`, `engine/` `crates/teapot-engine/src/`, `lua/`
`crates/teapot-lua/src/`, `api/` `crates/teapot-api/src/`, `tui/`
`crates/teapot-tui/src/`, `testbed/` `crates/teapot-testbed/src/`,
`cli-tests/` `crates/teapot/tests/cli/`, `lab-tests/`
`crates/teapot-engine/tests/lab/`, `sim-tests/` `crates/teapot-tui/tests/sim/`.

## Rules for workers

1. Stay in the files your row lists under "Owns". Read the files under
   "Reads"; change them only where the row's "Edit points" say.
2. Do not edit a `lib.rs`, `mod.rs` or `main.rs` module list or a
   `Cargo.toml` unless your row says so. Every M5 module and test module is
   declared. A new private submodule goes under a module you own.
3. **Slots.** A shared file has one comment slot per bone (`// bn-xxxx: ...`)
   in a group headed `// M5 (notes/m5-layout.md): ...`. Put your lines
   directly under your own slot and nowhere else; never delete or move
   another bone's slot line, and keep your own. Two bones' slots are always
   separated by at least one untouched line, so two bones filling adjacent
   slots merge clean (checked: "Slot check"). Where a bone deletes lines
   (`NOT_YET` in `lua/api/mod.rs`, the "later" rows of
   `lua/api/reference.rs`), it deletes only its own lines and keeps the
   comment line that separates it from the next bone.
4. **One migration.** Schema version 8 (`store/sql/v8_m5.sql`) holds every
   M5 table and column (table below). No M5 bone adds a version. A bone that
   needs a column, an index or a check changes `v8_m5.sql` itself, and only
   before the first release that carries version 8; it says so in its report
   and updates `crates/teapot-store/tests/schema_m5.rs`. After that release a
   change is version 9 and needs the lead. `schema_m5.rs` asserts `LATEST ==
   8` on purpose: the M6 layout changes it.
5. **Sending.** Every request of a scan, fuzz, race, minimise, repro
   `--verify` and active check goes through `ctx.sessions` (the
   `SessionSend` of bn-wef0) and, in a job, `JobRef::admit` first. Never a
   second sender, a second gate check or a second limiter: the per-host rate
   and concurrency and the global cap are already in `admit()` (bn-32mb,
   `engine/jobs/lanes.rs`, `[jobs] rate`, `concurrency`, `max-concurrency`).
   Refused sends cost no unit. A timing probe, a race request and a repro
   `--verify` are never retried; `retry_unknown_once` is set only where M4
   set it.
6. **Passive never sends.** A passive check or lead rule runs on a read-only
   snapshot; `t.http.send` and a mutating `t.cmd` raise `not-in-passive`
   (bn-kmq3's error shape `{code, reason, message, fix}`).
7. **Methods.** A scan sends only GET and HEAD unless `--methods all --yes`;
   fuzz, race and repro `--verify` of a non-GET/HEAD request need `--yes`
   (level 2). Every scan result and `scan status` names how many points were
   skipped for their method and prints the exact command that includes them
   (lead decision).
8. **Credentials.** A finding, lead, fuzz row, export, log line, audit row,
   `checks list` or `jobs list` never holds a credential value. Detail,
   evidence notes and extracts are redacted by the code that writes the row
   (`engine/findings/` for findings). `findings repro` prints the complete
   request (it must), says so on stderr and writes `-o` files 0600;
   `--no-redact` and `--values` are the only other ways. bn-3srj checks it.
9. **Origins.** Flows of a scan have origin `scan`, of a fuzz `fuzz`, of a
   race `race`, of a minimise (and a scan's reproductions) `minimise`
   (`core::flow::Origin::Race` and `Origin::Minimise`, added by bn-2qw2).
   Job kinds: `scan`, `fuzz`, `race`, `minimise` (each command file's
   `JOB_KIND`).
10. **HTML** is read through `core/html` only (scraper and html5ever,
    already in the tree); `t.html` wraps it.
11. **CLI surfaces.** No M5 bone edits `cli-tests/snapshots.rs`. A command
    bone writes `pub const SURFACE: crate::m5_surface::Surface = Surface {
    .. Surface::EMPTY }` in its own CLI test module and adds one line under
    its slot in `cli-tests/m5_surface.rs` `SURFACES` (section "CLI tables").
12. **Snapshots** that list every command (root help, a noun's help, guide
    topics, `schema`, `commands list`) change with every new command. On a
    conflict in a `.snap` file never merge by hand: take either side and
    regenerate with `INSTA_UPDATE=always cargo test -p teapot --test cli`
    through lock.sh.
13. **Config keys** are kebab-case; unknown keys are rejected. bn-2qw2 wrote
    `store/config/{scan,checks,report}.rs` with their keys documented; the
    owner writes the struct and registers it with one line under its slot
    in `SECTIONS`.
14. **Tests and time** (lead, with bn-qky8): a test never sleeps on real
    time where the lab's clock can step; a new test that takes over 2 s
    needs a one-line reason in a comment; process-wide state in a test (a
    static, the testbed's `state`, an env var) must be correct both under
    `cargo test` threads and with one process per test (nextest). The jitter
    endpoint and the timing lane run on virtual time in the lab.
15. **New dependencies** need a row in "Dependencies" with the reason and
    the licence, `cargo deny check` and the regenerated
    THIRD-PARTY-NOTICES. A `Cargo.toml` line goes in the dependency tables,
    never at the end of the file (bn-qky8 owns the `[profile.*]` block at
    the end of the root `Cargo.toml`).
16. M1 to M4 rules carry over: no wall clock in engine code (`SharedClock`;
    a lab test scans for it), loopback only, no `unsafe`, no `unwrap`
    outside tests, stable Rust, asupersync and never tokio, headless
    Chromium never with `--no-sandbox`, teapot-lua stays light (no
    asupersync, store, api or engine).
17. Finish as WORKER.md says: one full `lock.sh just check` at the end after
    your last sync; commit exactly the checked tree.

## Module tree (new in M5)

Every file below exists and compiles; each holds only its `//!` doc.

```text
core/points/{mod,nested,write,spec}.rs   insertion points          bn-2ovj, bn-1cea, bn-3ig5
core/baseline.rs                         baselines, differs        bn-bwr2
core/scan.rs                             planner, profiles, estimate  bn-z0m3
core/findings.rs                         finding model, fingerprint   bn-2xvu
core/leads.rs                            lead model, rank          bn-2l53
core/minimise.rs                         delta-debugging driver    bn-ouj1
core/fuzz/{mod,payloads}.rs              payload sources           bn-3ihl
core/fuzz/rules.rs                       modes, match, extract     bn-1hcj
core/fuzz/fuzz_targets/points.rs (in crates/teapot-core/fuzz/)  bn-2iui
store/findings.rs                        findings, evidence, endpoint_tests  bn-2xvu
store/leads.rs                           leads, lead_flows, dismissals       bn-2xvu
store/fuzz.rs                            fuzz_results              bn-1hcj
store/config/scan.rs                     [scan]                    bn-z0m3 (+ bn-zjj3)
store/config/checks.rs                   [checks]                  bn-hga0
store/config/report.rs                   [report]                  bn-2zjr
store/export/findings/{mod,json,sarif,markdown}.rs                 bn-2zjr
store/sql/v8_m5.sql                      schema version 8          bn-2qw2 (written)
engine/checks/mod.rs                     check registry            bn-2324
engine/checks/passive.rs                 passive follower          bn-hga0
engine/checks/authz.rs                   built-in authz.idor       bn-3twn
engine/scan/{mod,run}.rs                 scan job                  bn-8gw9
engine/scan/probe.rs                     probe-first stage         bn-2x8g
engine/scan/timing.rs                    timing lane, ctx:timing   bn-bgg0
engine/scan/repro.rs                     reproductions at scan end bn-zjj3
engine/findings/mod.rs                   findings recorder         bn-89xq
engine/leads/mod.rs                      leads engine              bn-2l53
engine/leads/cross.rs                    cross-flow rules          bn-mnn6
engine/fuzz/mod.rs                       fuzz job                  bn-1hcj
engine/fuzz/content.rs                   --preset content          bn-2b2e
engine/race/mod.rs                       race engine               bn-ubh3
engine/minimise/mod.rs                   minimise job              bn-ouj1
engine/lua/ops/check.rs                  ctx:send, baseline, report (then ctx:timing)  bn-2hj1, bn-bgg0
engine/lua/ops/findings.rs               t.findings ops            bn-3jf5
engine/commands/{checks,findings,findings_export,findings_repro,leads,scan,fuzz,flows_race,flows_minimise}.rs
api/commands/{same names}.rs             one types file and one handler file per command bone
lua/api/check.rs                         t.check registration      bn-2324
lua/api/check_ctx.rs                     the active ctx            bn-2hj1, bn-bgg0
lua/api/lead.rs, lua/api/findings.rs     t.lead, t.findings        bn-3jf5
lua/api/html.rs                          t.html                    bn-hpz2
tui/views/findings/mod.rs                Findings view (key 5)     bn-3u30
tui/views/leads/mod.rs                   Leads view (key 6)        bn-26xc
tui/views/jobs/mod.rs                    Jobs view (key 7)         bn-20dy
testbed/endpoints/app/passive.rs         planted passive, clean    bn-1pxa
testbed/endpoints/app/active.rs          planted active, fix switches  bn-1pp7
testbed/endpoints/app/race.rs            coupon, jitter, sleeper   bn-22hg
testbed/catalogue.rs                     expected findings, clean set  bn-1pxa
```

Test modules (declared in their binary's `main.rs`): `cli-tests/{checks,
findings,findings_export,findings_repro,leads,scan,fuzz,flows_race,
flows_minimise,leakage_m5,m5_exit,m5_surface}.rs`; `lab-tests/{check_ctx,
findings_recorder,fuzz,leads,m5_containment,m5_false_positives,minimise,
passive_checks,race,scan,scan_probe,scan_timing}.rs`;
`sim-tests/{findings_view,leads_view,jobs_view,m5_path}.rs`;
`crates/teapot-store/tests/schema_m5.rs` (written: the migration test).
Bundled Lua files go in `crates/teapot-lua/bundled/` (the bone makes the
directory) with a row under its slot in `lua/loader/bundled.rs`.

### Why these splits

- `lua/api/check.rs` (registration, bn-2324) and `lua/api/check_ctx.rs`
  (the active ctx, bn-2hj1) are separate so the two bones of waves 1 and 4
  never edit one file; bn-bgg0 follows bn-2hj1 in `check_ctx.rs`.
- `store/findings.rs` holds `endpoint_tests` too: one owner (bn-2xvu) for
  the three tables the recorder writes in one transaction.
- `engine/checks/authz.rs` is the only Rust check: it reuses
  `engine/authz::compare_flow` inside the scan job.
- The testbed's catalogue is a chain of one table per group
  (`passive::EXPECTED`, `active::EXPECTED`, `race::EXPECTED`, and
  `CLEAN`), so the three testbed bones never edit the same lines.
- Every command bone has its own CLI test module with its `SURFACE`
  ("CLI tables").

## The M5 migration: schema version 8

`store/sql/v8_m5.sql`, entry 8 of `store/schema.rs` `MIGRATIONS`, tested by
`crates/teapot-store/tests/schema_m5.rs` (a version 7 project with data
migrates under the engine lock, keeps its data, passes the read-only check
and `projects verify`; every key, check and reference holds).

| Object | What | Filled by |
|---|---|---|
| `findings` | one row per fingerprint: check, severity, confidence, state, endpoint, point, jobs, seen, reproduction, verify state | bn-2xvu (store), bn-89xq (recorder), bn-zjj3 (repro), bn-29js (verify) |
| `finding_evidence` | flows behind a finding with a role; `has:finding` reads it | bn-2xvu, bn-89xq |
| `leads` | one row per merge key (rule, shape, point); weight, rank, follow-up, promotion | bn-2xvu, bn-2l53 |
| `lead_flows` | the flows a lead was raised on (TUI marker) | bn-2xvu, bn-2l53 |
| `lead_dismissals` | scopes `lead`, `endpoint`, `rule`; outlive the lead row | bn-2xvu, bn-1ae3 |
| `endpoint_tests` | what was done to an endpoint: scanned, fuzzed, replayed-edited, raced, minimised | bn-2xvu; written by scan, fuzz, race, minimise, replay with edits |
| `fuzz_results` | one row per fuzz request, sortable by status, length, time, similarity | bn-1hcj |
| `passive_state` | the passive follower's watermark | bn-hga0 |
| `flows.shape_key` + index `flows_shape_key` | a flow's shape key, written by the site-map follower | bn-iq7y (also the backfill) |
| `sitemap_state.shape_backfill` | the backfill's place (highest flow id done) | bn-iq7y |
| index `params_group` | `params (location, name, count)`, covering the by-name `GROUP BY` | bn-22fg |
| `send_refs` | one row per `requests send --ref` reference: state (recorded, dispatching, refused, completed), the times, the engine instance, units, a refusal's reason, each hop's flow and outcome; how its units were accounted (`accounting`: dedicated, no-pass, not-metered), the pass id and path, and each dedicated hallpass debit (`charges`: hop, derived reference, ledger sequence, digest, amount, target); no request content | bn-1gah; accounting columns bn-6e58 (both added to v8 before any release carried it, rule 4) |

Severity and confidence are CHECKed sets (`info low medium high
critical`, `tentative firm certain`); dismiss scopes too. Other names are
the `as_str()` text of non-exhaustive enums, not CHECKed (v6 rule).

## Bones and files

Columns: what the bone owns (creates or fills), what it reads, where it
edits shared files (each a slot unless said), its dependencies.

### Store, findings and leads

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-2xvu | Findings and leads store | `core/findings.rs`, `store/findings.rs`, `store/leads.rs` | v8 tables, `store/writer`, `core/filter` | `store/filter_sql.rs` `has` (slot); evaluator context `has:finding`; adds `blake3.workspace = true` to teapot-core's `Cargo.toml` (in the tree already) | - |
| bn-89xq | Findings recorder | `engine/findings/mod.rs`, `lab-tests/findings_recorder.rs` | `store/findings.rs`, `engine/checks` registry, `core/points` | `engine/engine.rs` field, init, start-up (slots); `obs/status.rs` findings count | bn-2ovj, bn-2xvu |
| bn-2l53 | Leads: model, rank, dismiss, promote | `core/leads.rs`, `engine/leads/mod.rs`, `lab-tests/leads.rs` | `store/leads.rs`, `engine/findings` | `engine/engine.rs` (slots) | bn-2xvu, bn-89xq |
| bn-mnn6 | Cross-flow lead rules | `engine/leads/cross.rs` | `engine/discovery`, `engine/authz`, `core/discover` | `lab-tests/leads.rs` after bn-2l53 | bn-1fvj, bn-2de1, bn-2l53, bn-yur1 |
| bn-2abw | findings list, show, dismiss | `api/commands/findings.rs`, `engine/commands/findings.rs`, `cli-tests/findings.rs` | `store/findings.rs` | registry `ALL`/`OFFLINE`/`ENGINE`, `NOT_LOCKED`, `SURFACES`, guide `findings` (slots) | bn-2xvu |
| bn-2zjr | findings export | `store/export/findings/*`, `store/config/report.rs`, `api/commands/findings_export.rs`, `engine/commands/findings_export.rs`, `cli-tests/findings_export.rs` | `store/export/redact.rs` | registries, `SECTIONS`, `NOT_LOCKED`, `SURFACES`, guide (slots) | bn-2xvu |
| bn-29js | findings repro and --verify | `api/commands/findings_repro.rs`, `engine/commands/findings_repro.rs`, `cli-tests/findings_repro.rs` | `store/findings.rs`, `SessionSend` | registries, `NOT_LOCKED`, `SURFACES`, guide (slots) | bn-1pp7, bn-2xvu, bn-ouj1 |
| bn-1ae3 | leads list, show, dismiss, promote | `api/commands/leads.rs`, `engine/commands/leads.rs`, `cli-tests/leads.rs` | `engine/leads` | registries, `NOT_LOCKED`, `SURFACES`, guide `leads` (slots) | bn-2l53 |

### Insertion points, baselines, planner

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-2ovj | Insertion points: extraction, classes, ids | `core/points/mod.rs` | `core/flow`, `core/shape`, `core/decode` | - | - |
| bn-1cea | Nested points | `core/points/nested.rs` | `core/decode` | - | bn-2ovj |
| bn-3ig5 | Writing payloads, `--at`, markers | `core/points/{write,spec}.rs` | `core/edit` | `core/edit` (new locations; sole M5 editor) | bn-1cea, bn-2ovj |
| bn-2iui | Points fuzz target and round trip | `crates/teapot-core/fuzz/fuzz_targets/points.rs`, its corpus, property tests in `crates/teapot-core/tests/` | `core/points` | (target, `Cargo.toml` row and `just fuzz-smoke` entry written by bn-2qw2) | bn-1cea, bn-2ovj, bn-3ig5 |
| bn-bwr2 | Baselines | `core/baseline.rs` | `core/diff` | - | - |
| bn-z0m3 | Scan planner | `core/scan.rs`, `store/config/scan.rs` | `core/points`, `core/shape`, `engine/checks` registry types (doc) | `SECTIONS` (slot) | bn-2ovj, bn-2s3i |

### Check host and Lua

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-kmq3 | One error shape | `lua/error.rs`, `lua/check.rs` error paths | `lua/ops.rs` `OpError` | hook state's error raising | - |
| bn-2324 | t.check, registry, checks list/show | `lua/api/check.rs`, `engine/checks/mod.rs`, `api/commands/checks.rs`, `engine/commands/checks.rs`, `cli-tests/checks.rs` | `lua/loader`, `lua/registrations.rs` | `lua/registrations.rs` `checks` field; `lua/api/mod.rs` `NOT_YET` "check" line and `module()`; `reference.rs` (delete its "later" row, add rows); `engine/engine.rs` (slots); registries; `SURFACES`; guide `checks` | - |
| bn-hga0 | Passive runner | `engine/checks/passive.rs`, `store/config/checks.rs`, `lab-tests/passive_checks.rs`, the history replay function `scan start --passive` calls | `engine/discovery` (the follower pattern), `passive_state` | `engine/engine.rs` field, start-up, teardown, status; `obs/status.rs` `Pending::passive_backlog`; `engine/lua/mod.rs` field; `SECTIONS` (slots) | bn-2324, bn-kmq3 |
| bn-gmw9 | Health for checks and lead rules | `engine/lua/health.rs` (per check id) | `engine/checks` | `obs/status.rs` disabled list (slot); `checks list` health fields (after bn-2324) | bn-2324, bn-2eis, bn-hga0 |
| bn-2hj1 | Active check context | `lua/api/check_ctx.rs`, `engine/lua/ops/check.rs`, `lab-tests/check_ctx.rs` | `core/baseline`, `core/points`, `engine/findings` | `lua/ops.rs` `OpRequest::Check`; `engine/lua/ops/mod.rs` arms; `reference.rs` rows; `engine/engine.rs` after-registry (slots) | bn-175c, bn-2324, bn-3ig5, bn-89xq, bn-bwr2, bn-kmq3 |
| bn-3jf5 | t.lead and t.findings | `lua/api/{lead,findings}.rs`, `engine/lua/ops/findings.rs` | `store/findings.rs`, `engine/leads` | `lua/registrations.rs` `leads`; `NOT_YET` "lead"/"findings" lines; `module()`; `reference.rs`; `OpRequest::Findings`; ops arms (slots) | bn-2324, bn-2xvu |
| bn-hpz2 | t.html | `lua/api/html.rs` | `core/html` | `module()`, `reference.rs` (slots) | bn-4914 |
| bn-2kig | Structured listings | `engine/commands/scripts.rs`, `scripts_check.rs` JSON, `lua/registrations.rs` display | `lua/registrations.rs` | `t.command` `summary` in `lua/api/command.rs`; `scripts list` snapshots; guide `checks` | bn-2324, bn-3jf5 |
| bn-dev6 | Templates and lint | `lua/templates.rs`, `crates/teapot-lua/templates/`, `lua/lint/` | `lua/api/{check,lead}.rs` | `scripts new` kinds in `api/commands/scripts_new.rs`; guide `checks` | bn-2324, bn-3jf5 |

### Scanner

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-2umc | Timing lane | `engine/jobs/lanes.rs` (`Lanes::exclusive(host)`, the relayed-requests-seen counter), `lab-tests/job_lanes.rs` additions | `engine/jobs/mod.rs` | lanes seam `exclusive_timing_lane` | bn-1woy, bn-32mb |
| bn-2x8g | Probe-first stage | `engine/scan/probe.rs`, `lab-tests/scan_probe.rs` | `core/baseline`, `core/points` | - | bn-3ig5, bn-bwr2 |
| bn-bgg0 | Timing lane: ctx:timing | `engine/scan/timing.rs`, `lab-tests/scan_timing.rs` | `engine/jobs/lanes.rs` | `check_ctx.rs` and `ops/check.rs` after bn-2hj1 (sequential); `reference.rs` rows | bn-2hj1, bn-2umc, bn-k64x |
| bn-8gw9 | Scan job | `engine/scan/{mod,run}.rs`, `api/commands/scan.rs`, `engine/commands/scan.rs`, `cli-tests/scan.rs`, `lab-tests/scan.rs` | everything above | registries, `NOT_LOCKED`, `SURFACES`, guide `scan` (slots) | bn-2hj1, bn-2umc (see "Lanes"), bn-2x8g, bn-z0m3 |
| bn-zjj3 | Reproductions at scan end | `engine/scan/repro.rs` | `engine/minimise` | `store/config/scan.rs` `repro-max` after bn-z0m3; `lab-tests/scan.rs` after bn-8gw9 | bn-8gw9, bn-ouj1 |
| bn-2ouu | --macro on fuzz and scan | macro arguments in both handlers | `engine/macros/run.rs`, `engine/commands/flows_replay_macro.rs` | `engine/commands/{scan,fuzz}.rs` last (sequential); guide `fuzz` (slot) | bn-1hcj, bn-3v8u, bn-8gw9, bn-wyh7 |
| bn-3twn | Built-in authz.idor | `engine/checks/authz.rs` | `engine/authz::compare_flow` | registry entry in `engine/checks/mod.rs` (one line) | bn-3qy7, bn-8gw9, bn-yur1 |

### Bundled checks and lead rules

Each owns its `crates/teapot-lua/bundled/<family>.lua` files and one row
group under its slot in `lua/loader/bundled.rs` `ALL`; tests in
`crates/teapot-lua/tests/` or `lab-tests/m5_false_positives.rs` belong to
bn-nrr8. Reads: `lua/api/check.rs`, `check_ctx.rs`, `html.rs`, the
testbed catalogue.

| Bone | Title | Deps |
|---|---|---|
| bn-3j26 | passive: security headers, cookies, CORS | bn-1pxa, bn-hga0 |
| bn-3cr6 | passive: disclosure and transport | bn-1pxa, bn-hga0 |
| bn-zuh1 | passive: JWT and CSRF | bn-1pxa, bn-hga0 |
| bn-1fcx | lead rules (per flow, Lua) | bn-1pxa, bn-2l53, bn-3jf5, bn-hga0 |
| bn-1yet | active: reflected XSS | bn-1pp7, bn-8gw9, bn-hpz2 |
| bn-3v0p | active: SQL injection | bn-1pp7, bn-22hg, bn-8gw9, bn-bgg0 |
| bn-1stm | active: OS command injection | bn-1pp7, bn-22hg, bn-8gw9, bn-bgg0 |
| bn-4xv0 | active: SSTI | bn-1pp7, bn-8gw9 |
| bn-3s39 | active: path traversal | bn-1pp7, bn-8gw9 |
| bn-3bdi | active: XXE | bn-1pp7, bn-8gw9 |
| bn-j2ux | active: open redirect, CRLF | bn-1pp7, bn-8gw9 |
| bn-3vn4 | active: host header, CORS reflection | bn-1pp7, bn-8gw9 |
| bn-1455 | active: exposed files | bn-1pp7, bn-8gw9 |

### Fuzz, race, minimise

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-3ihl | Payload sources | `core/fuzz/{mod,payloads}.rs`, `crates/teapot-core/payloads/` | `core/points/spec.rs` | - | - |
| bn-1hcj | Fuzz job | `core/fuzz/rules.rs`, `engine/fuzz/mod.rs`, `store/fuzz.rs`, `api/commands/fuzz.rs`, `engine/commands/fuzz.rs`, `cli-tests/fuzz.rs`, `lab-tests/fuzz.rs` | `core/baseline`, `core/points` | registries, `NOT_LOCKED`, `SURFACES`, guide `fuzz` (slots) | bn-2umc (see "Lanes"), bn-3ig5, bn-3ihl, bn-bwr2 |
| bn-2b2e | --preset content | `engine/fuzz/content.rs` | `engine/fuzz` | `engine/commands/fuzz.rs` after bn-1hcj; guide `fuzz` | bn-1hcj, bn-1pp7 |
| bn-ubh3 | Race engine | `engine/race/mod.rs`, `lab-tests/race.rs` | `SessionSend::prepare`/`send_prepared`, `allocator().reserve` | - | bn-wef0 |
| bn-31fz | flows race | `api/commands/flows_race.rs`, `engine/commands/flows_race.rs`, `cli-tests/flows_race.rs` | `engine/race`, `engine/findings` | registries, `NOT_LOCKED`, `SURFACES`, guide `scan` (slots) | bn-22hg, bn-89xq, bn-ubh3 |
| bn-ouj1 | Minimiser and flows minimise | `core/minimise.rs`, `engine/minimise/mod.rs`, `api/commands/flows_minimise.rs`, `engine/commands/flows_minimise.rs`, `cli-tests/flows_minimise.rs`, `lab-tests/minimise.rs` | `core/baseline` | registries, `NOT_LOCKED`, `SURFACES`, guide `scan` (slots) | bn-bwr2 |

### TUI

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-3u30 | Findings view | `tui/views/findings/`, `sim-tests/findings_view.rs` | `findings` commands | `tui/views/mod.rs` (variant, `ALL`, `title`, `context`), `tui/app/mod.rs` (field, init, mouse, tick, dirty, draw), `tui/app/actions.rs` (context, actions) (slots) | bn-2abw |
| bn-26xc | Leads view and flow marker | `tui/views/leads/`, `sim-tests/leads_view.rs` | `leads` commands | same slots; one marker column in `tui/views/flows/` (sole M5 editor there) | bn-1ae3 |
| bn-20dy | Jobs view | `tui/views/jobs/`, `sim-tests/jobs_view.rs` | `jobs`, `scan`, `fuzz`, `flows race` | same slots; replaces bn-31vi's `jobs: N` overlay action (in its slot) | bn-19mi, bn-1hcj, bn-1tuw, bn-31fz, bn-8gw9 |
| bn-294t | Header count, scan dialog, M5 path | `sim-tests/m5_path.rs`, the scan dialog under `tui/overlays/` | engine events | `tui/shell/header.rs` (sole M5 editor); `tui/app/mod.rs`, `actions.rs` (slots) | bn-20dy, bn-26xc, bn-3u30, bn-8gw9 |

### Testbed

| Bone | Title | Owns | Edit points | Deps |
|---|---|---|---|---|
| bn-1pxa | Planted passive issues, clean pages, catalogue | `testbed/endpoints/app/passive.rs`, `testbed/catalogue.rs` (the chain, with one slot line per group) | `router.rs` `groups` and `dispatch`; `state.rs` `KNOWN_COUNTERS` (slots) | - |
| bn-1pp7 | Planted active issues | `testbed/endpoints/app/active.rs` | `router.rs`, `state.rs` (counters, field, `fresh`); its line in `catalogue.rs` after bn-1pxa | - |
| bn-22hg | Coupon race, jitter, sleeper | `testbed/endpoints/app/race.rs` | `router.rs`, `state.rs`; its line in `catalogue.rs` | - |

### Suites and exit

| Bone | Title | Owns | Deps |
|---|---|---|---|
| bn-nrr8 | False-positive suite | `lab-tests/m5_false_positives.rs` (and a CLI variant in it if needed, run through the binary) | every bundled check, bn-8gw9, testbed |
| bn-1rt2 | Budget and containment suite | `lab-tests/m5_containment.rs` | bn-1fcx, bn-1hcj, bn-29js, bn-31fz, bn-3vn4, bn-8gw9, bn-hga0, bn-ouj1 |
| bn-3srj | Credential leakage suite | `cli-tests/leakage_m5.rs` | bn-1ae3, bn-29js, bn-2abw, bn-2zjr, bn-3cr6, bn-pr9j |
| bn-bn9y | Snapshots, schemas, guide topics | `cli-tests/m5_surface.rs` after bn-2qw2 (runs every surface's `printed_as_is` against the testbed, orders the five guide topics into walks and runs them), the M5 `.snap` files | every command bone |
| bn-1vd4 | M5 exit | `cli-tests/m5_exit.rs`, `notes/m5-exit.md` | everything |

### Loose bones (bn-142, labelled m5)

| Bone | Title | Owns | Edit points | Deps |
|---|---|---|---|---|
| bn-22fg | params list covering index, conditional join | the params query in `store/sitemap.rs` (or where `params list` reads) | the index is in v8 already (`params_group`) | - |
| bn-iq7y | shape narrowing through `flows.shape_key` | `store/filter_sql.rs` shape narrowing (`ODD_ROWS`, `shape_keys` lookups), the follower's write of `flows.shape_key` in `engine/discovery`, the backfill; `store/query/tests/shape.rs` | the column and index are in v8 already; `filter_sql.rs` is also bn-2xvu's (`has`), a different hunk | - |
| bn-36pg | macros check `stale-literal` | `engine/commands/macros_check.rs` | - | - |
| bn-3pp4 | Browser crawl as a header session | `engine/jobs/listener.rs` header path, `engine/crawl/browser/` | after bn-y140 (on main) | - |
| bn-3dh0 | Gate: names extracted once | `engine/gate.rs`, `core/scope` | - | - |

## Lanes: who waits for bn-2umc

The per-host rate (`[jobs] rate`, 10/s), concurrency (`[jobs] concurrency`,
4) and global cap (`[jobs] max-concurrency`, 32) shipped in M4 (bn-32mb)
and are inside `JobRef::admit` today. bn-2umc adds only
`Lanes::exclusive(host)` (the timing lane: wait for the host's in-flight
job requests, hold every other job's requests to it, one probe at a time)
and the relayed-requests-seen counter.

- **Must wait for bn-2umc:** bn-bgg0 (it takes the exclusive lane), and so
  bn-3v0p and bn-1stm (through `ctx:timing`).
- **Build against today's `admit()`:** bn-8gw9, bn-1hcj, bn-ubh3, bn-31fz,
  bn-ouj1, bn-29js, bn-2x8g. Their `depends_on` edge to bn-2umc
  (bn-8gw9, bn-1hcj) is not needed; bn-2umc is in wave 1 anyway, so the
  edge costs nothing (recommendation to the lead: drop it, or keep it).

## Shared edit points

| File | Slot group | Bones |
|---|---|---|
| `core/lib.rs`, `store/lib.rs`, `engine/lib.rs`, `api/commands/mod.rs` (module list), `engine/commands/mod.rs` (module list), `lua/api/mod.rs` (module list), `tui/views/mod.rs` (module list), testbed `lib.rs`, `endpoints/app/mod.rs`, `store/export/mod.rs`, `store/config/mod.rs` (module list), `engine/lua/ops/mod.rs` (module list), every test `main.rs` | written by bn-2qw2: no M5 bone edits them | - |
| `api/commands/mod.rs` `ALL` | M5 group | bn-2324, bn-2abw, bn-2zjr, bn-29js, bn-1ae3, bn-8gw9, bn-1hcj, bn-31fz, bn-ouj1 |
| `engine/commands/mod.rs` `OFFLINE`, `ENGINE` | M5 groups | the same |
| `engine/policy_lock.rs` `NOT_LOCKED` (and `LOCKED`, expected empty) | M5 group | bn-8gw9, bn-1hcj, bn-31fz, bn-ouj1, bn-2abw, bn-29js, bn-1ae3, bn-2zjr |
| `api/commands/guide.rs` topics `scan`, `findings`, `leads`, `fuzz`, `checks` | one slot per bone in each | see the topics; bn-bn9y orders them |
| `store/config/mod.rs` `SECTIONS` | M5 group | bn-z0m3, bn-hga0, bn-2zjr |
| `store/schema.rs` `MIGRATIONS` | written (version 8) | - |
| `store/filter_sql.rs` `has` | one slot | bn-2xvu |
| `engine/engine.rs` fields, initializers, health, start-up, after-registry, teardown | M5 groups | bn-2324, bn-hga0, bn-89xq, bn-2l53, bn-gmw9, bn-2hj1 |
| `engine/obs/status.rs` `HealthSnapshot`, `Pending`, `new` | M5 groups | bn-gmw9, bn-89xq, bn-hga0 |
| `engine/lua/mod.rs` `Lua` fields | M5 group | bn-hga0, bn-gmw9 |
| `engine/lua/ops/mod.rs` `run` and `name` arms | M5 groups | bn-2hj1, bn-bgg0, bn-3jf5 |
| `lua/ops.rs` `OpRequest` | M5 group | bn-2hj1 (`Check`), bn-3jf5 (`Findings`) |
| `lua/registrations.rs` `Registrations` | M5 group | bn-2324 (`checks`), bn-3jf5 (`leads`) |
| `lua/api/mod.rs` `NOT_YET`, `module()` | deletion lines; M5 group | bn-2324, bn-3jf5, bn-hpz2 |
| `lua/api/reference.rs` "later" rows and `REFERENCE` end | deletion rows; M5 group | bn-2324, bn-2hj1, bn-bgg0, bn-3jf5, bn-hpz2 |
| `lua/loader/bundled.rs` `ALL` | M5 group | the 13 bundled-check bones |
| `tui/views/mod.rs` `View`, `ALL`, `title`, `context` | M5 groups | bn-3u30, bn-26xc, bn-20dy |
| `tui/app/mod.rs` field, init, mouse, tick (`batch.push`), dirty (`batch.push`), draw | M5 groups | bn-3u30, bn-26xc, bn-20dy, bn-294t |
| `tui/app/actions.rs` contexts and `ACTIONS` | M5 groups | bn-3u30, bn-26xc, bn-20dy, bn-294t |
| `testbed/endpoints/app/router.rs` `groups`, `dispatch` | M5 groups | bn-1pxa, bn-1pp7, bn-22hg |
| `testbed/endpoints/app/state.rs` `KNOWN_COUNTERS`, `State`, `fresh` | M5 groups | bn-1pxa, bn-1pp7, bn-22hg |
| `cli-tests/m5_surface.rs` `SURFACES` | M5 group | the nine command bones |

The TUI tick and dirty handlers build `batch` from the M4 entries first;
each M5 bone pushes its `Cmd` under its slot (`batch.push(...)`), so no bone
edits the line that makes it (`#[allow(unused_mut)]` with its reason until
the first push).

### Slot check

Checked by bn-2qw2 with `git merge-file A base B` (base = this tree; A
and B each fill one of two adjacent slots), copies under
`target/slotcheck/`:

- `api/commands/mod.rs` `ALL`: bn-2324 adds two lines, bn-2abw one;
- `lua/api/mod.rs` `NOT_YET`: bn-2324 deletes `"check"`, bn-3jf5 deletes
  `"lead"` and `"findings"`;
- `lua/api/reference.rs`: bn-2324 and bn-3jf5 delete their "later"
  entries;
- `tui/app/mod.rs` tick: bn-3u30 and bn-26xc each push a `Cmd`;
- `cli-tests/m5_surface.rs` `SURFACES`: bn-8gw9 and bn-1hcj lines.

Each merged with no conflict (exit 0) and the merged file holds both
changes. Every other slot group uses the same form (slot comment, then a
blank line or the next slot comment).

## CLI tables

`cli-tests/m5_surface.rs` defines `Surface` (bone, commands, and one field
per `snapshots.rs` table: `structural_only`, `not_run`, `example_exits`,
`fixtures` as setup command lines, `shows_captured`, `no_captured`,
`escape_tested_in`, a `real_output` function given `case(args, exits)`,
and the printed-line tables `printed_as_is`, `printed_templates`,
`not_printed`). `snapshots.rs` chains every surface into its checks
(edited once by bn-2qw2). Tests already in `m5_surface.rs`:

- every M5 command (nouns `scan`, `checks`, `findings`, `leads`, `fuzz`,
  and `flows.race`, `flows.minimise`) has exactly one surface, and every
  row of a surface names one of its own commands;
- every `"teapot ..."` line in the M5 engine sources (`M5_SOURCES`) is in
  a surface's printed tables, and every template names a test file that
  runs it.

**Printed-line rows.** Each bone owns the rows of the lines its own engine
files print: bn-8gw9 the `scan` lines (including the method-skip line
`teapot scan start {} --methods all --yes`), bn-1hcj the `fuzz` lines,
bn-2abw/bn-29js/bn-2zjr the `findings` lines of their commands, bn-1ae3 the
`leads` lines (including each lead's follow-up when printed as `Next:`),
bn-2324 the `checks` lines, bn-31fz `flows race`, bn-ouj1 `flows minimise`.
A line printed by a shared module (`engine/findings/`, `engine/leads/`,
`engine/checks/`) is owned by the bone whose command prints it. bn-bn9y
runs every `printed_as_is` row against the testbed.

## M4 seams M5 uses

- `Jobs::start(cx, spec)`, `JobHandle::job_ref()`, `finish`/`fail`;
  `JobRef::admit(cx, label, &RequestTarget) -> Admission` with
  `connected()`, `sent()`, `refused(...)`; `record_block(host, blocked) ->
  HostVerdict` (a host stopped after three challenged answers in a row,
  bn-2avz) (`engine/jobs/mod.rs`).
- The lanes seam `exclusive_timing_lane` in `engine/jobs/lanes.rs`
  (bn-2umc fills it).
- `SessionSend::prepare` and `send_prepared` (bn-wef0's split; the race
  engine opens its connections between them), `SendOptions` with
  `retry_unknown_once`, `probe`, `.in_job(JobRef)`, `SessionRequest`
  (`engine/sessions/mod.rs`).
- `jobs.allocator().reserve(cx, Draw)` and `jobs.plan(estimated,
  max_requests)` for `--dry-run` estimates.
- The follower pattern with a watermark behind the writer
  (`engine/discovery`, bn-2de1): the passive runner copies it.
- `core::shape` keys (bn-2s3i), `core::html` (bn-4914), `core::discover`
  (bn-1fvj), `core::diff`.
- `engine/authz::compare_flow` (bn-yur1): the built-in `authz.idor`.
- The macro runner (`engine/macros/run.rs`, bn-3v8u) and `flows replay
  --macro NAME --step N` (bn-wyh7): `--macro` on scan and fuzz.
- Lua: the check state's coroutines and op runner (bn-1qnr),
  `OpError {code, reason, message, fix}`, per-script health with
  `disable_after` 20 (bn-30oe, bn-2eis), the refusals record (bn-17me), the
  loader and bundled list (bn-3vtc), the lint state (bn-26nu).
- `store/export/redact.rs` (bn-148) for every export and evidence.
- The filter language's `has:finding` (bn-55p seam), answered now from
  `finding_evidence`.
- `teapot_core::flow::Origin` (now with `race` and `minimise`) and
  `jobs::listener::origin_of` (crawl only; M5 jobs do not use the job
  listener).

## Dependencies

None new. `blake3` (already a workspace dependency, used by teapot-store)
gains teapot-core as a user (bn-2xvu adds the line; no new crate, no new
licence). `t.html` uses scraper and html5ever through `core/html`. A
bundled payload list taken from a third party needs its licence in
THIRD-PARTY-NOTICES and a row here (bn-3ihl). The SARIF 2.1.0 schema is
vendored under `cli-tests/` for the test only (OASIS licence noted in the
file header; bn-2zjr).

## Merge waves

At most eight workspaces at a time. Models: opus for engine and core work,
sonnet for bundled checks, testbed, commands and TUI, haiku for mechanical
items. Within a wave the lead merges in the order listed.

| Wave | Bones (model) |
|---|---|
| 1 | bn-2xvu (opus), bn-2ovj (opus), bn-bwr2 (opus), bn-2324 (opus), bn-2umc (opus), bn-kmq3 (sonnet), bn-1pxa (sonnet), bn-1pp7 (sonnet; merges after bn-1pxa) |
| 2 | bn-1cea (opus), bn-z0m3 (opus), bn-hga0 (opus), bn-ouj1 (opus), bn-89xq (sonnet), bn-3jf5 (sonnet), bn-22hg (sonnet), bn-hpz2 (sonnet) |
| 3 | bn-3ig5 (opus), bn-2l53 (opus), bn-ubh3 (opus), bn-gmw9 (sonnet), bn-2abw (sonnet), bn-2zjr (sonnet), bn-3j26 (sonnet), bn-3cr6 (sonnet) |
| 4 | bn-2hj1 (opus), bn-2x8g (opus), bn-2iui (sonnet), bn-zuh1 (sonnet), bn-1fcx (sonnet), bn-dev6 (sonnet), bn-3ihl (sonnet), bn-2kig (haiku) |
| 5 | bn-8gw9 (opus), bn-bgg0 (opus), bn-1hcj (opus), bn-29js (sonnet), bn-1ae3 (sonnet), bn-31fz (sonnet), bn-3u30 (sonnet), bn-mnn6 (sonnet) |
| 6 | bn-3twn (opus), bn-zjj3 (sonnet), bn-1yet (sonnet), bn-4xv0 (sonnet), bn-3s39 (sonnet), bn-3bdi (sonnet), bn-j2ux (sonnet), bn-3vn4 (sonnet) |
| 7 | bn-2ouu (opus), bn-3v0p (sonnet), bn-1stm (sonnet), bn-1455 (sonnet), bn-2b2e (sonnet), bn-26xc (sonnet), bn-20dy (sonnet), bn-3srj (sonnet) |
| 8 | bn-1rt2 (opus), bn-3pp4 (opus), bn-294t (sonnet), bn-nrr8 (sonnet), bn-bn9y (sonnet), bn-36pg (sonnet), bn-3dh0 (sonnet), bn-22fg + bn-iq7y (sonnet, one workspace) |
| 9 | bn-1vd4 (opus) |

Shared workspaces: **bn-22fg + bn-iq7y** (both read and write the
`teapot-store` query layer and the v8 objects; two commits, one check).
The loose bones of wave 8 (bn-3pp4, bn-36pg, bn-3dh0, bn-22fg, bn-iq7y)
depend on nothing in M5 and can move into any earlier wave with a free
place.

## Sequential edits of one file

- `api/commands/scan.rs`, `engine/commands/scan.rs`: bn-8gw9 (all
  arguments; wires `--passive` to bn-hga0's replay function, which lands in
  wave 2), then bn-2ouu (macro arguments).
- `api/commands/fuzz.rs`, `engine/commands/fuzz.rs`: bn-1hcj (all
  arguments), then bn-2b2e (`--preset content`), then bn-2ouu.
- `api/commands/checks.rs`, `engine/commands/checks.rs`: bn-2324, then
  bn-gmw9 (health fields).
- `lua/api/check_ctx.rs`, `engine/lua/ops/check.rs`: bn-2hj1, then bn-bgg0
  (`ctx:timing`).
- `store/config/scan.rs`: bn-z0m3, then bn-zjj3 (`repro-max`).
- `testbed/catalogue.rs`: bn-1pxa (the chain), then bn-1pp7 and bn-22hg
  (one line each under their slot).
- `lab-tests/scan.rs`: bn-8gw9, then bn-zjj3, then bn-2ouu;
  `lab-tests/fuzz.rs`: bn-1hcj, then bn-2b2e; `lab-tests/leads.rs`:
  bn-2l53, then bn-mnn6.
- `store/filter_sql.rs`: bn-2xvu (`has`) and bn-iq7y (shape narrowing),
  different hunks, either order.
- `cli-tests/m5_surface.rs`: bn-2qw2, then each command bone's one line,
  then bn-bn9y.

## Open seams and decisions a worker will meet

- `PointId` text and `Point` JSON are a stored contract (`point_id`,
  `point` columns, fingerprints): fixed once bn-2ovj lands.
- Check and lead rule ids: `<family>.<name>`, lower-case ASCII, digits and
  `-`, at most 64 bytes, unique across checks and lead rules (doc of
  `lua/api/check.rs`).
- Fingerprint: BLAKE3 of check id, shape key and point id with a version
  prefix (`FINGERPRINT_VERSION` 1).
- The passive runner skips scan, fuzz, race and minimise flows unless
  `[checks] passive-origins = true` (question 2).
- `t.html`: 2 MiB of text and 10,000 nodes (question 10); `cmd:<name>`
  payloads capped at 100,000 (question 14); the authz check runs only with
  `--sessions` (question 15).
- The Jobs view replaces bn-31vi's `jobs: N` overlay (bn-20dy).
- View keys 5 Findings, 6 Leads, 7 Jobs.
