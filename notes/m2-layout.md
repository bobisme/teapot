# M2 layout: modules, owners and dependencies

Written for bn-1apv on 2026-11-20. M2 has 53 open task bones (plus this one) that workers build in separate maw workspaces. This note says which files each bone owns, so that workers add code inside files that already exist and almost never edit a module list, a `Cargo.toml` or `Cargo.lock`. It follows `notes/m1-layout.md`; read that note's "Trait homes" and "Unused dependencies" sections too, they still apply.

Every new file named below exists and holds only a `//!` module doc that says what goes there and which bone fills it. Nothing is implemented. The module lists that declare them are written. Existing M1 files that an M2 bone changes are marked "adds to" and keep their M1 owner's structure.

Path shorthand: `core/` is `crates/teapot-core/src/`, `store/` is `crates/teapot-store/src/`, `api/` is `crates/teapot-api/src/`, `engine/` is `crates/teapot-engine/src/`, `tui/` is `crates/teapot-tui/src/`, `bin/` is `crates/teapot/src/`. `lab-tests/` is `crates/teapot-engine/tests/lab/`, `cli-tests/` is `crates/teapot/tests/cli/`, `sim-tests/` is `crates/teapot-tui/tests/sim/`.

## Rules for workers

1. Stay in the files your bone's row lists under "Owns". Read the files under "Reads"; do not change them, except to add what the row says you add.
2. Do not edit a `lib.rs`, `mod.rs`, `main.rs` module list or any `Cargo.toml` unless your row says so. Every module M2 needs is declared. A new private submodule goes under a module you own (`engine/replay/send/x.rs` declared from `send.rs`). A new integration-test binary in your crate's `tests/` needs no list; prefer the shared binaries (`lab-tests/`, `cli-tests/`, `sim-tests/`), which already have your module.
3. A missing dependency: add it to your own crate's `Cargo.toml` only, say so in your report, commit the `Cargo.lock` change with it. teapot-tui's manifest belongs to bn-331 until it merges; after that a TUI bone adds its own lines (bn-12r adds `teapot-api` and `teapot-core`).
4. Each module defines its own error type. Shared types: the bone that owns the file defines them; others read them and make only the smallest addition (a variant, a defaulted field), named in the report.
5. Lab-runtime tests of the engine go in `lab-tests/<module>.rs` (one module per bone, already declared), never in `#[cfg(test)]` modules inside `engine/`.
6. Shared edit points have one marked comment slot per bone (`// bn-xxx: ...`). Put your lines directly under your own slot and nowhere else. Two bones' slots are separated by at least one untouched line, so git merges them without conflict (checked with `git merge-file`). The full list is in "Shared edit points" below.
7. Snapshot files that list every command (root help, a noun's help, `guide` topics, `schema`) change with every new command. On a conflict in a `.snap` file, never merge by hand: take either side and regenerate with `INSTA_UPDATE=always cargo test -p teapot --test cli`.
8. Only `tui/render_backend/` may name an `ftui_*` path (bn-12r's grep test). Every ftui widget adapter has its own file there, owned by the first bone that needs it.
9. Migrations: bn-3m0n (in progress) takes schema version 2 (`sql/v2_fts_detail.sql`). A later M2 bone that truly needs a migration takes the next number after syncing, and says so; no M2 row below plans one (tags, notes, `parent`, origin `import` and state `intercepted` already exist in v1).
10. M1 rules carry over: no wall clock in engine code (`SharedClock`), no wall-clock performance assertions, loopback only, `config.toml` rejects unknown keys.

## Module tree (new in M2)

```
crates/teapot-core/src/
  scope/       mod entry matcher                            bn-1dh
  edit/        mod parse apply json_path                    bn-29j
  diff/        mod headers body json text similarity        bn-xdq
  codec_text/  mod b64 percent hex html jwt detect          bn-3g0

crates/teapot-store/src/
  config/      scope (bn-1dh) rules (bn-g4f) intercept (bn-1he)
  import/      mod har                                      bn-2p7
  annotate delete                                           bn-pfv

crates/teapot-api/src/commands/
  scope (bn-3hf) stop (bn-1ih) flows_replay (bn-21q) flows_diff (bn-1w9)
  flows_import (bn-2p7) flows_annotate (bn-pfv) requests (bn-2tc)
  intercept (bn-2bn) rules (bn-2us) decode (bn-3g0) clients (bn-1nb)

crates/teapot-engine/src/
  stop                                                      bn-1ih
  approval                                                  bn-1f9
  gate/        scope (bn-1xl) window (bn-33l)
  pipeline/    installed                                    bn-g4f (+ one line bn-1he)
  allocator/   mod spender thread                           bn-ppz
  replay/      mod send raw outcome                         bn-2gv
  intercept/   mod stage queue                              bn-1he
  rules/       mod stage map_remote map_local replace       bn-g4f
  commands/    scope stop flows_replay flows_diff flows_import flows_annotate
               requests intercept rules clients
crates/teapot-engine/tests/lab/
  scope_gate stop pass_watch window allocator replay intercept rules
  pass_gate_m2 scope_suite

crates/teapot/src/              tui                         bn-1nb
crates/teapot/tests/cli/        scope stop replay requests flows_diff intercept rules
                                decode flows_import flows_annotate enforce_spend

crates/teapot-tui/src/
  lib.rs                        module list (bn-1apv); `use ftui as _;` line is bn-331's
  render_backend/  mod event style surface layout cells modal log_sink program simulator   bn-12r
                   hit (bn-2ws) subscription (bn-3tu) tick (bn-381) keys (bn-1vd)
                   chrome (bn-2kd) list (bn-3gx) input (bn-13v) palette (bn-fh0)
                   help (bn-pcp) highlight (bn-2un) text_area (bn-14o) clipboard (bn-1ti)
  app/       mod (bn-12r) client keymap actions (bn-1vd) tick (bn-381) attach (bn-1nb) quit (bn-1cq)
  bridge/    mod store                                      bn-3tu
  shell/     mod header footer toasts (bn-2kd) pass_line (bn-1i1)
  views/     mod (bn-2kd)
    flows/   mod table (bn-3gx) message body tokenize (bn-2un) hex large_body copy (bn-1ti)
  overlays/  mod (bn-12r) filter_bar completion (bn-13v) command_line palette result (bn-fh0)
             help log_view (bn-pcp) diff (bn-3lf) request_editor (bn-14o)
             intercept (bn-317) scope (bn-2to)
crates/teapot-tui/tests/sim/    main + one module per TUI bone (below); snapshots in tests/snapshots/
```

Why these splits:

- **Flows verbs in their own files.** `flows replay|diff|import|tag|note|delete` are four bones, and bn-1hb9 is rewriting `api/commands/flows.rs` and `engine/commands/flows.rs` right now. So each M2 verb group has its own `flows_<verb>.rs` in both crates; the command names stay `flows.replay` and so on (the noun comes from the spec name, not the file).
- **Scope gate and window in `gate/`.** Both are checks beside the pass gate on the final request (plan 6.5, 9.5), and M1's gate already owns the latched stop, the watch and the `valid_until` lease timer.
- **`decode`/`encode` have no engine file.** They read no project, so like `guide` the handler lives in `api/commands/decode.rs` and is registered in both registries.
- **The approval store is `engine/approval.rs`,** generalising `engine/browser/approval.rs` (bn-1a5, JSON under `<state>/approvals/`). Use JSON there too: the engine has no `toml` dependency, and `browser/approval.rs` shows the pattern. Leave `browser/approval.rs` as it is.
- **`clients` is provisional** (bn-1nb): `@sel` needs a TUI to register and publish its selection. If bn-1nb does that in the socket protocol instead, it deletes both `clients.rs` files and their slots.
- **TUI: one adapter file per widget in `render_backend/`,** so views never import ftui and two TUI bones never edit one adapter. Views and overlays plug in through `app/actions.rs` (one line per action) and the overlay stack, not by editing the model.

## Bones and files

"Owns" is what the bone writes. "Reads" lists other bones' files it builds on. "Edit points" are the one-line shared slots it fills (see the next section for where they are). "Deps" are dependencies in its crate that are there for it.

### In progress now (rows only, no stubs)

These are being worked on existing files. Nothing in this layout touches their files except where noted.

| Bone | Title | Owns |
|---|---|---|
| bn-331 | ftui-* crates, native backend; deny and notices | `crates/teapot-tui/Cargo.toml`, the `ftui` lines of the root `Cargo.toml`, `deny.toml`, `THIRD-PARTY-NOTICES`, `about.toml`/`about.hbs`, `docs/licensing.md`, `crates/teapot-tui/tests/backend_pty.rs`, `Cargo.lock` for those, and the `use ftui as _;` line of `tui/lib.rs` (this layout keeps that line; the module list is below it, so the merge is trivial: drop the line, keep the modules) |
| bn-266 | Testbed: echo and order endpoints | `crates/teapot-testbed/**` (`endpoints/orders.rs`, `routes.rs`, `tls.rs`, `endpoints/mod.rs`, `tests/endpoints.rs`, its `Cargo.toml`) |
| bn-3uzt | doctor: socket path too long; table too wide | `api/commands/doctor.rs`, `engine/commands/doctor.rs` and its tests, `bin/doctor.rs`, `bin/format/text.rs` (table width), `cli-tests/doctor.rs` |
| bn-1hb9 | flows output says what it does not show | `api/commands/flows.rs`, `engine/commands/flows.rs` and tests, `core/filter/{ast,eval,fields,parser}.rs` (`state:`), `store/filter_sql.rs`, `bin/cli.rs` (global options in help), `cli-tests/flows.rs`, help snapshots |
| bn-2xer | streamed body visible while live, kept on kill | `store/{writer,blob,record}.rs` and `store/writer/*`, `engine/relay/streaming.rs`, `engine/capture/*`, `crates/teapot-store/tests/durability/*`, `cli-tests/kill.rs` |
| bn-19s7 | browser profile sweep after SIGKILL | `engine/browser/{profile,launch}.rs` |
| bn-ude1 | request_sent overcount; cut head recorded whole | `engine/relay/http1.rs`, `engine/relay/http1/*`, `lab-tests/relay.rs` |
| bn-3m0n | cheaper text index | `store/{index,schema}.rs`, `store/index/*`, `store/filter_sql.rs`, `crates/teapot-store/sql/v2_fts_detail.sql`, a note under `notes/` |

### teapot-core

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-1dh | Scope model and matcher, `in:scope` | `core/scope/*`, `store/config/scope.rs`; adds `in:scope` to `core/filter/eval.rs` and `store/filter_sql.rs` (after bn-1hb9 and bn-3m0n merge: both are editing `filter_sql.rs`) | bn-2mk `names/*`, bn-3nu, bn-55p's differential test | SECTIONS | idna, serde (present). Prefer evaluating `in:scope` in memory on the selected rows: a `flows` scope column needs a migration and a recompute on every scope change |
| bn-29j | Request edit language | `core/edit/*` | bn-2u3 `codec/serialize.rs`, bn-3tf `decode/*` | none | serde_json (present). `@file`/`-` are read by callers: core touches no files |
| bn-xdq | Flow diff engine | `core/diff/*` | bn-2at, bn-3tf, bn-3tf `sniff/*` | none | none extra; text diff written here (no diff crate in the table) |
| bn-3g0 | decode and encode | `core/codec_text/*`, `api/commands/decode.rs` (types and the one handler), `cli-tests/decode.rs` | bn-3je registry | ALL, OFFLINE, ENGINE, guide, snapshot tables | base64, serde_json (present) |

### teapot-store and flows commands

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-2p7 | flows import from HAR | `store/import/*`, `api/commands/flows_import.rs`, `engine/commands/flows_import.rs`, `cli-tests/flows_import.rs` | bn-148 `export/har.rs` (round trip), bn-2m6 writer, bn-2qj write order | ALL, OFFLINE/ENGINE, NOT_LOCKED, guide, snapshot tables | serde_json, base64 (present) |
| bn-pfv | flows tag, note and delete | `store/{annotate,delete}.rs`, `api/commands/flows_annotate.rs`, `engine/commands/flows_annotate.rs`, `cli-tests/flows_annotate.rs` | bn-2m6, bn-287 `verify.rs`, bn-2qj blob collection, bn-1he queue (refuse held flows) | ALL, OFFLINE/ENGINE, NOT_LOCKED, guide, snapshot tables | none extra |
| bn-1w9 | flows diff | `api/commands/flows_diff.rs`, `engine/commands/flows_diff.rs`, `cli-tests/flows_diff.rs` | bn-xdq, bn-55p `query/*`, `bin/format/escape.rs` | ALL, OFFLINE/ENGINE, guide, snapshot tables | none extra |

### Scope and the pass

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-1xl | Scope gate for originated traffic, provenance on M2 edit paths | `engine/gate/scope.rs`, `lab-tests/scope_gate.rs`; adds the scope check to `engine/pipeline/gate.rs` (`UnboundGate`'s `scope-required`) and `engine/gate/pipeline.rs`; adds to `engine/pipeline/provenance.rs` if a path needs it | bn-1dh, bn-3e1 `gate/*`, bn-3ad `pipeline/*`, bn-2sl | EngineCtx | none extra |
| bn-3hf | scope add, remove, list, clear | `api/commands/scope.rs`, `engine/commands/scope.rs`, `cli-tests/scope.rs` | bn-1dh `config/scope.rs`, bn-1xl `gate/scope.rs` (swap the snapshot), bn-2my `Config::save`, bn-3e1 pass (`--from-pass`) | ALL, OFFLINE/ENGINE, NOT_LOCKED, guide, snapshot tables | none extra |
| bn-1ih | Stop path, teapot stop and resume | `engine/stop.rs`, `api/commands/stop.rs`, `engine/commands/stop.rs`, `lab-tests/stop.rs`, `cli-tests/stop.rs`; adds the stop reason to `engine/gate/status.rs` / `obs/status.rs` (one field) | bn-3e1 `gate/watch.rs` (the M1 latched stop it must unify with), bn-32s, bn-2rt | EngineCtx, ALL, OFFLINE/ENGINE, NOT_LOCKED (`resume` is already there), guide, snapshot tables | none extra |
| bn-5kc | Pass watch | `engine/gate/watch.rs` (M1 file, now this bone's), `lab-tests/pass_watch.rs`; adds the watch state to `gate/status.rs` (one field) | bn-3e1 `gate/{decide,diff,lease}.rs`, bn-1ih `stop.rs` | none | none extra |
| bn-33l | Window checks | `engine/gate/window.rs`, `lab-tests/window.rs` | bn-3e1, bn-wzw `enforce/shutdown.rs` (timer), bn-1ih, bn-5kc | EngineCtx | none extra |
| bn-ppz | Shared request allocator | `engine/allocator/*`, `lab-tests/allocator.rs`, `cli-tests/enforce_spend.rs`; adds remaining units to `gate/status.rs` (one field) | bn-3e1, bn-1ih, bn-wzw `cli-tests/enforce.rs` (lab namespace helpers) | EngineCtx | hallpass (present) |
| bn-1f9 | Approval store for map-local rules | `engine/approval.rs` | bn-1a5 `browser/approval.rs` (pattern), `core/dirs.rs` `state_dir` | EngineCtx | none extra (JSON, sha2) |

### Senders, intercept and rules

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-2gv | Replay client | `engine/replay/*`, `lab-tests/replay.rs` | bn-1xl, bn-3e1, bn-33l, bn-ppz, bn-1ih, bn-3as `upstream/*`, bn-2u3, bn-3gj, bn-32s, bn-29j, bn-55p | EngineCtx | none extra |
| bn-21q | flows replay | `api/commands/flows_replay.rs`, `engine/commands/flows_replay.rs`, `cli-tests/replay.rs` | bn-2gv, bn-29j, bn-xdq, bn-55p `selector.rs` | ALL, ENGINE (and OFFLINE for `--dry-run` if it runs offline), NOT_LOCKED, guide, snapshot tables | none extra |
| bn-2tc | requests send | `api/commands/requests.rs`, `engine/commands/requests.rs`, `cli-tests/requests.rs` | bn-2gv, bn-29j | as bn-21q | none extra |
| bn-1he | Intercept stage | `engine/intercept/*`, `store/config/intercept.rs`, `lab-tests/intercept.rs`; one line in `engine/pipeline/installed.rs`; adds an intercept event kind to `engine/capture/bus.rs` | bn-3ad `pipeline/stage.rs` (`StageSlot::Intercept`), bn-3nu, bn-29j, bn-1xl, bn-ppz, bn-25s | EngineCtx, SECTIONS | none extra |
| bn-2bn | intercept rules and queue commands | `api/commands/intercept.rs`, `engine/commands/intercept.rs`, `cli-tests/intercept.rs` | bn-1he `intercept/*`, `config/intercept.rs`, bn-29j | ALL, OFFLINE/ENGINE, NOT_LOCKED, guide, snapshot tables | none extra |
| bn-g4f | Rules stage | `engine/rules/*`, `engine/pipeline/installed.rs`, `store/config/rules.rs`, `lab-tests/rules.rs`; the stages line in `engine.rs`'s connection context | bn-3ad, bn-1xl, bn-ppz, bn-1f9 `approval.rs`, bn-2g9 `relay/loop_guard.rs` | EngineCtx, ConnContext stages, SECTIONS | regex (pre-declared in the engine) |
| bn-2us | rules commands | `api/commands/rules.rs`, `engine/commands/rules.rs`, `cli-tests/rules.rs` | bn-g4f `config/rules.rs`, bn-1f9, bn-1dh (refuse an out-of-scope `host:`) | ALL, OFFLINE/ENGINE, NOT_LOCKED (and LOCKED if it adds an approve command), guide, snapshot tables | none extra |

### TUI

Every TUI bone also owns its `sim-tests/<module>.rs` and its snapshots under `crates/teapot-tui/tests/snapshots/`.

| Bone | Title | Owns | Reads | Edit points |
|---|---|---|---|---|
| bn-12r | render_backend facade, widget state cells, one writer | `tui/render_backend/{mod,event,style,surface,layout,cells,modal,log_sink,program,simulator}.rs`, `tui/app/mod.rs`, `tui/overlays/mod.rs`, `sim-tests/{backend,support}.rs`; adds `teapot-api`, `teapot-core` to the TUI `Cargo.toml` after bn-331 merges; writes the slots in `app/mod.rs` | bn-331, bn-1du `obs/log*.rs` | none |
| bn-2ws | Mouse hit testing | `tui/render_backend/hit.rs`, `sim-tests/mouse.rs` | bn-12r | `app/mod.rs` mouse slot |
| bn-3tu | Engine bridge and view store | `tui/bridge/*`, `tui/render_backend/subscription.rs`, `sim-tests/bridge.rs` | bn-32s `capture/notify.rs`, bn-2rt, bn-55p | `app/mod.rs` Dirty slot |
| bn-1vd | Keymap and command dispatch | `tui/app/{client,keymap,actions}.rs`, `tui/render_backend/keys.rs`, `sim-tests/keymap.rs` | bn-3je, bn-2rt `socket/client.rs` | `app/mod.rs` keys slot |
| bn-2kd | App shell | `tui/shell/{mod,header,footer,toasts}.rs`, `tui/views/mod.rs`, `tui/render_backend/chrome.rs`, `sim-tests/shell.rs` | bn-1vd, bn-3tu, bn-1du counters | `app/mod.rs` shell slot; one action line per key in `app/actions.rs` |
| bn-3gx | Flow table | `tui/views/flows/{mod,table}.rs`, `tui/render_backend/list.rs`, `sim-tests/flow_table.rs` | bn-3tu store, bn-2ws, bn-1dh | `app/actions.rs` |
| bn-381 | Adaptive tick | `tui/app/tick.rs`, `tui/render_backend/tick.rs`, `sim-tests/tick.rs`, a new note under `notes/` with the measurements | bn-3tu, spike 2 harness | `app/mod.rs` tick slot |
| bn-2un | HTTP message view | `tui/views/flows/{message,body,tokenize}.rs`, `tui/render_backend/highlight.rs`, `sim-tests/message.rs`; one line in `views/flows/mod.rs` (the pane) | bn-3gx, bn-3tf | `app/actions.rs` |
| bn-1ti | Hex view, large bodies, OSC 52 | `tui/views/flows/{hex,large_body,copy}.rs`, `tui/render_backend/clipboard.rs`, `sim-tests/hex.rs` | bn-2un, bn-148 | `app/actions.rs` |
| bn-13v | Filter bar with completion | `tui/overlays/{filter_bar,completion}.rs`, `tui/render_backend/input.rs`, `sim-tests/filter.rs` | bn-ely errors, bn-55p, bn-1hb9 `filter/fields.rs` | `app/actions.rs` |
| bn-fh0 | Command line and palette | `tui/overlays/{command_line,palette,result}.rs`, `tui/render_backend/palette.rs`, `sim-tests/command.rs` | bn-13v `completion.rs`, bn-1vd `client.rs`, `bin/cli.rs` (parser rules) | `app/actions.rs` |
| bn-pcp | Help and log view | `tui/overlays/{help,log_view}.rs`, `tui/render_backend/help.rs`, `sim-tests/help.rs` | bn-1vd, bn-12r `log_sink.rs`, bn-1du `obs/mask.rs` | `app/actions.rs` |
| bn-3lf | Diff view | `tui/overlays/diff.rs`, `sim-tests/diff.rs` | bn-xdq, bn-2un | `app/actions.rs` |
| bn-2to | Scope in the TUI | `tui/overlays/scope.rs`, `sim-tests/scope.rs` | bn-3hf commands, bn-3gx | `app/actions.rs` |
| bn-14o | Request editor | `tui/overlays/request_editor.rs`, `tui/render_backend/text_area.rs`, `sim-tests/request_editor.rs` | bn-21q (`--request`), bn-2tc, bn-2to, bn-3lf | `app/actions.rs` |
| bn-317 | Intercept editor and queue | `tui/overlays/intercept.rs`, `sim-tests/intercept.rs`; may add a mode to `request_editor.rs` (bn-14o's) | bn-14o, bn-2bn commands | `app/actions.rs` |
| bn-1i1 | Pass line | `tui/shell/pass_line.rs`, `sim-tests/pass_line.rs` | bn-2kd, `gate/status.rs` fields of bn-5kc, bn-33l, bn-ppz | one line in `shell/mod.rs` |
| bn-1nb | Attached mode, in-process start, `@sel` | `bin/tui.rs`, `tui/app/attach.rs`, `api/commands/clients.rs`, `engine/commands/clients.rs` (provisional), `sim-tests/attach.rs`; adds `@sel` to `store/selector.rs`, `--client` to `bin/globals.rs`, one call in `bin/main.rs` | bn-1vd, bn-3tu, bn-2rt, bn-2my lock, bn-6vy | EngineCtx, ALL, OFFLINE/ENGINE, NOT_LOCKED, guide, snapshot tables |
| bn-1cq | Quit behaviour and lost terminal | `tui/app/quit.rs`, `sim-tests/quit.rs`; adds to `bin/tui.rs` (bn-1nb's) | bn-1nb, bn-1ih, bn-1he, bn-1a5 | `app/actions.rs` |
| bn-191 | Simulator, snapshot and stall tests | `sim-tests/{stall,m2_path}.rs` | everything above | none |

### Suites and exit

| Bone | Title | Owns | Reads |
|---|---|---|---|
| bn-3e5 | Pass-gate suite: window, revocation, ceilings, stop | `lab-tests/pass_gate_m2.rs` | every lab module, bn-1fe `lab-tests/pass_gate.rs` |
| bn-3fe | Scope and provenance suite | `lab-tests/scope_suite.rs`; TUI dialog cases in `sim-tests/scope.rs` belong to bn-2to, so bn-3fe adds its TUI case to `sim-tests/m2_path.rs` only after bn-191 or asks bn-2to | every lab module, testbed |
| bn-1c0 | CLI snapshots, schemas, guide for M2 | the M2 `.snap` files, `api/commands/guide.rs` (three new topics, regrouping the steps the command bones added in their slots) | every command bone |
| bn-1mg | M2 exit | a new note under `notes/` | everything |

Every open m2 task bone has a row (53). Not here: bn-1apv (this layout) and bn-2pp (hallpass dependency swap: label `build`, parent M6 bn-2nx, not m2).

## Shared edit points

Each has one comment slot per bone, written by this layout. Add your lines under your slot.

| File | Point | Slots for |
|---|---|---|
| `api/commands/mod.rs` | `ALL` | bn-3hf, bn-1ih, bn-21q, bn-2tc, bn-1w9, bn-2bn, bn-2us, bn-3g0, bn-2p7, bn-pfv, bn-1nb |
| `engine/commands/mod.rs` | `OFFLINE` and `ENGINE` | same eleven |
| `engine/policy_lock.rs` | `NOT_LOCKED` (every mutating command must be classified; `every_mutating_command_is_classified`) | bn-3hf, bn-1ih, bn-21q, bn-2tc, bn-2bn, bn-2us, bn-2p7, bn-pfv, bn-1nb |
| `engine/policy_lock.rs` | `LOCKED` | bn-2us (an approve command, if any) |
| `store/config/mod.rs` | `SECTIONS` (slots at the top of the list) | bn-1dh, bn-g4f, bn-1he |
| `api/commands/guide.rs` | one step per new command (`the_guide_mentions_every_command_and_only_commands`) | capture: bn-2bn, bn-2us; inspect: bn-21q, bn-2tc, bn-1w9, bn-2p7, bn-pfv, bn-3g0; limits: bn-3hf, bn-1ih; agents: bn-1nb |
| `cli-tests/snapshots.rs` | `STRUCTURAL_ONLY`, `NOT_RUN`, `EXAMPLE_EXITS`, `FIXTURES`, `SHOWS_CAPTURED`, `NO_CAPTURED`, and the real-output `seen.case` block | the eleven command bones |
| `engine/engine.rs` | `EngineCtx` field, its initializer, and a start-up step before it | bn-1ih, bn-1xl, bn-ppz, bn-33l, bn-2gv, bn-1he, bn-g4f, bn-1f9, bn-1nb |
| `engine/engine.rs` | `ConnContext` stages | bn-g4f |
| `engine/pipeline/installed.rs` | one stage per line | bn-g4f, bn-1he |
| `engine/gate/status.rs` | `GateStatus` fields (no slots: a field also needs its constructor) | bn-1ih (stop reason), bn-5kc (watch state), bn-33l (window), bn-ppz (units left) |
| `api/commands/pass.rs`, `api/commands/proxy.rs` | `pass show` / `proxy status` results, if `GateStatus` is not enough | the same four |
| `tui/app/mod.rs` | model slots (bn-12r writes them) | bn-3tu, bn-381, bn-1vd, bn-2ws, bn-2kd |
| `tui/app/actions.rs` | one line per UI action (bn-1vd writes the table) | every view and overlay bone |
| `bin/main.rs` | the TUI call; `bin/globals.rs` `--client` | bn-1nb |
| `.snap` files listing every command | regenerate, never merge by hand (rule 7) | every command bone |

## Dependencies

Pre-declared by this layout (the "unused dependency" warnings grow by these until the bones land):

| Crate | Added to | For |
|---|---|---|
| regex (workspace) | teapot-engine | bn-g4f `replace` rules |
| teapot-tui (new `[workspace.dependencies]` entry, path) | teapot (bin) | bn-1nb: `teapot` opens the TUI |

Everything else M2 needs is already in each crate: core has idna, serde_json, base64, regex; store has serde_json, base64, toml_edit; the engine has hallpass, sha2, serde_json, time. Not added:

- A text diff crate (`similar`): not in the workspace table; bn-xdq writes a bounded Myers diff, or adds the crate to core and reports it.
- `toml` in the engine: the approval store follows `browser/approval.rs` and uses JSON.
- Any ftui crate, `toml` or `ftui-harness` in teapot-tui: bn-331's.
- teapot-tui's own `teapot-api`/`teapot-core` lines: added by bn-12r once bn-331 has merged, to keep that manifest single-owner now.

## Merge order

Waves from the bones' declared dependencies among open M2 bones (M1 is merged):

| Wave | Bones |
|---|---|
| 0 | bn-1dh, bn-1f9, bn-1ih, bn-29j, bn-2p7, bn-3g0, bn-pfv, bn-xdq, bn-331 (and the in-progress bn-19s7, bn-1hb9, bn-266, bn-2xer, bn-3m0n, bn-3uzt, bn-ude1) |
| 1 | bn-12r, bn-1w9, bn-1xl, bn-33l, bn-3hf, bn-5kc, bn-ppz |
| 2 | bn-1he, bn-1vd, bn-2gv, bn-2ws, bn-3tu, bn-g4f |
| 3 | bn-1nb, bn-21q, bn-2bn, bn-2kd, bn-2tc, bn-2us, bn-3e5, bn-3gx |
| 4 | bn-13v, bn-1c0, bn-1cq, bn-1i1, bn-2to, bn-2un, bn-381, bn-3fe, bn-pcp |
| 5 | bn-1ti, bn-3lf, bn-fh0 |
| 6 | bn-14o |
| 7 | bn-317 |
| 8 | bn-191 |
| 9 | bn-1mg |

Sequential edits of one file (the second bone already depends on the first, or must wait): `store/filter_sql.rs` and `core/filter/eval.rs` (bn-1hb9 and bn-3m0n now, then bn-1dh); `engine/gate/status.rs` (bn-1ih, bn-5kc, bn-33l, bn-ppz: one field each); `engine/pipeline/installed.rs` (bn-g4f, bn-1he); `bin/tui.rs` (bn-1nb then bn-1cq); `tui/overlays/request_editor.rs` (bn-14o then bn-317); `tui/views/flows/mod.rs` (bn-3gx then bn-2un).

## Writing a view against `render_backend`

Added by bn-12r for every TUI bone. The facade is `teapot_tui::render_backend`; its module docs (`cargo doc -p teapot-tui --open`) have the full list of types, and the example below compiles there as a doctest (`render_backend/mod.rs`), so copy from that copy if this one drifts.

### The rules

1. **Import only from `crate::render_backend`.** No `ftui_*` path outside `src/render_backend/`, in code or comments, in `src/` or `tests/` (`tests/sim/backend.rs` fails the build otherwise; `tests/backend_pty.rs` is the one exception). Only `teapot-tui` may depend on ftui.
2. **The loop.** A model implements `Model` (`init`, `update(msg) -> Cmd`, `view(&self, &mut Surface)`). Terminal and engine input arrive as `Msg::from(Event)`: `Key`, `Mouse`, `Resize`, `Paste`, `Focus`, `Tick`, `Dirty`. `Cmd` is `None`, `Quit`, `Msg`, `Batch`, `Tick(period)`, `Task(closure)`; there is no `Log` (rule 6).
3. **`view` only draws.** It takes `&self`. State an ftui widget changes while drawing (list scroll clamping, tabs, JSON folding) goes in a `RenderCell<T>`: `get_mut()` in `update`, `with(|s| ..)` in `view`. A plain value recorded for the next `update` is a `Cell<T>`.
4. **Drawing.** `Surface` methods clip to the screen and never panic: `print(x, y, text, style)`, `line(area, &Line)`, `text(area, &[Line], Wrap)`, `text_scrolled`, `fill(area, style)`, `panel(area, title, style) -> inner`, `set_cursor`. Build `Line`s from `Span`s; format strings before drawing. Pick looks by meaning (`Role::Warning.style()`), not colours. Lay out with `layout::rows` / `layout::columns` and `Constraint`; a list/detail split is a `Split` kept in the model. Hostile text is safe to draw: control characters never reach the terminal.
5. **Mouse.** In `view`, `surface.record_hit(rect, "<owner>.<thing>", index)` for each clickable part. In `update`, `Mouse::hit` is the topmost region at the pointer in the last frame drawn (`hit.target`, `hit.index`, `hit.rect` for the offset inside). The runtime has no hit grid (spike 2); this is the hit grid. bn-2ws builds drag, wheel routing and the widget `HitTestResult` adapters on it in `hit.rs`.
6. **One writer.** Never print. Use `tracing::{info, warn, ..}!`: lines go to the rotating log file and the in-app `LogBuffer` (`App::log()`, shown by bn-pcp's log view), never to the terminal. In-process, `log_sink::install(engine_subscriber, &buffer)` runs before `render_backend::run`, with the engine's log built with `LogOptions { stderr: false, .. }` (bn-1nb); attached, `log_sink::install_buffer_only`. A source check bans `println!`, `eprintln!`, `dbg!`, `io::stdout`/`stderr` and `Cmd::Log` in `src/`.
7. **Overlays and confirm dialogs.** An overlay is a type in `overlays/<name>.rs` implementing `Modal<Msg>` (`name`, `handle(&Event) -> Handled<Msg>`, `view`). An action opens it with `App::open`. While it is on top it gets every key, mouse and paste event (the view below gets none); Escape closes it unless it uses Escape itself; ticks and Dirty still reach the app. A yes/no question needs no file: `app.confirm(Confirm::new("Delete flows", "Delete 3 flows?", Msg::..).labels("Delete", "Keep"))` (`y`/`n`, Enter on the focused button, which starts on no, Escape, or a click).
8. **Latency facts (0.7.0).** Messages from subscriptions and `Cmd::Task` results do not wake the loop; they are handled at the next key, tick or 100 ms poll. Every tick redraws. Alt-screen only; tmux, screen, zellij and the WezTerm mux get no synchronized output, so some tearing there is expected.
9. **Tests.** `Simulator::new(model)` runs a model with no terminal: `key`, `keys`, `type_text`, `event(&Event)` (including `Event::Dirty`), `click(x, y)`, `advance(duration)` for ticks, `screen(w, h) -> Screen` (`contains`, `find`, `row`, `style_at`, `text`). Take a screen before clicking. In `tests/sim/`, `support::{app, small, large, assert_snapshot}` give the app at 80x24 and 160x48 and text snapshots under `tests/snapshots/` (`BLESS=1` writes them).

### A view, its events and its test

```rust
use teapot_tui::render_backend::{
    Cmd, Constraint, Event, KeyCode, Line, Model, MouseButton, MouseKind, Rect, Role,
    Simulator, Span, Surface, layout,
};

/// A list of hosts: Up/Down or a click selects one.
struct Hosts {
    hosts: Vec<String>,
    selected: usize,
}

/// The hit target of a row; the index is the row's host.
const ROW: &str = "hosts.row";

impl Hosts {
    /// Returns true if the event was for this view.
    fn on_event(&mut self, event: &Event) -> bool {
        match event {
            Event::Key(k) if k.code == KeyCode::Down => {
                self.selected = (self.selected + 1).min(self.hosts.len().saturating_sub(1));
            }
            Event::Key(k) if k.code == KeyCode::Up => {
                self.selected = self.selected.saturating_sub(1);
            }
            Event::Mouse(m) if m.kind == MouseKind::Down(MouseButton::Left) => match m.hit {
                Some(hit) if hit.target == ROW => self.selected = hit.index,
                _ => return false,
            },
            _ => return false,
        }
        true
    }

    /// Draws the view in `area` (the shell gives each view its area).
    fn draw(&self, surface: &mut Surface<'_, '_>, area: Rect) {
        let [title, body] = layout::rows(area, &[Constraint::Fixed(1), Constraint::Fill])[..]
        else {
            return;
        };
        let count = format!("{} hosts", self.hosts.len()); // format first, then draw
        surface.line(
            title,
            &Line::from_spans([Span::role("Hosts ", Role::Header), Span::role(count, Role::Muted)]),
        );
        for (i, host) in self.hosts.iter().enumerate() {
            let Ok(y) = u16::try_from(i) else { break };
            let row = body.row(y);
            if row.is_empty() {
                break; // past the bottom: a real list is virtualized (list.rs)
            }
            let role = if i == self.selected { Role::Selected } else { Role::Text };
            surface.line(row, &Line::from_spans([Span::role(host.as_str(), role)]));
            surface.record_hit(row, ROW, i);
        }
    }
}

// In teapot the view lives inside `app::App`; a test can wrap it alone.
enum Msg {
    Event(Event),
}
impl From<Event> for Msg {
    fn from(e: Event) -> Self {
        Self::Event(e)
    }
}
impl Model for Hosts {
    type Msg = Msg;
    fn update(&mut self, Msg::Event(event): Msg) -> Cmd<Msg> {
        self.on_event(&event);
        Cmd::None
    }
    fn view(&self, surface: &mut Surface<'_, '_>) {
        let area = surface.area();
        self.draw(surface, area);
    }
}

let hosts = ["example.com", "api.example.com", "cdn.example.net"];
let mut sim = Simulator::new(Hosts { hosts: hosts.map(String::from).to_vec(), selected: 0 });
sim.key(teapot_tui::render_backend::Key::new(KeyCode::Down));
let screen = sim.screen(40, 6);
assert!(screen.contains("Hosts 3 hosts"));
let (x, y) = screen.find("api.example.com").unwrap();
assert!(screen.style_at(x, y).unwrap().attrs.contains(teapot_tui::render_backend::Attrs::REVERSE));
// Clicks are hit-tested against the frame just drawn.
let (x, y) = screen.find("cdn.example.net").unwrap();
sim.click(x, y);
assert_eq!(sim.model().selected, 2);
```

In the app, a view is a field of `App`: the shell (bn-2kd) calls its `draw` with the area it owns, and `App::update`'s slots pass it the events it is focused for. Actions that open overlays go in `app/actions.rs`.

### Wrapping a new ftui widget (adapter bones only)

Each adapter is its own file in `render_backend/` (`list.rs`, `chrome.rs`, `input.rs`, `highlight.rs`, ...). Inside `render_backend` these are visible and nowhere else: `Surface::frame()` (the ftui `Frame`), `Rect::to_ftui()` / `Rect::from_ftui()`, `style::to_ftui(Style)`, `event::key_to_ftui(Key)` and `event::from_ftui`/`to_ftui`. The shape:

```rust
// render_backend/list.rs (sketch)
pub struct FlowList {                       // a teapot type; no ftui type in its API
    state: RenderCell<ftui_widgets::VirtualizedListState>,
}
impl FlowList {
    pub fn select(&mut self, i: Option<usize>) { self.state.get_mut().select(i) } // update side
    pub fn draw<T: Row>(&self, surface: &mut Surface<'_, '_>, area: Rect, rows: &[T]) {
        self.state.with(|st| {
            let list = ftui_widgets::VirtualizedList::new(/* adapted rows */).fixed_height(1);
            ftui_widgets::StatefulWidget::render(&list, area.to_ftui(), surface.frame(), st);
        });
        // record per-row hits here so views get Mouse::hit for free
    }
}
```

Prefer a widget type with its own `draw` over adding methods to `Surface` (two adapter files adding the same method name would conflict). Re-export the types views use from `render_backend/mod.rs` only if your row owns that line; otherwise views import `render_backend::<file>::Type`.

### Seams left open by bn-12r

- **Subscriptions (bn-3tu).** `Model` has no `subscriptions` method yet: bn-3tu adds it (with a default of none) over the `Subscription` type in `subscription.rs`, and forwards it in the adapter in `program.rs` (both spots are marked `// bn-3tu:`). It delivers `Event::Dirty` as `Msg::from(Event::Dirty)`.
- **`app/mod.rs` slots.** Keys (bn-1vd; a Ctrl-C quit fallback sits there until the keymap binds quit), mouse (bn-2ws), tick and the first tick period (bn-381), Dirty (bn-3tu), shell (bn-2kd; a one-line placeholder title until then), plus one field slot each in `App` and an `Action` slot in `Msg` (bn-1vd).
- **Fake command client** (bn-1vd, done): `tests/sim/support.rs` has `FakeClient` (records `Call`s, answers from a queue) and `app_with(&client)`.

### Adding an action with a default key (bn-1vd)

Every key, palette entry and `:` command is an action in `app/actions.rs` (`ACTIONS`); one marked slot per bone. Put your lines under your own `// bn-xxx:` comment:

```rust
// bn-3lf: diff view.
ActionDef::ui("diff.open", crate::overlays::diff::open)
    .keys(&[(FLOWS, "d")])      // (context, chord); GLOBAL works in every view
    .hint("diff")               // one word for the footer
    .help("Diff the marked flows"),
```

with `pub fn open(app: &mut App) -> Cmd<Msg>` in your own file (`app.open(overlay)`, then `Cmd::None`). A registry command needs no function: `ActionDef::command("flows.replay", "flows.replay", r#"{"flow":"@sel"}"#)`. The defaults for `f`, `/`, `:`, `Ctrl-P`, `?`, `e` and `i` are already in the table as `ActionDef::pending(id, "bn-xxx")` in the owning bone's slot: change `pending(id, "bn-xxx")` to `ui(id, your::open)` and keep the keys. An overlay reads its keys with `app.keymap().resolve("<context>", key)` so the user's `keymap.toml` applies. Footer: `app.keymap().footer(&[context])`; help: `app.keymap().help(&[context])`. The table test (`cargo test -p teapot-tui actions`) checks ids, chords, duplicate keys and that command names are registered. Commands from keys go through `app/client.rs` (`CommandClient`); `actions::run_call(app, id, Call)` sends any call and the reply arrives as `App::take_command()`.
