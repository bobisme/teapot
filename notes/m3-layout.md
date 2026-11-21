# M3 layout: modules, owners and dependencies

Written for bn-3pqx on 2026-11-20. M3 has 34 open task bones (plus this one) that workers build in separate maw workspaces. This note says which files each bone owns, so that workers add code inside files that already exist and almost never edit a module list, a `Cargo.toml` or `Cargo.lock`. It follows `notes/m2-layout.md` and `notes/m1-layout.md`; their rules still apply unless this note changes them.

Every new file named below exists and holds a `//!` module doc that says what goes there, the contract, and which bone fills it. The shared types of `teapot-lua` are written (`error.rs`, `script.rs`, `limits.rs`, `handoff.rs`, `ops.rs`, `access.rs`, `registrations.rs`, `api/reference.rs`), and so is the `[lua]` config section (`store/config/lua.rs`) and the engine's `Lua` host field with its start and stop calls. Nothing else is implemented. The module lists that declare the files are written.

Path shorthand: `lua/` is `crates/teapot-lua/src/`, `core/` is `crates/teapot-core/src/`, `store/` is `crates/teapot-store/src/`, `api/` is `crates/teapot-api/src/`, `engine/` is `crates/teapot-engine/src/`, `tui/` is `crates/teapot-tui/src/`, `bin/` is `crates/teapot/src/`. `lab-tests/` is `crates/teapot-engine/tests/lab/`, `cli-tests/` is `crates/teapot/tests/cli/`, `sim-tests/` is `crates/teapot-tui/tests/sim/`.

## Rules for workers

1. Stay in the files your bone's row lists under "Owns". Read the files under "Reads"; do not change them, except to add what the row says you add.
2. Do not edit a `lib.rs`, `mod.rs`, `main.rs` module list or any `Cargo.toml` unless your row says so. Every module M3 needs is declared. A new private submodule goes under a module you own (`lua/api/util/jwt.rs` declared from `util/mod.rs`). Lab, CLI and simulator tests go in the module of the shared test binary that is already declared for your bone.
3. **teapot-lua stays light.** It depends on `mlua`, `teapot-core`, serde, serde_json, thiserror and tracing only. No asupersync, no teapot-api, no teapot-store, no teapot-engine, and no async code: the engine implements the traits (`ops::OpRunner`, `access::ScriptStore`, `access::ScopeView`) and passes replies as `Box<dyn FnOnce(..) + Send>` callbacks (`handoff::ReplyFn`, `ops::JobDoneFn`, `ops::CompletionFn`). A bone that needs a new dependency in teapot-lua adds it to `crates/teapot-lua/Cargo.toml` only when its code uses it (an unused dependency warns), and says so in its report.
4. **Shared types in teapot-lua** (the files owned by bn-3pqx above) are read by every bone. Make only the smallest addition (a variant of a `#[non_exhaustive]` enum, a defaulted field) and name it in the report. `handoff.rs` is the contract between bn-2zkj (host), bn-1px3 and bn-1plx (flow objects) and bn-39op (the stage); `ops.rs` between bn-1qnr (scheduler) and the op bones (bn-33ca, bn-125r, bn-2ps4).
5. **The Lua API module** `lua/api/mod.rs::module(lua, role)` builds the `t` table. Each API bone installs its part in its own file and adds one call under its own slot in `module`; each adds its rows under its own slot in `lua/api/reference.rs::REFERENCE` (the reference is what `scripts check` and the `lua-api` guide topic read, so a function without a row is a bug). An API that is called from the wrong state raises `error::not_in_hook` or `error::outside_coroutine`; an API of a later milestone raises `error::not_available` (already installed for `t.check`, `t.lead`, `t.findings`, `t.sessions`).
6. **The engine's Lua host** is `engine/lua/mod.rs::Lua`, the one field `EngineCtx::lua`. M3 bones put their state in its fields and their steps in `Lua::start` and `Lua::stop`, each under its own slot; `engine.rs` already calls both and is not edited again for Lua (exceptions in the bone rows: the registry, the stage and the conn context).
7. Shared edit points have one marked comment slot per bone (`// bn-xxx: ...`). Put your lines directly under your own slot and nowhere else. Two bones' slots are separated by at least one untouched line where the list allows it. The full list is in "Shared edit points" below.
8. Snapshot files that list every command (root help, a noun's help, `guide` topics, `schema`) change with every new command. On a conflict in a `.snap` file, never merge by hand: take either side and regenerate with `INSTA_UPDATE=always cargo test -p teapot --test cli`.
9. **Config keys are kebab-case** like every other section (`[lua] hook-deadline-ms`, not `hook_deadline_ms` as some bones write it); unknown keys are rejected. bn-3pqx wrote all four `[lua]` keys; a bone changes a bound or a default there and says so.
10. **Migrations:** bn-272e (noise class on a flow, if stored) and bn-1gbx (`script_store` table) each need one. Whichever merges first takes schema version 4 and the other takes 5 after syncing. Slots in `store/schema.rs` `MIGRATIONS`.
11. M1 and M2 rules carry over: no wall clock in engine code (`SharedClock`), no wall-clock performance assertions (bn-26qc records numbers, it does not assert them), loopback only, no `unsafe`, no `unwrap` outside tests, stable Rust, asupersync and never tokio, and only `tui/render_backend/` names an `ftui_*` path.

## Lua thread rules (spike 3, binding)

From `spikes/s3/RESULTS.md` and `notes/m0-spikes.md`. Every Lua bone keeps all of these:

1. **Two states, two threads, never moved.** One `mlua::Lua` for hooks and one for checks and commands, each created on its own `std::thread` and used only there. mlua is built without `send` and without `async` (`lua54`, `vendored`, `serialize`). No `mlua::Lua`, `Function`, `Table` or `RegistryKey` crosses a thread; values cross as `handoff` and `ops` types (owned Rust data, `serde_json::Value`).
2. **The states share no globals.** `t.store` (bn-1gbx) is the only shared state, through `access::ScriptStore` in Rust. `scripts check` warns about module-level globals shared between hooks and commands (bn-26nu).
3. **Engine to Lua:** `std::sync::mpsc::SyncSender::try_send` on a bounded queue (`Limits::hook_queue`, `Limits::check_queue`, 1,024 each). A full queue is `HookOutcome::Busy` at once: the flow continues unedited and is tagged. Nothing on an async worker ever blocks on a Lua thread.
4. **Lua to engine:** the reply is a callback that calls asupersync `oneshot::Sender::send_blocking`, which needs no `Cx` and does not block. The engine side awaits the oneshot with the hook deadline (bn-2zkj, `engine/lua/call.rs`).
5. **Hook deadline:** default 100 ms, minimum 50 ms (`[lua] hook-deadline-ms`). The round trip was 11 to 33 µs at p95 in spike 3, but desktop scheduling gave tails of a few milliseconds, so the deadline is not set lower. On timeout the flow continues unedited, the flow and script are recorded, and the late reply is dropped by its `OpId`.
6. **Instruction hook every 1,000 instructions** (`limits::INSTRUCTION_STEP`), with a limit of 10 M per hook call (bn-2zqg) and 10 M per coroutine resume in the check state (bn-3tp9). A runaway script fails its call with `ErrorKind::InstructionLimit` and does not stop the thread. Memory: `Lua::set_memory_limit` (256 MiB default).
7. **Check I/O runs on asupersync**, not on the Lua thread: a yielding op (`t.http.send`, `t.cmd`, `t.flows.*`, `t.sleep` inside the scheduler) becomes an `ops::OpRequest`, the engine's `OpRunner` runs it with `RuntimeHandle::spawn_with_cx` in one region per job (bn-1qnr), and the completion callback queues it back to the check thread, which resumes the coroutine.
8. **The check thread needs an explicit stop message.** It holds a sender to its own queue (completions re-enter that way), so the queue never closes by itself; `Lua::stop` sends stop, cancels the job regions and joins the thread within 1 s.
9. **Late replies and completions are dropped by id** (`OpId`, `JobId`, `Generation`): a reply for a call that timed out, a completion for a cancelled job, or a result from a script generation that a reload replaced.
10. **Hooks raise, not return, errors** for `t.http.send` and `t.cmd` (`error::not_in_hook`), so `pcall` can catch them. `coroutine.isyieldable()` false in the check state gives `error::outside_coroutine` (a script's top level cannot wait).

## Module tree (new in M3)

```
crates/teapot-lua/src/                                        (new crate, workspace member)
  lib.rs error script limits handoff ops access registrations  bn-3pqx (shared types)
  api/       mod reference                                     bn-3pqx (slots)
             on (bn-2430) command (bn-6keo) cmd (bn-125r) http (bn-33ca) flows (bn-2ps4)
             store log scope (bn-1gbx) util/ (bn-4z0j)
  hook/      mod (bn-2zkj) limits (bn-2zqg)
  check/     mod (bn-1qnr) budget (bn-3tp9)
  flow/      mod read (bn-1px3) edit (bn-1plx)
  loader/    mod discover bundled                              bn-3vtc
  lint/      mod                                               bn-26nu
  templates                                                    bn-2wv9

crates/teapot-core/src/
  noise/     mod                                               bn-272e
  scope/     suggest                                           bn-1wd5

crates/teapot-store/src/
  config/    lua (bn-3pqx, written) noise (bn-272e)
  script_store                                                 bn-1gbx

crates/teapot-api/src/commands/
  scripts (bn-3j1u) scripts_check (bn-26nu) scripts_new (bn-2wv9) scripts_trust (bn-1s43)
  lua_eval (bn-hnd4) scope_suggest (bn-1wd5) script_commands (bn-6keo)

crates/teapot-engine/src/
  lua/       mod (bn-3pqx, written) call (bn-2zkj) runner (bn-1qnr) ops/ mod (bn-1qnr)
             ops/ http (bn-33ca) cmd (bn-125r) flows (bn-2ps4)
             stage (bn-39op, bn-s57n) change (bn-1plx) events (bn-2nel) loader (bn-3vtc)
             trust (bn-2o5i) follow (bn-1s43) health (bn-30oe) access (bn-1gbx)
             commands (bn-6keo)
  noise (bn-272e) scope_suggest (bn-1wd5)
  commands/  scripts scripts_check scripts_new scripts_trust lua_eval scope_suggest
             script_commands                                   (as in teapot-api)
crates/teapot-engine/tests/lab/
  lua_host lua_runner lua_edit lua_stage lua_headers lua_hooks lua_load lua_trust
  lua_health lua_store lua_flows lua_http lua_cmd lua_commands lua_faults lua_bench
  noise scope_suggest

crates/teapot/tests/cli/
  scripts scripts_check scripts_new scripts_trust lua_eval script_commands scope_suggest
  noise trust_suite m3_surface m3_exit

crates/teapot-tui/src/
  views/     scripts (bn-1904)  flows/noise (bn-2dne)
  shell/     scope_offer (bn-11e7)
crates/teapot-tui/tests/sim/
  scripts_view noise scope_offer
```

Why these splits:

- **teapot-lua knows nothing of the engine.** Spike 3 put the hook round trip at 11 to 33 µs; that budget has no room for a dependency on the async runtime inside the Lua thread, and a light crate builds and tests in seconds. The engine side of each part lives in `engine/lua/` with the same name (`hook/` and `call.rs`, `check/` and `runner.rs`, `loader/` and `loader.rs`).
- **One file per API part,** so that eleven API bones never edit one file. They meet in `api/mod.rs::module` and `api/reference.rs::REFERENCE`, one slot each.
- **`t.http.send`, `t.cmd` and `t.flows` are two files each:** the Lua side (`lua/api/*.rs`: arguments, yield, result as Lua values) and the engine side (`engine/lua/ops/*.rs`: run the op through the replay client, the registry or the store). bn-1qnr owns the dispatch in `ops/mod.rs`; each op bone adds one match arm under its slot.
- **Script commands** (bn-6keo) are dynamic, so they are not in `api::commands::ALL`. `api/commands/script_commands.rs` holds the types a client uses to list and call them; `engine/lua/commands.rs` the registry side.
- **Noise** has three parts: the classes (`core/noise/`, pure), the config (`store/config/noise.rs`), the capture-time classifier (`engine/noise.rs`). The TUI side is bn-2dne's.

## Bones and files

"Owns" is what the bone writes. "Reads" lists other bones' files it builds on. "Edit points" are the shared slots it fills (see the next section). "Deps" are dependencies it may add.

### Lua host (bn-n6he)

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-2zkj | Hook state: thread, bounded hand-off, deadline, late replies | `lua/hook/mod.rs`, `engine/lua/call.rs`, `lab-tests/lua_host.rs` | `lua/{handoff,limits,error,script}.rs`, spike 3 | `Lua` field, `start`, `stop` (bn-2zkj) | none (asupersync oneshot is in the engine) |
| bn-2zqg | Instruction and memory limits in the hook state | `lua/hook/limits.rs` | bn-2zkj | none (called from `hook/mod.rs` by one line, named in the report) | none |
| bn-1qnr | Check state: coroutine scheduler, yielding ops, explicit stop | `lua/check/mod.rs`, `engine/lua/runner.rs`, `engine/lua/ops/mod.rs`, `lab-tests/lua_runner.rs` | `lua/{ops,limits,error}.rs` | `Lua` field, `start`, `stop` (bn-1qnr); engine.rs registry slot (the runner needs the registry) | none |
| bn-3tp9 | Per-resume instruction limit in the check state | `lua/check/budget.rs` | bn-1qnr | none | none |
| bn-30oe | Script errors and health; disable after 20 failures | `engine/lua/health.rs`, `lab-tests/lua_health.rs`; the `scripts` block of `proxy status` in `api/commands/proxy.rs` and its handler (one field, named in the report) | bn-2zkj, bn-39op, `EngineEvent::ScriptDisabled` | `Lua` field (bn-30oe) | none |

### Lua API (bn-2hiy)

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-1px3 | Flow objects: read access, ordered headers, bodies | `lua/flow/{mod,read}.rs` | `lua/handoff.rs` (`FlowSnapshot`, `BodyState`), `core::model` | REFERENCE (bn-1px3) | none |
| bn-1plx | Flow edits become the engine's change types | `lua/flow/edit.rs`, `engine/lua/change.rs`, `lab-tests/lua_edit.rs` | bn-1px3, `handoff::FlowChange`, `engine/pipeline/stage.rs` (`RequestChange`, `ResponseChange`) | REFERENCE (bn-1plx) | none |
| bn-2430 | `t.on`: hook registration, filters compiled in Rust | `lua/api/on.rs` | bn-1px3, bn-2zkj, `core::filter`, `lua/registrations.rs` | `module` and REFERENCE (bn-2430) | none |
| bn-39op | Pipeline stage: request and response body hooks | `engine/lua/stage.rs` (body phase), `lab-tests/lua_stage.rs`; the wait seam in `engine/pipeline/{stage,driver}.rs` (see "Open seams") | bn-1plx, bn-2430, bn-3vtc, bn-1xl scope gate, bn-ppz allocator | `pipeline/installed.rs` stage line and field (bn-39op) | none |
| bn-s57n | Headers-phase hooks and the stream decision | the headers phase in `engine/lua/stage.rs` (after bn-39op), `lab-tests/lua_headers.rs` | bn-39op, `engine/relay/streaming.rs` | REFERENCE (bn-s57n) | none |
| bn-2nel | websocket_message, flow_error, tls_connect, start, stop | `engine/lua/events.rs`, `lab-tests/lua_hooks.rs`; one call line each in `engine/websocket*`, the flow-error path and `engine/connect*` (named in the report) | bn-39op, bn-2430 | REFERENCE, `Lua::stop` (bn-2nel) | none |
| bn-1gbx | `t.store`, `t.log`, `t.scope` | `lua/api/{store,log,scope}.rs`, `engine/lua/access.rs`, `store/script_store.rs`, one migration, `lab-tests/lua_store.rs` | `lua/access.rs` traits, bn-3vtc | `module`, REFERENCE, `Lua` field and `start` (bn-1gbx); MIGRATIONS (rule 10) | none |
| bn-2ps4 | `t.flows.list` and `t.flows.get` | `lua/api/flows.rs`, `engine/lua/ops/flows.rs`, `lab-tests/lua_flows.rs` | bn-1px3, bn-1qnr, `store::query` | `module`, REFERENCE, `ops/mod.rs` arm (bn-2ps4) | none |
| bn-6keo | `t.command`: Lua commands in the registry, CLI, socket | `lua/api/command.rs`, `engine/lua/commands.rs`, `api/commands/script_commands.rs`, `engine/commands/script_commands.rs`, `lab-tests/lua_commands.rs`, `cli-tests/script_commands.rs`; the dynamic-command lookup in `api/registry/` and the CLI's unknown-name path in `bin/` (named in the report) | bn-1qnr, bn-3vtc, `lua/registrations.rs` | `module`, REFERENCE, `Lua` field, engine.rs registry slot, ALL, OFFLINE/ENGINE, NOT_LOCKED, guide, snapshot tables (bn-6keo) | none |
| bn-125r | `t.cmd`: call any command from the check state | `lua/api/cmd.rs`, `engine/lua/ops/cmd.rs`, `lab-tests/lua_cmd.rs` | bn-1qnr, bn-6keo, `engine/policy_lock.rs`, the audit rows (client `script:<name>`) | `module`, REFERENCE, `ops/mod.rs` arm, engine.rs registry slot (bn-125r) | none |
| bn-33ca | `t.http.send` in the check state | `lua/api/http.rs`, `engine/lua/ops/http.rs`, `lab-tests/lua_http.rs` | bn-1qnr, bn-2gv replay client (origin `script`), bn-1xl, bn-ppz | `module`, REFERENCE, `ops/mod.rs` arm (bn-33ca) | none |
| bn-4z0j | Utilities: encoders, hashing, JWT, regex, JSON | `lua/api/util/**` | `core::codec_text` (bn-3g0) | `module`, REFERENCE (bn-4z0j); `crates/teapot-lua/Cargo.toml` (`regex`, `sha2`, both in the workspace; sha1, md5, hmac new, with deny and notices) | as listed |

### Scripts lifecycle (bn-174h)

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-3vtc | Discovery, load order, atomic load into both states | `lua/loader/**`, `engine/lua/loader.rs`, `crates/teapot-lua/bundled/` (new directory, `include_str!`), `lab-tests/lua_load.rs` | bn-1qnr, bn-2zkj, `core::dirs`, `lua/script.rs` | `Lua` field and `start` (bn-3vtc), engine.rs registry slot (bn-3vtc); sends `EngineEvent::ScriptsChanged` | none |
| bn-2o5i | Trust by digest for project scripts | `engine/lua/trust.rs`, `lab-tests/lua_trust.rs`; generalises `engine/approval.rs` (bn-1f9's, now merged) to kind + path + digest, keeping map-local rules working | bn-3vtc, `lua::Digest` | `Lua` field, `start`, `stop` (bn-2o5i) | sha2 (in the engine) |
| bn-3j1u | scripts list, reload and run | `api/commands/scripts.rs`, `engine/commands/scripts.rs`, `cli-tests/scripts.rs` | bn-3vtc, bn-30oe counters | ALL, OFFLINE/ENGINE, NOT_LOCKED (reload, run), LOCKED (`scripts run` of an outside file), guide, snapshot tables | none |
| bn-26nu | scripts check: syntax and API errors without running | `lua/lint/**`, `api/commands/scripts_check.rs`, `engine/commands/scripts_check.rs`, `cli-tests/scripts_check.rs` | `lua/api/reference.rs`, bn-3vtc | ALL, OFFLINE/ENGINE, guide, snapshot tables | none |
| bn-2wv9 | scripts new: commented templates | `lua/templates.rs`, `api/commands/scripts_new.rs`, `engine/commands/scripts_new.rs`, `cli-tests/scripts_new.rs` | bn-26nu (each template passes check), bn-3j1u | ALL, OFFLINE/ENGINE, NOT_LOCKED, guide, snapshot tables | none |
| bn-1s43 | scripts trust, --follow and the policy lock | `api/commands/scripts_trust.rs`, `engine/commands/scripts_trust.rs`, `engine/lua/follow.rs`, `cli-tests/scripts_trust.rs`; the "scripts: following" mark on the TUI pass line (`tui/shell/pass_line.rs`, one field, named in the report) | bn-2o5i, bn-26nu, bn-3j1u, `engine/policy_lock.rs` | `Lua` field (bn-1s43), ALL, OFFLINE/ENGINE, LOCKED (`--follow`; `scripts.trust` is already locked), NOT_LOCKED (untrust), guide, snapshot tables | none |
| bn-hnd4 | lua eval | `api/commands/lua_eval.rs`, `engine/commands/lua_eval.rs`, `cli-tests/lua_eval.rs` | bn-6keo, bn-1qnr (`JobKind::Eval`); `lua.eval` is already in LOCKED (`--allow-eval`) | ALL, OFFLINE/ENGINE, guide, snapshot tables | none |
| bn-1904 | TUI: Scripts view, script commands in the palette | `tui/views/scripts.rs`, `sim-tests/scripts_view.rs`; the `catalog()` change in `tui/overlays/command_line.rs` (bn-fh0's M3 seam) | bn-3j1u, bn-6keo, `EngineEvent::ScriptsChanged` | `View` variant in `tui/views/mod.rs`, context constant and actions in `tui/app/actions.rs`, field and init in `tui/app/mod.rs` (bn-1904) | none |

### Scope suggestion and noise (bn-fo2a)

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-272e | Noise classification at capture | `core/noise/**`, `store/config/noise.rs`, `engine/noise.rs`, `lab-tests/noise.rs`, `cli-tests/noise.rs`; the `noise:` filter term in `core/filter/*` and `store/filter_sql.rs`; the classifier call in the capture path; one migration if the class is stored | `core::filter`, `engine/capture/*` | SECTIONS, EngineCtx and start-up, ConnContext (bn-272e); MIGRATIONS (rule 10) | none (the default list is Rust data in core, not TOML: core has no toml dependency) |
| bn-2dne | TUI: noise hidden by default, one key toggles | `tui/views/flows/noise.rs`, `sim-tests/noise.rs`; one line where `views/flows/table.rs` builds its filter | bn-272e | actions, `App` field and init, `shell/mod.rs` status line (bn-2dne) | none |
| bn-1wd5 | scope suggest: the first site and the pass's hostnames | `core/scope/suggest.rs`, `engine/scope_suggest.rs`, `api/commands/scope_suggest.rs`, `engine/commands/scope_suggest.rs`, `lab-tests/scope_suggest.rs`, `cli-tests/scope_suggest.rs` | bn-272e (noise hosts are never suggested), bn-1dh scope, bn-3e1 pass | EngineCtx and start-up (bn-1wd5), ALL, OFFLINE/ENGINE, guide (`refused` topic), snapshot tables | none |
| bn-11e7 | TUI: offer the suggested scope, colour suggested hosts | `tui/shell/scope_offer.rs`, `sim-tests/scope_offer.rs`; the host colour in `views/flows/table.rs` (one line) | bn-1wd5, bn-2to scope dialog | actions, `App` field and init, `shell/mod.rs` (bn-11e7) | none |

### Suites and exit (bn-2n4p)

| Bone | Title | Owns | Reads |
|---|---|---|---|
| bn-a8jf | Lua host fault suite | `lab-tests/lua_faults.rs` | every Lua lab module |
| bn-21o9 | Script trust and policy suite | `cli-tests/trust_suite.rs` | bn-1s43, bn-hnd4, bn-2o5i, bn-3j1u |
| bn-26qc | Hook throughput benchmark against spike 3 | `lab-tests/lua_bench.rs` (`#[ignore]`d), numbers in `notes/m3-exit.md` | bn-39op, spike 3 |
| bn-61zf | CLI snapshots, schemas, guide topics for M3 | the M3 `.snap` files, `cli-tests/m3_surface.rs`, `api/commands/guide.rs` (orders the `scripts` topic's steps, adds `lua-api` from `REFERENCE`) | every command bone |
| bn-35lx | M3 exit | `cli-tests/m3_exit.rs` (the plan 8.1 script as a fixture), `notes/m3-exit.md` | everything |

Every open m3 task bone has a row (34). Not here: bn-3pqx (this layout) and the five goal bones (bn-n6he, bn-2hiy, bn-174h, bn-fo2a, bn-2n4p).

## Shared edit points

Each has one comment slot per bone, written by this layout. Add your lines under your slot.

| File | Point | Slots for |
|---|---|---|
| `lua/api/mod.rs` | `module()`: install one part of `t` | bn-2430, bn-6keo, bn-125r, bn-33ca, bn-2ps4, bn-1gbx, bn-4z0j |
| `lua/api/reference.rs` | `REFERENCE` rows | bn-1px3, bn-1plx, bn-s57n, bn-2430, bn-2nel, bn-6keo, bn-125r, bn-33ca, bn-2ps4, bn-1gbx, bn-4z0j |
| `engine/lua/mod.rs` | `Lua` fields, the initializer, `start` steps, `stop` steps | fields: bn-2zkj, bn-1qnr, bn-3vtc, bn-2o5i, bn-1s43, bn-30oe, bn-1gbx, bn-6keo; start: bn-2zkj, bn-1qnr, bn-1gbx, bn-3vtc, bn-2o5i; stop: bn-2nel, bn-2o5i, bn-1qnr, bn-2zkj |
| `engine/lua/ops/mod.rs` | one dispatch arm per op (bn-1qnr writes the dispatch) | bn-33ca, bn-125r, bn-2ps4 |
| `engine/engine.rs` | `EngineCtx` field and initializer; a start-up step before it | bn-1wd5, bn-272e (Lua is already `EngineCtx::lua`) |
| `engine/engine.rs` | after `engine_registry`: what needs the registry | bn-1qnr, bn-125r, bn-6keo, bn-3vtc |
| `engine/engine.rs` | `ConnContext` | bn-272e (the classifier) |
| `engine/pipeline/installed.rs` | stage field and the stages list (`StageSlot::Lua`) | bn-39op |
| `engine/capture/bus.rs` | `EngineEvent` | written: `ScriptsChanged { generation }` (bn-3vtc sends it), `ScriptDisabled { script, reason }` (bn-30oe, bn-2o5i send it) |
| `api/commands/mod.rs` | `ALL` | bn-3j1u, bn-26nu, bn-2wv9, bn-1s43, bn-hnd4, bn-1wd5, bn-6keo |
| `engine/commands/mod.rs` | `OFFLINE` and `ENGINE` | the same seven |
| `engine/policy_lock.rs` | `LOCKED` | bn-1s43 (`--follow`), bn-3j1u (`scripts run` outside the script directories); `scripts.trust` and `lua.eval` are there since M1 |
| `engine/policy_lock.rs` | `NOT_LOCKED` (`every_mutating_command_is_classified`) | bn-3j1u (reload, run), bn-2wv9, bn-1s43 (untrust), bn-6keo |
| `store/config/mod.rs` | `SECTIONS` | written: `lua` (bn-3pqx); slot: bn-272e (`noise`) |
| `store/schema.rs` | `MIGRATIONS` | bn-272e, bn-1gbx (rule 10) |
| `api/commands/guide.rs` | the `scripts` topic, one slot per command bone; the `refused` topic | scripts: bn-2wv9, bn-26nu, bn-1s43, bn-3j1u, bn-6keo, bn-hnd4; refused: bn-1wd5 |
| `cli-tests/snapshots.rs` | `STRUCTURAL_ONLY`, `NOT_RUN`, `EXAMPLE_EXITS`, `FIXTURES`, `SHOWS_CAPTURED`, `NO_CAPTURED`, `ESCAPE_TESTED_IN`, and the real-output `seen.case` block | the seven command bones |
| `tui/views/mod.rs` | `View` variant (`ALL`, `title`, `context`) | bn-1904 |
| `tui/app/actions.rs` | context constant; one line per UI action | bn-1904 (`SCRIPTS`), bn-2dne, bn-11e7 |
| `tui/app/mod.rs` | `App` field and its initializer | bn-1904, bn-2dne, bn-11e7 |
| `tui/shell/mod.rs` | status line and offer line in `draw_frame` | bn-2dne, bn-11e7 |
| `tui/overlays/command_line.rs` | `catalog()` (bn-fh0's M3 seam) | bn-1904 |
| `.snap` files listing every command | regenerate, never merge by hand (rule 8) | every command bone |

## Open seams

- **Lua in the pipeline waits (bn-39op).** Pipeline stages are synchronous (`pipeline/stage.rs`). The only stage that waits, intercept, returns `StageOutcome::Hold` and the driver turns it into `Action::Hold` / `Input::Decision`. A hook is a wait of at most the deadline, so bn-39op adds an equivalent outcome for a hook call (the driver awaits `engine/lua/call.rs` with the deadline and feeds the reply back as an input) in `pipeline/{stage,driver}.rs`. It is bn-39op's design call; it is described in `engine/lua/stage.rs`.
- **Dynamic commands (bn-6keo).** The registry and `ALL` are static, and `every_mutating_command_is_classified` checks `ALL` only. Script commands are never in `ALL`: bn-6keo adds a lookup in the engine registry for names it does not know, and classifies them by their declared level (level 2 needs `yes = true` from a client with no terminal; there is no level 3 script command). A collision with a built-in name fails the script's load.
- **TUI palette (bn-1904, not bn-6keo).** bn-6keo and bn-1904 both name the palette. bn-6keo exposes the list (`script_commands`); bn-1904 changes `catalog()` and draws it.

## Dependencies

Added by this layout:

| Crate | Added to | For |
|---|---|---|
| mlua 0.12.2 (`lua54`, `vendored`, `serialize`; `default-features = false`) | workspace table, teapot-lua | the two states |
| teapot-lua (path, new workspace entry) | teapot-engine | the host |

Resolved with mlua: mlua-sys 0.13.0, lua-src 551.0.2 (Lua 5.4.9, built from C with the `cc` crate already in the tree), bstr, erased-serde, serde-value, ordered-float, typeid, which. `luajit-src` is in `Cargo.lock` as an optional dependency of mlua-sys and is not built. All are MIT or MIT/Apache-2.0: `deny.toml` needs no entry; `about.hbs` prints the Lua 5.4.9 notice itself (section 3, `docs/licensing.md`).

Not added (the bone adds it when its code uses it, rule 3): `regex` and `sha2` in teapot-lua (bn-4z0j; bn-2o5i may use the engine's sha2 for `Digest`); sha1, md5, hmac (bn-4z0j, with the licence check). No `toml` in core (bn-272e's default list is Rust data).

## Merge order

Waves from the bones' declared dependencies (bn-3pqx is wave 0):

| Wave | Bones |
|---|---|
| 1 | bn-1px3, bn-1qnr, bn-272e, bn-2zkj, bn-4z0j |
| 2 | bn-1plx, bn-1wd5, bn-2430, bn-2dne, bn-2ps4, bn-2zqg, bn-33ca, bn-3tp9, bn-3vtc |
| 3 | bn-11e7, bn-1gbx, bn-26nu, bn-2o5i, bn-39op, bn-3j1u, bn-6keo |
| 4 | bn-125r, bn-1904, bn-1s43, bn-26qc, bn-2nel, bn-2wv9, bn-30oe, bn-hnd4, bn-s57n |
| 5 | bn-21o9, bn-61zf, bn-a8jf |
| 6 | bn-35lx |

Within a wave the bones touch disjoint files except at their slots. Sequential edits of one file (the second bone already depends on the first): `engine/lua/stage.rs` (bn-39op then bn-s57n); `lua/hook/mod.rs` (bn-2zkj then one line of bn-2zqg); `lua/check/mod.rs` (bn-1qnr then one line of bn-3tp9); `engine/lua/ops/mod.rs` (bn-1qnr, then one arm each of bn-33ca, bn-2ps4, bn-125r); `views/flows/table.rs` (bn-2dne and bn-11e7, one line each, different places); `store/schema.rs` (rule 10); `core/filter/*` and `store/filter_sql.rs` (bn-272e only in M3).
