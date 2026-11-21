# M4 layout: modules, owners and dependencies

Written for bn-1d7b on 2026-11-21. M4 has 56 open task bones (plus this one), two carried bugs (bn-2803 doing, bn-1nz3 done) and 13 bones carried over from M3 under bn-2m4k. Workers build them in separate maw workspaces. This note says which files each bone owns, so that workers add code inside files that already exist and almost never edit a module list, a `Cargo.toml` or `Cargo.lock`. It follows `notes/m3-layout.md`, `notes/m2-layout.md` and `notes/m1-layout.md`; their rules still apply unless this note changes them. The plan fixes and lead decisions this note relies on are now in `notes/plan.md` (from `notes/m4-plan-fixes.md` and the bn-1d7b lead decisions).

Every new file named below exists and holds only a `//!` module doc that says what goes there, the contract, and which bone fills it. The module lists that declare the files are written. Also written: the schema version 6 migration (`store/sql/v6_m4.sql`, with `store/tests/schema_m4.rs`), the `scraper` and `url` dependencies of teapot-core (deny and notices), the `StageSlot::Classify` slot with its order test, four fuzz target stubs, and a comment slot per bone at every shared edit point. Nothing else is implemented.

Path shorthand: `core/` is `crates/teapot-core/src/`, `store/` is `crates/teapot-store/src/`, `api/` is `crates/teapot-api/src/`, `engine/` is `crates/teapot-engine/src/`, `lua/` is `crates/teapot-lua/src/`, `tui/` is `crates/teapot-tui/src/`, `bin/` is `crates/teapot/src/`, `testbed/` is `crates/teapot-testbed/src/`, `fuzz/` is `crates/teapot-core/fuzz/`. `lab-tests/` is `crates/teapot-engine/tests/lab/`, `cli-tests/` is `crates/teapot/tests/cli/`, `sim-tests/` is `crates/teapot-tui/tests/sim/`. An `api/commands/x.rs` row also owns `engine/commands/x.rs` (same name, the handlers) unless it says otherwise.

## Rules for workers

1. Stay in the files your bone's row lists under "Owns". Read the files under "Reads"; do not change them, except to add what the row says you add.
2. Do not edit a `lib.rs`, `mod.rs`, `main.rs` module list or any `Cargo.toml` unless your row says so. Every module M4 needs is declared. A new private submodule goes under a module you own. Lab, CLI and simulator tests go in the module of the shared test binary that is already declared for your bone.
3. Shared edit points have one marked comment slot per bone (`// bn-xxx: ...`). Put your lines directly under your own slot and nowhere else. Two bones' slots are separated by at least one untouched line (another slot's comment line or a blank line): `git merge-file` of two bones filling adjacent slots merges clean (checked by bn-1d7b, see "Slot check"). The full list is in "Shared edit points".
4. **Jobs.** Every crawl, `authz compare`, `macros run` and `macros verify` is a job through `engine/jobs/` (bn-1woy): `Jobs::start`, `admit()` per request, `finish`. **Job ids come from the same counter as Lua jobs, `engine::lua::next_job_id`** (lead, from bn-2ci): one `JobId` space, so job-scoped stops (`StopController::stop_job`) never collide. The `jobs.id` column stores that id; at engine start-up bn-1woy raises the counter above `max(jobs.id)` and marks rows left `running` as `interrupted`.
5. **Sessions.** Every sender that can name a session goes through `SessionSend` (bn-wef0, `engine/sessions/mod.rs`): replay, `requests send`, the crawl, `authz compare`, macro steps, `t.http.send`. Consumers call it as bn-wef0 writes it; the retry rules (bn-k64x) wrap the same call later without changing its signature, so no consumer waits for bn-k64x. A session applies only to originated and job-listener traffic, never to relayed traffic.
6. **Credentials.** A credential value never goes into a macro file, a config file, a log line, an audit row, `params list` or `sitemap show` output unless `--values` is passed. Values live in `session_secrets` and the session jar; macros use `{{secret:<session>.<name>}}` and `{{session.cookie.<name>}}`. bn-pr9j checks it.
7. **Refusals cost nothing.** A refused job request spends no pass unit and no job request budget; it is counted in the job's refused total and listed in its result; a job ends at `[jobs] max-refused` (default 1,000). The browser's own traffic is refused before `admit()`.
8. **Unknown outcomes.** Never retried by `flows replay`, `requests send` or a macro step. A job may send a `GET` or `HEAD` once more as a new flow linked to the first (bn-k64x). Nothing else is ever retried.
9. **HTML is read through `core/html/` only** (bn-4914, over `scraper`; URLs joined with `url`). No other crate depends on scraper or html5ever. Lua's `t.html` is M5.
10. Snapshot files that list every command (root help, a noun's help, `guide` topics, `schema`) change with every new command. On a conflict in a `.snap` file, never merge by hand: take either side and regenerate with `INSTA_UPDATE=always cargo test -p teapot --test cli`.
11. **Config keys are kebab-case** and unknown keys are rejected. bn-1d7b wrote the five new section files with their keys documented; the owner writes the struct. A section is registered with one line in `SECTIONS`, under the owner's slot.
12. **Migrations:** schema version 6 (`store/sql/v6_m4.sql`) holds every M4 table and is written. A bone that needs a schema change beyond it adds `v7_*.sql` and the `MIGRATIONS` entry and says so in its report; whichever merges first takes 7. Schema objects are created only through migration files.
13. M1 to M3 rules carry over: no wall clock in engine code (`SharedClock`), no wall-clock performance assertions, loopback only, no `unsafe`, no `unwrap` outside tests, stable Rust, asupersync and never tokio, only `tui/render_backend/` names an `ftui_*` path, Chromium never gets `--no-sandbox`, and teapot-lua stays light (no asupersync, store, api or engine).

## Module tree (new in M4)

```
crates/teapot-core/src/
  shape/      mod                                              bn-2s3i
  cookie/     mod                                              bn-39r3
  session/    mod (bn-39r3) logged_out (bn-2pcb) csrf (bn-1143) login (bn-17hn)
  html/       mod                                              bn-4914
  discover/   mod                                              bn-1fvj
  crawl/      mod (bn-3n26) shell (bn-3572)
  challenge/  mod                                              bn-p1a5
  authz/      mod                                              bn-1tjd
  macros/     mod                                              bn-3k9g
  correlate/  mod                                              bn-2wyh
  mode                                                         bn-ouw4
crates/teapot-core/fuzz/fuzz_targets/
  html (bn-4914) shape (bn-2s3i) correlate (bn-2wyh) discover (bn-1fvj)

crates/teapot-store/src/
  jobs (bn-1woy) sessions (bn-39r3) sitemap (bn-2de1) authz (bn-yur1) macros/mod (bn-3k9g)
  config/     jobs (bn-1woy) sessions (bn-39r3; bn-4rt6 adds `default`)
              crawl (bn-3n26; bn-1gy3 adds `quiet-max`) challenge (bn-175c; bn-1jao adds `signatures`)
              authz (bn-yur1)
  sql/        v6_m4.sql                                        bn-1d7b (written)
crates/teapot-store/tests/
  schema_m4                                                    bn-1d7b (written)

crates/teapot-api/src/commands/              (types; engine/commands/ has the same names: handlers)
  jobs (bn-19mi) sitemap (bn-ybs6) params (bn-9y70)
  sessions (bn-4rt6) sessions_capture (bn-17hn) sessions_check (bn-2pcb)
  authz_compare (bn-yur1) authz_matrix (bn-10kq)
  macros (bn-2mm2) macros_record (bn-1752) macros_check (bn-211n) macros_run (bn-3v8u)
  macros_verify (bn-1ocx)
  crawl (bn-32p3; bn-11yf and bn-3572 add to the engine handler only)

crates/teapot-engine/src/
  jobs/       mod record region budget (bn-1woy) listener (bn-241n)
  sessions/   mod stage (bn-wef0) logged_out (bn-2pcb) sender login (bn-k64x)
              csrf (bn-1143) capture (bn-17hn)
  discovery/  mod                                              bn-2de1
  challenge/  mod (bn-175c) signatures (bn-1jao)
  authz/      mod                                              bn-yur1
  macros/     mod (list) record (bn-1752) run (bn-3v8u) verify (bn-1ocx)
  crawl/      mod (list) http/mod (bn-32p3) browser/mod (bn-11yf)
              browser/driver (bn-2x2x) browser/explore (bn-1gy3)
  modes/      mod (bn-ouw4) reverse (bn-arg6)
  upstream/   proxy                                            bn-24i0
  lua/ops/    sessions                                         bn-1vwh
crates/teapot-engine/tests/lab/
  jobs job_listener session_stage logged_out session_retry csrf discovery challenge
  authz_compare macros_run crawl_http crawl_driver crawl_explore crawl_browser
  modes_reverse upstream_proxy lua_sessions lua_challenge m4_outcomes m4_jobs

crates/teapot-lua/src/api/
  sessions (bn-1vwh) challenge (bn-1jao)

crates/teapot/tests/cli/
  jobs sitemap params sessions sessions_capture sessions_check session_flag
  authz_compare authz_matrix macros macros_record macros_check macros_run macros_verify
  replay_macro crawl crawl_browser crawl_mode proxy_mode reverse upstream
  m4_outcomes leakage_m4 m4_surface m4_exit

crates/teapot-tui/src/
  render_backend/  tree (bn-1ygk) grid (bn-1tuw)
  views/           sitemap/mod (bn-1ygk) sessions/mod (bn-1upj)
crates/teapot-tui/tests/sim/
  sitemap_view grid sessions_view header_session m4_path

crates/teapot-testbed/src/endpoints/app/
  mod router state (bn-11nm) auth (bn-3gfk) spa (bn-1lww) planted (bn-3qy7)
```

Why these splits:

- **Pure parts in core, I/O in the engine, rows in the store,** as in M1 to M3: `core/session/` decides (rules, tokens, login shape), `engine/sessions/` sends and learns, `store/sessions.rs` keeps rows. Each core part is fuzzable alone.
- **One command file per bone.** `authz compare` and `authz matrix` are two files, macros five, sessions three, so command bones never share a types file. Their nouns meet only in `ALL`, `OFFLINE`/`ENGINE`, the policy lock and the guide, one slot each.
- **`crawl` is one command with three engine owners.** bn-32p3 owns `api/commands/crawl.rs` with every argument (`--mode`, `--headed`, `--forms`), so the schema is written once; bn-11yf adds the browser match arm and bn-3572 the guess in `engine/commands/crawl.rs` (sequential edits, below).
- **`engine/sessions/` has six files** because five bones build it; `SessionSend` (bn-wef0) is the only thing the rest of the engine names.
- **`proxy.mode` is a key of the existing `[proxy]` section** (bn-ouw4 adds it in `store/config/proxy.rs`); there is no `config/mode.rs`. The bone text names one; it is not needed.
- **No `sitemap rebuild` command.** The follower's watermark (`sitemap_state.last_flow`) at 0 rebuilds; bn-2de1 may add `--rebuild` to a command it owns if it wants one.

## Bones and files

"Owns" is what the bone writes. "Reads" lists other bones' files it builds on. "Edit points" are the shared slots it fills (see the next section). "Deps" are dependencies it may add.

### Jobs (bn-3da1)

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-1woy | Jobs: records, regions, budgets, the jobs table | `engine/jobs/{mod,record,region,budget}.rs`, `store/jobs.rs`, `store/config/jobs.rs`, `lab-tests/jobs.rs` | `engine/stop.rs` (`WorkKind::Job`, `stop_job`), `engine/allocator/` (`Draw::in_job`), `engine/lua/mod.rs::next_job_id` (**the one id counter**), `v6_m4.sql` `jobs` | SECTIONS, EngineCtx field, initializer, start-up (interrupt rows, raise the counter), teardown, status (`pending.active_jobs`) (bn-1woy) | none |
| bn-19mi | jobs list and jobs stop | `api/commands/jobs.rs`, `engine/commands/jobs.rs`, `cli-tests/jobs.rs` | bn-1woy; ids are `lua::next_job_id` ids, so `jobs stop` also reaches a Lua job by the same id space | ALL, OFFLINE/ENGINE, NOT_LOCKED, guide, snapshot tables (bn-19mi) | none |
| bn-241n | Per-job proxy listener | `engine/jobs/listener.rs`, `lab-tests/job_listener.rs` | bn-1woy, `engine/browser/` (own-traffic table, listener pattern), `engine/listener*`, `loop_guard::OwnListeners`, `ListenerRole::Job` | none (the listener is opened by the job that needs it) | none |

### Discovery (bn-5s4k)

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-2s3i | Endpoint shapes and parameter locations | `core/shape/mod.rs`, `fuzz/fuzz_targets/shape.rs` | `core::model`, `core::codec` | none | none |
| bn-2de1 | Site map and parameter inventory, behind the writer | `store/sitemap.rs`, `engine/discovery/mod.rs`, `lab-tests/discovery.rs` | bn-2s3i, `v6_m4.sql` (`sitemap_*`, `params`), the text indexer's follower pattern | EngineCtx field, initializer, start-up, teardown, status (bn-2de1) | none |
| bn-ybs6 | sitemap show | `api/commands/sitemap.rs`, `engine/commands/sitemap.rs`, `cli-tests/sitemap.rs` | bn-2de1 | ALL, OFFLINE/ENGINE, guide (`discovery`), snapshot tables | none |
| bn-9y70 | params list | `api/commands/params.rs`, `engine/commands/params.rs`, `cli-tests/params.rs` | bn-2de1; masking (rule 6) | ALL, OFFLINE/ENGINE, guide (`discovery`), snapshot tables | none |

### Sessions (bn-3hwd)

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-39r3 | Session model, cookie jar, storage | `core/cookie/mod.rs`, `core/session/mod.rs`, `store/sessions.rs`, `store/config/sessions.rs` | `v6_m4.sql` (`sessions`, `session_secrets`), `core::time` | SECTIONS (bn-39r3) | none |
| bn-wef0 | Session stage and `SessionSend` | `engine/sessions/{mod,stage}.rs`, `lab-tests/session_stage.rs`; one call each in the replay client and `requests send` (named in the report) | bn-39r3, `pipeline/stage.rs` (`StageSlot::Session`), `engine/replay/` | `Installed` field, stages line, engine.rs `Installed` initializer, EngineCtx field, initializer, start-up (bn-wef0) | none |
| bn-4rt6 | sessions create, list, show, use, remove | `api/commands/sessions.rs`, `engine/commands/sessions.rs`, `cli-tests/sessions.rs`; the `default` key in `store/config/sessions.rs` | bn-39r3 | ALL, OFFLINE/ENGINE, NOT_LOCKED, guide (`sessions`), snapshot tables | none |
| bn-17hn | sessions capture | `core/session/login.rs`, `engine/sessions/capture.rs`, `api/commands/sessions_capture.rs`, `engine/commands/sessions_capture.rs`, `cli-tests/sessions_capture.rs` | bn-39r3, bn-3k9g, the event bus; may need bn-4914 (form fields) | EngineCtx field, initializer, ALL, OFFLINE/ENGINE, NOT_LOCKED, guide, snapshot tables | none |
| bn-2pcb | Logged-out detection and sessions check | `core/session/logged_out.rs`, `engine/sessions/logged_out.rs`, `api/commands/sessions_check.rs`, `engine/commands/sessions_check.rs`, `lab-tests/logged_out.rs`, `cli-tests/sessions_check.rs` | bn-wef0, `core::diff`, `core::filter`, `core::challenge` (bn-p1a5) | ALL, ENGINE, NOT_LOCKED, guide, snapshot tables | none |
| bn-k64x | Retry rules | `engine/sessions/{sender,login}.rs`, `lab-tests/session_retry.rs` | bn-wef0, bn-2pcb, bn-3v8u (the login runs as a macro) | none (wraps `SessionSend` inside `engine/sessions/`) | none |
| bn-1143 | CSRF tokens per session | `core/session/csrf.rs`, `engine/sessions/csrf.rs`, `lab-tests/csrf.rs` | bn-wef0, bn-4914 (hidden inputs; the bone does not list it) | none (called from the session stage by one line, named in the report) | none |
| bn-2ife | `--session` on every sending command | the `session` argument in the sending commands' types (`flows replay`, `requests send`, `crawl start`, `authz compare`, `macros run`), `cli-tests/session_flag.rs` | bn-4rt6, bn-wef0 | the registry middleware slot in `engine/commands/mod.rs` (if done there), guide (`sessions`) | none |
| bn-1vwh | Lua: t.sessions | `lua/api/sessions.rs`, `engine/lua/ops/sessions.rs`, `lab-tests/lua_sessions.rs`; drops `"sessions"` from `lua/api/mod.rs::NOT_YET`; a read trait in `lua/access.rs` (named in the report) | bn-wef0, bn-1qnr, bn-33ca (`session =` on `t.http.send`) | `module`, REFERENCE, `Lua` field, `ops/mod.rs` arm (bn-1vwh) | none |

### Authorization (bn-1bp7)

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-1tjd | Response classes for authorization | `core/authz/mod.rs` | `core::diff`, bn-2pcb, bn-p1a5 | none | none |
| bn-yur1 | authz compare | `engine/authz/mod.rs`, `store/authz.rs`, `store/config/authz.rs`, `api/commands/authz_compare.rs`, `engine/commands/authz_compare.rs`, `lab-tests/authz_compare.rs`, `cli-tests/authz_compare.rs` | bn-1tjd, bn-1woy, bn-2s3i, bn-wef0 (`SessionSend`) | SECTIONS, ALL, ENGINE, NOT_LOCKED, guide (`authz`), snapshot tables | none |
| bn-10kq | authz matrix | `api/commands/authz_matrix.rs`, `engine/commands/authz_matrix.rs`, `cli-tests/authz_matrix.rs` | bn-yur1, bn-2de1 | ALL, OFFLINE/ENGINE, guide (`authz`), snapshot tables | none |

### Macros (bn-17yp)

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-3k9g | Macro model | `core/macros/mod.rs`, `store/macros/mod.rs` | `core::model`; `toml` stays out of core (the store parses, core validates) | none | none |
| bn-2wyh | Correlation | `core/correlate/mod.rs`, `fuzz/fuzz_targets/correlate.rs` | bn-3k9g, bn-4914 | none | none |
| bn-1752 | macros record, stop, create --from | `engine/macros/record.rs`, `api/commands/macros_record.rs`, `engine/commands/macros_record.rs`, `cli-tests/macros_record.rs` | bn-2wyh, bn-272e (noise classes) | EngineCtx field, initializer, status, ALL, OFFLINE/ENGINE, NOT_LOCKED, guide (`macros`), snapshot tables | none |
| bn-2mm2 | macros list, show, remove | `api/commands/macros.rs`, `engine/commands/macros.rs`, `cli-tests/macros.rs` | bn-3k9g | ALL, OFFLINE/ENGINE, NOT_LOCKED (remove), guide, snapshot tables | none |
| bn-211n | macros check | `api/commands/macros_check.rs`, `engine/commands/macros_check.rs`, `cli-tests/macros_check.rs` | bn-2wyh | ALL, OFFLINE/ENGINE, guide, snapshot tables | none |
| bn-3v8u | Macro runner and macros run | `engine/macros/run.rs`, `api/commands/macros_run.rs`, `engine/commands/macros_run.rs`, `lab-tests/macros_run.rs`, `cli-tests/macros_run.rs` | bn-1woy, bn-3k9g, bn-wef0, bn-6keo (`compute` through a Lua command) | engine.rs after-registry slot (the runner gets the registry), ALL, ENGINE, NOT_LOCKED, guide, snapshot tables | none |
| bn-1ocx | macros verify | `engine/macros/verify.rs`, `api/commands/macros_verify.rs`, `engine/commands/macros_verify.rs`, `cli-tests/macros_verify.rs` | bn-3v8u | ALL, ENGINE, NOT_LOCKED, guide, snapshot tables | none |
| bn-wyh7 | flows replay --macro NAME --step N | the `--macro`/`--step` arguments in `api/commands/flows.rs` replay args and the replay handler (named in the report), `cli-tests/replay_macro.rs` | bn-3v8u | guide (`macros`), snapshot tables (NOT_RUN, EXAMPLE_EXITS) | none |

### Challenges (bn-2nfd)

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-p1a5 | Challenge classifier | `core/challenge/mod.rs` | interloper's markers (data), `core::model` | none | none (regex is in the workspace; the bone adds it to core if needed and says so) |
| bn-175c | Tag challenged flows, one blocked class | `engine/challenge/mod.rs`, `store/config/challenge.rs`, `lab-tests/challenge.rs` | bn-p1a5, `pipeline/stage.rs` (`StageSlot::Classify`, written), the replay verdicts, bn-1woy (per-host blocked count) | SECTIONS, `Installed` field and line, EngineCtx field, initializer, start-up (bn-175c) | none |
| bn-1jao | Challenge signatures from config and Lua | `engine/challenge/signatures.rs`, `lua/api/challenge.rs`, `lab-tests/lua_challenge.rs`; the `signatures` key in `store/config/challenge.rs`; a registration kind in `lua/registrations.rs` (named in the report) | bn-175c (the bone does not list it), bn-2430, bn-3vtc | `module`, REFERENCE, `Lua` field, engine.rs after-registry slot (bn-1jao) | none |

### Crawl (bn-5h6a: HTTP; bn-2ek2: browser)

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-4914 | Link and form extraction from HTML | `core/html/mod.rs`, `fuzz/fuzz_targets/html.rs` | scraper, url (added by bn-1d7b) | none | html5ever 0.40.1, named directly in teapot-core only (the copy scraper uses; no new package), to wrap scraper's tree sink with the caps |
| bn-1fvj | URL discovery in scripts, JSON, source maps, robots, sitemap.xml | `core/discover/mod.rs`, `fuzz/fuzz_targets/discover.rs` | url | none | none |
| bn-3n26 | Crawl frontier | `core/crawl/mod.rs`, `store/config/crawl.rs` | bn-2s3i, bn-4914 | SECTIONS (bn-3n26) | none |
| bn-32p3 | crawl start, status, stop in HTTP mode | `engine/crawl/http/mod.rs`, `api/commands/crawl.rs` (all arguments, both modes), `engine/commands/crawl.rs`, `lab-tests/crawl_http.rs`, `cli-tests/crawl.rs` | bn-1woy, bn-3n26, bn-1fvj, bn-4914, bn-wef0, bn-2pcb, bn-175c | ALL, OFFLINE/ENGINE, NOT_LOCKED, guide (`crawl`), snapshot tables | none |
| bn-2x2x | CDP driver for crawling | `engine/crawl/browser/driver.rs` (and a checked-in `.js` beside it), `lab-tests/crawl_driver.rs` | `engine/browser/cdp.rs` (M1) | none | none |
| bn-1gy3 | Page states and one-deep exploration | `engine/crawl/browser/explore.rs`, `lab-tests/crawl_explore.rs`; the `quiet-max` key in `store/config/crawl.rs` | bn-2x2x, bn-3n26 | none | none |
| bn-11yf | crawl start --mode browser on the job listener | `engine/crawl/browser/mod.rs`, `lab-tests/crawl_browser.rs`, `cli-tests/crawl_browser.rs`; the browser arm in `engine/commands/crawl.rs` | bn-241n, bn-1gy3, bn-2x2x, bn-wef0 (cookies by CDP `Network.setCookie`), bn-175c, bn-3n26, bn-1nz3; **needs bn-32p3** (the command), which it does not list | guide (`crawl`) | none |
| bn-3572 | Crawl mode guess | `core/crawl/shell.rs`, `cli-tests/crawl_mode.rs`; the guess in `engine/commands/crawl.rs` | bn-32p3, bn-11yf, bn-4914 | guide (`crawl`) | none |

### Modes (bn-3otc)

| Bone | Title | Owns | Reads | Edit points | Deps |
|---|---|---|---|---|---|
| bn-ouw4 | Listener modes: --mode and proxy.mode | `core/mode.rs`, `engine/modes/mod.rs`, `cli-tests/proxy_mode.rs`; the `mode` key in `store/config/proxy.rs`; `--mode` in `api/commands/proxy.rs` start args; the mode in `proxy status` and `doctor` (one field each, named in the report) | `engine/listener*`, `engine/connect*` | EngineCtx field, initializer, start-up, LOCKED (if a mode change widens reach), guide (capture topic), snapshot tables (NOT_RUN, EXAMPLE_EXITS) (bn-ouw4) | none |
| bn-arg6 | Reverse mode | `engine/modes/reverse.rs`, `lab-tests/modes_reverse.rs`, `cli-tests/reverse.rs`; the peek branch in the main listener's accept path (named in the report) | bn-ouw4, `engine/setup_page.rs`, the gate | ConnContext (bn-arg6), guide (capture topic) | none |
| bn-24i0 | Upstream proxy mode through the pass gate | `engine/upstream/proxy.rs`, `lab-tests/upstream_proxy.rs`, `cli-tests/upstream.rs`; the pool key in `engine/upstream/pool.rs` (one field, named in the report) | bn-ouw4, `engine/upstream/{dial,connector}.rs`, the gate | RelayParts (bn-24i0), guide (capture topic) | none |

### Testbed part 2 (bn-jkw7)

| Bone | Title | Owns | Reads | Edit points |
|---|---|---|---|---|
| bn-11nm | Groundwork: path parameters, cookies, per-run state, counters, reset | `testbed/endpoints/app/{mod,router,state}.rs`; the `/app/` hook in `testbed/routes.rs::dispatch` (slot written) | `testbed/server*` | `routes.rs` dispatch (bn-11nm) |
| bn-3gfk | Login, logout, authenticated area, rotating CSRF | `testbed/endpoints/app/auth.rs` | bn-11nm | the route table in `app/router.rs` (one block, named in the report) |
| bn-1lww | Single-page section reachable only by a browser crawl | `testbed/endpoints/app/spa.rs` | bn-11nm, bn-3gfk | `app/router.rs` (one block) |
| bn-3qy7 | IDOR, checkout with rotating token, act-then-drop, challenge page | `testbed/endpoints/app/planted.rs` | bn-11nm, bn-3gfk | `app/router.rs` (one block) |

### TUI (bn-27dm)

| Bone | Title | Owns | Reads | Edit points |
|---|---|---|---|---|
| bn-1ygk | Tree adapter and Sitemap view | `tui/render_backend/tree.rs`, `tui/views/sitemap/mod.rs`, `sim-tests/sitemap_view.rs` | bn-ybs6, bn-2de1 | `View`, `ALL`, `title`, `context`, context constant, actions, `App` field, init, tick, view match (bn-1ygk) |
| bn-1tuw | Grid adapter | `tui/render_backend/grid.rs`, `sim-tests/grid.rs` | `render_backend/list.rs` (virtualized slice pattern) | none |
| bn-1upj | Sessions view: sessions, matrix, macros | `tui/views/sessions/mod.rs`, `sim-tests/sessions_view.rs` | bn-1tuw, bn-4rt6, bn-10kq, bn-2mm2 | as bn-1ygk (bn-1upj) |
| bn-31vi | Session in the header and request editor; running crawl count | `sim-tests/header_session.rs`; the session in the header (`tui/shell/`), the session selector in the request editor overlay (named in the report) | bn-19mi, bn-2ife | `App` field, init, tick, actions (bn-31vi) |
| bn-1eo8 | Simulator and snapshot tests for the M4 views | `sim-tests/m4_path.rs` and its snapshots | the three TUI bones | none |

### Suites and exit (bn-a0s3)

| Bone | Title | Owns | Reads |
|---|---|---|---|
| bn-3e49 | Uncertain outcome and session retry suite | `lab-tests/m4_outcomes.rs`, `cli-tests/m4_outcomes.rs` | bn-k64x, bn-1143, bn-32p3, bn-1ocx, bn-3qy7 |
| bn-1u4m | Job listener and crawl containment suite | `lab-tests/m4_jobs.rs` | bn-241n, bn-32p3, bn-11yf, bn-175c, bn-1lww |
| bn-pr9j | Credential leakage suite | `cli-tests/leakage_m4.rs` | rule 6; bn-1752, bn-17hn, bn-9y70, bn-ybs6, bn-yur1 |
| bn-slr6 | CLI snapshots, schemas, guide topics for M4 | the M4 `.snap` files, `cli-tests/m4_surface.rs`, `api/commands/guide.rs` (orders the five M4 topics' steps; the placeholder step of each topic goes) | every command bone |
| bn-2bre | M4 exit | `cli-tests/m4_exit.rs`, `notes/m4-exit.md` | everything; bn-2803 fixed or a recorded unenforced run |

### Carried bugs

| Bone | State | Owns or touches |
|---|---|---|
| bn-2803 | doing | playpen with a loopback pass: `engine/enforce*`, `bin/` start path, `notes/m2-exit.md`; blocks bn-2bre |
| bn-1nz3 | done | browser sandbox check under playpen (`engine/browser/`); bn-11yf reads it |

### Carried over from M3 (bn-2m4k): short rows, no stubs

These bones touch existing files only. bn-1d7b added slots next to the code they touch and changed nothing else there.

| Bone | Touches |
|---|---|
| bn-20av | text tables print a header row: `bin/format/text.rs`, every command's text output snapshots |
| bn-3pxd | `config keys`: `store/config/mod.rs` (the `SECTIONS` metadata), a new command file of its own in `api/commands/` and `engine/commands/` |
| bn-2eis | health disable reaches queued hook calls: `engine/lua/health.rs`, `lua/hook/` |
| bn-17me | a refused script send leaves a record: `engine/lua/ops/http.rs`, the capture path |
| bn-2476 | Lua stage host and method filters without a snapshot: `engine/lua/stage.rs`, `lua/registrations.rs` |
| bn-2mrh | locked `lua eval --allow-eval` in its own state: `engine/commands/lua_eval.rs`, `engine/lua/` |
| bn-2nfo | TUI: a key typed while the TUI starts is lost: `tui/app/`, `tui/render_backend/event.rs` |
| bn-2k43 | `Lua::stop` blocks async teardown: the `lua_ctx.lua.stop()` line of `engine/engine.rs` teardown and `engine/lua/mod.rs` (the M4 teardown slots sit inside the serve future, away from that line) |
| bn-1y28 | the writer refuses records that change a final flow: `store/writer*` |
| bn-2w4y | TUI hidden count: `tui/views/flows/noise.rs`, `tui/shell/` status line |
| bn-2m82 | done (toasts keep their reason) |
| bn-2e30 | TUI dialogs and trust box: `tui/overlays/`, `tui/views/scripts.rs` |
| bn-dqg3 | done (owner quits when its engine was stopped elsewhere) |

Every open M4 task bone has a row (56), plus bn-2803 and bn-1nz3. Not here: bn-1d7b (this layout) and the goal bones.

## Shared edit points

Each has one comment slot per bone, written by this layout. Add your lines under your slot.

| File | Point | Slots for |
|---|---|---|
| `store/config/mod.rs` | `SECTIONS` | bn-1woy (`jobs`), bn-39r3 (`sessions`), bn-3n26 (`crawl`), bn-175c (`challenge`), bn-yur1 (`authz`); `proxy.mode` is a key of `proxy` (bn-ouw4) |
| `store/schema.rs` | `MIGRATIONS` | version 6 written; rule 12 for more |
| `api/commands/mod.rs` | `ALL` | bn-19mi, bn-ybs6, bn-9y70, bn-4rt6, bn-17hn, bn-2pcb, bn-yur1, bn-10kq, bn-2mm2, bn-1752, bn-211n, bn-3v8u, bn-1ocx, bn-32p3 |
| `engine/commands/mod.rs` | `OFFLINE`, `ENGINE` | the same fourteen (OFFLINE notes which need an engine); registry middleware: bn-2ife |
| `engine/policy_lock.rs` | `NOT_LOCKED` | bn-19mi, bn-4rt6, bn-17hn, bn-2pcb, bn-yur1, bn-1752, bn-2mm2, bn-3v8u, bn-1ocx, bn-32p3 |
| `engine/policy_lock.rs` | `LOCKED` | bn-ouw4 |
| `engine/pipeline/stage.rs` | `StageSlot::Classify` | written (response rank first, request rank last), with `classify_runs_first_on_responses_and_last_on_requests` in `pipeline/tests.rs` |
| `engine/pipeline/installed.rs` | `Installed` field and the stages list | bn-wef0 (`Session`), bn-175c (`Classify`) |
| `engine/engine.rs` | `EngineCtx` fields and initializer | bn-1woy, bn-wef0, bn-17hn, bn-2de1, bn-175c, bn-1752, bn-ouw4 |
| `engine/engine.rs` | start-up steps before `EngineCtx` | bn-1woy, bn-wef0, bn-2de1, bn-175c, bn-ouw4 |
| `engine/engine.rs` | `Installed` initializer | bn-wef0, bn-175c |
| `engine/engine.rs` | after the registry | bn-3v8u, bn-1jao |
| `engine/engine.rs` | `RelayParts` | bn-24i0 |
| `engine/engine.rs` | `ConnContext` | bn-arg6 |
| `engine/engine.rs` | teardown, inside the serve future after `answer_paused` | bn-1woy, bn-2de1 |
| `engine/engine.rs` | health snapshot (`status`) | bn-1woy (`pending.active_jobs`), bn-2de1, bn-1752 |
| `engine/lua/mod.rs` | `Lua` fields | bn-1vwh, bn-1jao |
| `engine/lua/ops/mod.rs` | dispatch arm | bn-1vwh |
| `lua/api/mod.rs` | `module()` | bn-1vwh, bn-1jao |
| `lua/api/reference.rs` | `REFERENCE` | bn-1vwh, bn-1jao |
| `api/commands/guide.rs` | capture topic | bn-ouw4, bn-arg6, bn-24i0 |
| `api/commands/guide.rs` | topics `sessions`, `authz`, `macros`, `crawl`, `discovery` (new, one placeholder step each) | sessions: bn-17hn, bn-4rt6, bn-2pcb, bn-2ife; authz: bn-yur1, bn-10kq; macros: bn-1752, bn-211n, bn-2mm2, bn-3v8u, bn-1ocx, bn-wyh7; crawl: bn-32p3, bn-11yf, bn-3572, bn-19mi; discovery: bn-ybs6, bn-9y70 |
| `cli-tests/snapshots.rs` | `STRUCTURAL_ONLY`, `NOT_RUN`, `EXAMPLE_EXITS`, `FIXTURES`, `SHOWS_CAPTURED`, `NO_CAPTURED`, `ESCAPE_TESTED_IN`, the `seen.case` block | the fourteen command bones; NOT_RUN and EXAMPLE_EXITS also bn-wyh7, bn-ouw4 |
| `tui/views/mod.rs` | `View`, `ALL` (now one line per tab), `title`, `context` | bn-1ygk, bn-1upj |
| `tui/app/actions.rs` | context constants; actions | constants: bn-1ygk, bn-1upj; actions: bn-1ygk, bn-1upj, bn-31vi |
| `tui/app/mod.rs` | `App` fields, init, tick, view match | fields, init, tick: bn-1ygk, bn-1upj, bn-31vi; view match: bn-1ygk, bn-1upj |
| `testbed/routes.rs` | `dispatch` | bn-11nm |
| `fuzz/Cargo.toml`, `justfile` `fuzz-smoke` | targets | written for html, shape, correlate, discover |
| `.snap` files listing every command | regenerate, never merge by hand (rule 10) | every command bone |

### Slot check

Two bones filling adjacent slots must merge clean. bn-1d7b checked it with `git merge-file` on two files: `engine/commands/mod.rs` (`ENGINE`: bn-19mi and bn-ybs6, adjacent comment lines) and `engine/engine.rs` (`EngineCtx` fields: bn-1woy and bn-wef0, separated by a blank line). Both merged with no conflict.

## Open seams

- **Challenge body prefix (bn-175c).** The classify stage reads at most the first 16 KiB of the decoded body, but a stage that returns `wants_response_body() == true` makes every response buffered. bn-175c either adds a bounded "prefix" phase to the pipeline (the first 16 KiB, then streaming continues) or classifies on the capture side and tags afterwards. Either is its design call, described in `engine/challenge/mod.rs`; Lua hooks seeing the tag needs the first.
- **`SessionSend` signature (bn-wef0, bn-k64x).** bn-wef0 writes it; bn-k64x wraps it inside `engine/sessions/` and must not change it. A consumer that merges before bn-k64x gets no retry, which is correct until then.
- **The crawl command's engine handler** is edited by three bones in turn (below).
- **Session values in Lua (bn-1vwh)** need a read trait in `lua/access.rs`: the smallest addition, named in the report (M3 rule 4).
- **Job listener vs browser listener (bn-241n).** Both share the own-traffic table; on a job listener a table host is refused even when the pass lists it.
- **`flows.job`** is a nullable column added by version 6; the capture path sets it for job flows (bn-241n for listener traffic, `SessionSend` callers for sends: each names the one line in its report).

## Dependencies

Added by this layout:

| Crate | Added to | For |
|---|---|---|
| scraper 0.29.0 (`default-features = false`, `deterministic`) | workspace table, teapot-core | HTML parsing over html5ever (bn-4914) |
| url 2.5.9 | workspace table, teapot-core | WHATWG URL joining (bn-4914, bn-1fvj, bn-3n26) |
| html5ever 0.40.1 (added by bn-4914) | workspace table, teapot-core only | the tree sink core/html wraps for its depth, node and error caps; the same copy scraper uses, so no new package |

Resolved with them (25 new packages; idna and the icu crates were already in the tree): html5ever 0.40.1, markup5ever, web_atoms, tendril, string_cache (and codegen), cssparser 0.38, cssparser-macros, selectors 0.41, servo_arc, ego-tree, dtoa, dtoa-short, precomputed-hash, new_debug_unreachable, phf 0.14 (codegen, generator, macros, shared), siphasher, form_urlencoded, percent-encoding. cssparser, cssparser-macros, dtoa-short and selectors are MPL-2.0: `deny.toml` lists each as a per-crate exception, `about.toml` accepts MPL-2.0, and `docs/licensing.md` says why (section "HTML parsing (M4)"). `just deny` passes; THIRD-PARTY-NOTICES is regenerated.

**Declared unused-dependency warnings** until bn-4914 and bn-1fvj use them: `unused dependency 'scraper'` and `unused dependency 'url'` in `crates/teapot-core/Cargo.toml`. They are warnings of the `unused_dependencies` lint and do not fail `just check`.

Not added: `regex` in core (bn-p1a5 adds it when used), `publicsuffix` (not needed in M4: scope is by host match), `toml` in core (bn-3k9g parses in the store).

## Merge order

Waves from the bones' declared dependencies (bn-1d7b is wave 0, M3 bones are merged):

| Wave | Bones |
|---|---|
| 1 | bn-11nm, bn-1fvj, bn-1tuw, bn-1woy, bn-2s3i, bn-2x2x, bn-39r3, bn-3k9g, bn-4914, bn-ouw4, bn-p1a5 |
| 2 | bn-175c, bn-17hn, bn-19mi, bn-1gy3, bn-1jao, bn-241n, bn-24i0, bn-2de1, bn-2mm2, bn-2wyh, bn-3gfk, bn-3n26, bn-4rt6, bn-arg6, bn-wef0 |
| 3 | bn-1143, bn-11yf, bn-1752, bn-1lww, bn-1vwh, bn-211n, bn-2ife, bn-2pcb, bn-3qy7, bn-3v8u, bn-9y70, bn-ybs6 |
| 4 | bn-1ocx, bn-1tjd, bn-1ygk, bn-31vi, bn-32p3, bn-k64x, bn-wyh7 |
| 5 | bn-1u4m, bn-3572, bn-3e49, bn-yur1 |
| 6 | bn-10kq, bn-pr9j |
| 7 | bn-1upj, bn-slr6 |
| 8 | bn-1eo8 |
| 9 | bn-2bre |

With the dependencies this note says are missing, bn-11yf moves after bn-32p3 (wave 5), bn-1jao after bn-175c (wave 3), and bn-1143 and bn-17hn after bn-4914 (no change of wave for bn-1143; bn-17hn stays in 2). The carried-over M3 bones have no M4 dependency and merge when ready.

Within a wave the bones touch disjoint files except at their slots. Sequential edits of one file (the later bone already depends on, or must wait for, the earlier one):

- `engine/commands/crawl.rs`: bn-32p3, then bn-11yf (the browser arm), then bn-3572 (the guess).
- `store/config/sessions.rs`: bn-39r3, then bn-4rt6 (`default`).
- `store/config/crawl.rs`: bn-3n26, then bn-1gy3 (`quiet-max`).
- `store/config/challenge.rs`: bn-175c, then bn-1jao (`signatures`).
- `store/config/proxy.rs`, `api/commands/proxy.rs`: bn-ouw4 only in M4.
- `engine/sessions/mod.rs`: bn-wef0, then bn-k64x (wraps `SessionSend` from `sender.rs`; one line in `mod.rs`).
- The session stage (`engine/sessions/stage.rs`): bn-wef0, then one call line each of bn-2pcb and bn-1143.
- `testbed/endpoints/app/router.rs`: bn-11nm, then one block each of bn-3gfk, bn-1lww, bn-3qy7.
- `api/commands/flows.rs` replay args and handler: bn-2ife (`--session`), then bn-wyh7 (`--macro`, `--step`).
- `api/commands/guide.rs`: every command bone under its slot, then bn-slr6 orders the steps and removes the placeholders.
- `lua/api/mod.rs::NOT_YET`: bn-1vwh only.
