# M3 exit: the 8.1 script, script commands, hooks that may not wait

Session one of the exit (bn-35lx) was recorded on 2026-11-21 with debug
builds of `main` at `659953ba` (synced to `ec207c87` before the final
check) plus this bone's commits, built in the bn-35lx
workspace: `target/debug/teapot` and the CLI, simulator and lab test
binaries. Machine: the development machine (Linux 7.2.8-arch1-2, x86_64, 64
threads), other workers building at the same time (load average 6 to 13).
Every project, XDG directory and runtime directory was a scratch directory;
every listener was on loopback.

Plan 11 asks three things of M3: "the example script in 8.1 works; a
Lua-defined command appears in the CLI and the palette; a hook that calls a
command gets the documented error and other flows keep moving". **All three
are met** (section 1). Session two (the lead, the same day, section 11)
closed the rest: the agent trial, the quiet-machine benchmark ("non-matching
hooks under 2 %": met) and the plan's "M3 done" mark. The one step an agent
may not do, the typed trust in the agent trial, was done by the user later
the same day (section 11). The real-terminal checks found one M3 defect, fixed here
(the TUI never showed the hidden-noise count); the watch items found one
more, fixed here (`flows show` could give a live body and its `captured`
from two commits); 8 parallel copies of the cli tests found a third (script
commands refused as unknown under load, B7), fixed in bn-mn8z before the
milestone closed; and several smaller things are filed for M4 (sections 3
and 10).

## 1. Plan 11, M3 exit criteria

| Criterion | Met | Shown by |
|---|---|---|
| The example script in 8.1 works | yes | `crates/teapot/tests/cli/m3_exit.rs` `the_plan_8_1_script_unmodified_hooks_tags_and_answers_its_command`: the Lua block is read out of `notes/plan.md` at test time and written, unmodified, as the project script it names (`.teapot/scripts/add-debug-header.lua`). `scripts check` finds nothing; a person trusts it at a pseudo-terminal (the typed phrase); a real engine; `X-Debug: 1` reaches the origin on the two in-scope POSTs only (not the in-scope GET, not the out-of-scope POST), bodies unchanged; the two JSON answers with `"debug": true` are tagged `debug-enabled`, the others not; no `script-error` tag; `scripts list` shows both hooks with their filters and lines, 0 errors. Passed 10 of 10 runs in a row. Also on the real TUI: screens 14 to 23 and 29 (section 3) |
| A Lua-defined command appears in the CLI | yes | the same test: `teapot orders.dump --yes` and `teapot orders dump --yes` return the paths of the `/v1/orders/*` flows; `commands list` has the row (`summary` "List order IDs seen", `script` add-debug-header, level 2, mutates); the root `--help` lists it while the engine runs. Without `--yes` it exits 1 `confirmation-required` with the fix `teapot orders dump --yes`: see "What differs from the plan" below. Earlier: `cli script_commands`, `lab lua_commands::the_8_1_command_is_described_run_and_fails_with_its_line` (bn-6keo) |
| ... and the palette | yes | real TUI in a pty: the palette finds `[script] orders dump  List order IDs seen` (screen 24), Enter puts `:orders dump` on the command line (25), Enter asks (27, level 2), `y` runs it and the result overlay shows `["/v1/orders/7"]` (29). Simulator: `scripts_view::a_script_command_appears_in_the_palette_and_disappears_after_a_reload_that_removes_it`, `running_a_script_command_from_the_palette_shows_the_result_overlay`, `a_level_2_script_command_asks_first_and_declining_runs_nothing` (bn-1904) |
| A hook that calls a command gets the documented error and other flows keep moving | yes | `m3_exit.rs` `a_hook_calling_a_command_or_a_send_gets_the_error_and_50_concurrent_flows_complete`: 50 flows at once through two user scripts. `a-raises` calls `t.cmd("scope.list")` in its request hook with no `pcall`; `b-catches` (loaded after it) catches both `t.cmd` and `t.http.send` and tags the flow when the message is the documented one (`t.cmd is not available in hooks: a hook may not wait ...`). All 50 clients get 200 and the origin sees 50 requests; all 50 flows carry `cmd-refused` and `send-refused` (the raising script before does not stop the later hooks, bn-9lfc); every call of `a-raises` failed and tagged its flow `script-error:a-raises`; `a-raises` is `disabled` (note "disabled: 20 failures in a row", `last_failure` the documented text, fix `teapot scripts reload`); `b-catches` 50 calls, 0 errors; `proxy status` `health.scripts.disabled` 1, `disable_after` 20. 10 of 10 runs. See finding F2 for the count past 20. Earlier: `lab lua_cmd::a_hook_that_calls_a_command_gets_the_error_and_50_concurrent_flows_complete` (bn-125r) |
| (plan 11 bullet) test the per-resume instruction limit in the check state | yes | bn-3tp9 (`teapot-lua check::budget` tests, `lab lua_runner`) |

**What differs from the plan in the 8.1 script.** Nothing in the script: it
runs unmodified. Its command declares only `help`, so it has the defaults the
lead decided on bn-6keo (2026-11-20): `mutates = true, level = 2`, "so an
undeclared command is never run silently by a client with no terminal". Off a
terminal it is therefore `teapot orders dump --yes`, and the TUI asks first,
with the words "teapot orders dump is destructive; confirm it with --yes"
(finding F5). The decision was deliberate, so the plan text (8.2, Commands)
now says it; the script is unchanged.

## 2. bn-35lx acceptance criteria

| Criterion | Met | Shown by |
|---|---|---|
| The 8.1 script, unmodified, is a test fixture and passes end to end (hook on request, tag on response, command from CLI and palette) | yes | section 1. The CLI half is the test; the palette half is the real-terminal run (screens 24 to 29) and bn-1904's simulator tests, not a test against the real binary (a pty test of the palette is not written) |
| The hook-calls-command case is shown with 50 concurrent flows | yes | section 1, row 4 |
| An agent trial from `teapot --help` alone | yes | section 11: a fresh agent wrote, checked, loaded and proved a user script in 24 tool calls, and took a project script as far as an agent may (the trust dry run). The typed confirmation is a person's act: the lead is an agent and may not type it. The user typed it later the same day, and the script then ran (section 11). The tests `m3_exit` and `trust_suite` drive the same prompt through a pty and run the script after it. Sticking points: fixed in bn-339l (`043c4ee6`) or filed (bn-20av) |
| Plan section 11 M3 marked done with the date; follow-ups filed; the planning bones of M4 and M5 carry the findings | yes | plan 11, M3, "Done 2026-11-21". Follow-ups: the bones listed at the end of section 10. Findings: comments on bn-1d7b (M4 layout) and bn-22b (Plan M5) |

## 3. Real-terminal checks (vessel)

The real `teapot` TUI (debug build of this workspace) in a vessel pty, `stty`
set before exec, a private project, XDG and runtime directories, an origin on
`127.0.0.1` (Python's `http.server` over a few files: `/`,
`/v1/orders.json`, `/static/logo.png`, `/static/site.css`, `/g/collect`).
Traffic came from `curl -x` through the proxy. The screens are in
`notes/m3-exit-screens/` (trailing spaces trimmed, local paths replaced by
`<scratch>`), numbered in the order taken.

| Check | Screens | What the screen showed |
|---|---|---|
| (1) noise toggle with real noisy and normal traffic | 01 to 08 | 8 flows, 5 of them noise (2 png, 2 css, `/g/collect`). Before the fix (02, 03): the noise rows were hidden but **no "N hidden (noise)" ever appeared**: finding F1, fixed. After: `5 hidden (noise) · n shows` (05); `n` shows them, status `noise shown · n hides it`; the choice is kept across a restart (04: the restarted TUI came up with noise shown, `tui-noise.json` `{"hide":false}`); 12 more flows streamed in 400 ms apart: the count went 5, 9, 11 within its 2 s poll (06, 07). With a user filter `path:/v1/*`: `8 shown · 12 hidden` and `0 hidden (noise)` (08) |
| (2) the filter line's "N hidden" against the status line's "(noise)" | 05 to 08 | judged on the real screen: with no filter they repeat each other on adjacent lines (`3 shown · 5 hidden` over `5 hidden (noise)`), and while flows stream in the filter line's figure goes stale (`9 shown · 5 hidden` over `11 hidden (noise)`, 06 and 07); with a filter they count different things (all rows left out against noise rows left out) and the two "hidden" read alike. Finding F3 |
| (3) the scope offer row, the mark, accept and dismiss, at 80x24 and wide, with noise hidden | 01, 09 to 13 | empty scope: every row of the suggested host has `◇`, the offer row `Scope is empty. Add http://127.0.0.1:18535? S opens   X dismisses` fits 80 columns above the filter and status lines, with `11 hidden (noise)` at the same time (09). `X`: the row goes, `.teapot/tui-scope-offer.json` holds `{"dismissed":["127.0.0.1"]}`, the `◇` marks stay (10), and after a restart the offer stays dismissed (11). With the file removed and a restart: `S` opens `Add to scope` with `> 1 Exact origin http://127.0.0.1:18535` and the command (12); Enter adds it, every row turns `●`, the offer row goes, `scope list` has the entry (13). The status line then reads `scope.list: done` (F6) |
| (4) the Scripts view: running, untrusted, trust box, watcher disable, health disable and its fix | 14 to 23 | the 8.1 script trusted at a vessel pty (14: the look, digest, `registers (read from the source, not run): line 4: on request; line 8: on response; line 13: command orders.dump`, first lines, then the phrase). The view (`2`): `flaky` user running, `add-debug-header` project running 2 hooks 1 cmd, `cloned` project untrusted (15, 16: "not trusted, so nothing of it runs", the trust command); `t` opens the trust box (17). One byte of the running trusted script changed on disk: within the watch interval a toast `script add-debug-header was disabled: its file changed since it was t…` (cut at the edge: F4) and the row `untrusted` (18, 19); the detail says "changed since trusted, so nothing of it runs" with the trust command (20). 21 requests to `/boom*` against `flaky` (its hook indexes nil): `disabled`, last error `flaky.lua:5: attempt to index a nil value (local 'missing')`, the note "disabled: 20 failures in a row ...", `fix: teapot scripts reload (after fixing the script)`, and a toast cut at the edge (21). The file fixed, `r`: `running` (22) and the next `/boom-after` flow is tagged by it. The changed byte put back, `r`: `add-debug-header` runs again with no prompt (23; residual risk 6 seen) |
| (5) a script command in the palette, run from it | 24 to 29 | section 1, row 3 |
| (6) a flow paused before the TUI attaches shows at once (bn-1mdh) | 30 to 32 | an intercept rule `path:/held`, a curl paused by it, `intercept queue list` shows it; then the TUI attached: the first frame already had `#44 GET http://127.0.0.1:18535/held` selected in the message pane and the header `intercept on, 1 held`; the row `●‖ 44 GET 127.0.0.1 /held` (31); after `intercept queue resume 1` the row completes (`404 ... 39s`, 32). Met |
| (7) the lua-host line after a Lua state was replaced | 33 | a user script with the late `__close` of `tests/lua_stuck.rs` on `path:/stick`: one request; the client got its answer at 0.10 s (fail open at the 100 ms deadline), the flow tagged `script-timeout:sticky`; the Scripts view's first line: `Lua: the Lua hook state was replaced 1 time(s) of 3 after script \`sticky\` got stuck; 1 abandoned Lua thread(s) still run until the engine stops`; `sticky` disabled with "it ran more than 1200 ms where the instruction limit cannot stop it (a __close handler or a …"; `proxy status` `health.scripts.host` the same text. The abandoned `lua-hook` thread spun until the process ended, as recorded in bn-240q |
| (8) the cost of the hidden count (`flows list --count` of `is:noise (<user filter>)` every 2 s) on a 100k-flow project | none | the `store_100k` bench corpus (100,000 flows, 4,938 of them noise; bodies scaled to 10 %, `STORE_BENCH_KEEP=1`), a debug engine on loopback, the CLI call timed whole (process start included, about 14 ms): `is:noise` 19 to 37 ms; with a host or path filter 26 to 31 ms; `type:html` 25 to 28 ms; `header:authorization` 42 ms; free text `login` 92 to 95 ms; `body:"invalid credentials"` 84 to 106 ms (3 to 6 runs each, load average 4 to 9). So at most about 5 % of one core at the 2 s poll with the heaviest filter, and about 1 % with none. Acceptable; no change |

Findings (F1 fixed here; the rest for the lead, with the screen):

- **F1, fixed (M3 defect, bn-2dne).** The hidden-noise count never showed
  on the real binary. `views/flows/noise.rs` asks `flows.list` with
  `FlowsListArgs { count: true, ..FlowsListArgs::default() }`; the derived
  `Default` had `limit: 0` while serde's default is 50, and the engine
  refuses `--limit must be 1 to 1000`. The failure was kept in a field
  nothing shows, so the line stayed empty. The simulator's stand-in engine
  accepted any limit, so the 7 simulator tests passed. Fixed:
  `FlowsListArgs` implements `Default` as an empty argument object
  deserializes (unit test `the_default_is_what_an_empty_object_deserializes_to`
  in `teapot-api`), and the stand-in engine refuses a limit the engine
  refuses (4 of the 7 noise simulator tests fail without the fix). A count
  that fails still shows nothing: say so on the line (bone text B1).
- **F2. A script disabled by health still runs the calls already queued.**
  At 50 concurrent flows `a-raises` was disabled at its 20th failure but ran
  36 calls (`errors` 36, `consecutive_failures` 36) while its note says "20
  failures in a row": the stage stops sending new calls, and the calls in
  the hook queue still run it. Harmless for an erroring script (each fails
  fast); for a script that times out, each queued call can cost the
  deadline after the disable. Bone text B2.
- **F3. The filter line and the noise line.** Two "hidden" counts on
  adjacent lines that repeat each other with no filter, disagree while flows
  stream in (the filter line's is not re-read), and mean different things
  with a filter. Bone text B3.
- **F4. Toasts are cut at the right edge.** At 160 columns the watcher's
  toast loses its fix and the health toast shows only a path (it prints the
  script's full file path first). The view's row and detail say everything,
  so nothing is lost, but the toast is the one thing a person sees in the
  Flows view. bn-3gnn ("cut refusal lines") is the same family. Bone text B4.
- **F5. The level-2 dialog of a script command** reads `teapot orders dump
  is destructive; confirm it with --yes Run \`orders dump\`?`: a CLI
  sentence in a TUI dialog, and "destructive" for a command that only
  lists (it is level 2 by default, not by what it does). Bone text B5.
- **F6. Stale or raw status lines.** After accepting the scope offer the
  status reads `scope.list: done`; after `r` in the Scripts view
  `scripts.reload: done`. bn-3gnn has the stale status line; add these.
- **F7. The trust box's command has no `--project`.** The TUI was started
  with `--project P`; the box and the detail say `teapot scripts trust
  cloned`. Typed in another directory it trusts nothing or another project's
  script. The CLI's own `Next:` lines carry `--project`. Bone text B5.
- **F8. An owner TUI whose engine was stopped from outside** (`teapot proxy
  stop` from the CLI) shows `proxy offline` and keeps running; `q` then asks
  "Active: what is active could not be read (cannot connect to the engine's
  control socket ...: No such file or directory (os error 2)). Stop
  everything ... or leave the engine running headless ...?" (screen 35), and
  `Leave running` prints `teapot: leaving the engine running in this process
  (pid ..., 0 paused flows stay paused)` and exits, with no engine left. An
  M2 quit path (bn-1cq). Bone text B6.
- **F9. The noise line shows in the Scripts view**, where `n` does nothing
  (the toggle is a Flows key). Small; with B3.
- Harness, not product: after `vessel resize` to the size the pty already
  had, vessel's own screen lost the header and the start of the footer until
  the next full redraw (the app saw no size change). An `Escape` sent right
  before a letter reached the TUI as Alt plus the letter.

## 4. Watch items from the bone comments

Each named test was run 100 times alone (`--exact`) and 20 times inside its
whole test binary (all its siblings in parallel, the binary's own load), with
the fixes of this bone in the binaries (load average 4 to 13 from other
workers). Then, for the two items the lead saw only so, the whole cli binary
8 copies at once, 6 rounds (48 binary runs), twice.

| Test | Alone | Whole binary | Triage |
|---|---|---|---|
| cli `kill::a_streamed_body_is_readable_live_and_survives_a_sigkill` (kill.rs:811, body length against `response_body_info.captured`) | 100 of 100 | 20 of 20; 96 of 96 at 8 copies | **fixed now, a product inconsistency.** `flows show` read the flow (so `captured`) and then its bytes, each in its own read transaction (`FlowReader::get` and `read_body_at`); a live body could grow between them, so the text shown was longer than its `captured`. `body_view` now cuts a partial, stored-as-is body to the length the flow's read saw (its pieces are only appended, so that is the same commit's prefix). Unit test `commands::flows::tests::a_live_body_that_grew_between_the_two_reads_is_shown_as_the_flow_saw_it` fails without the fix |
| cli `m2_trial::an_engine_killed_after_taking_the_note_loses_the_units_and_never_reuses_them` (m2_trial.rs:727, `pass attach` after the kill) | 100 of 100 (before the change) | 20 of 20; 96 of 96 at 8 copies | **fixed now, test only, cause likely, not proven.** `wait_gone` took a zombie thread-group leader as gone; after SIGKILL the leader can read `Z` while other threads still exit and hold the engine lock, so `pass attach` finds the lock held and no socket (exit 2). It now waits until every thread in `/proc/PID/task` is gone or a zombie. A direct probe (30 kills of a detached engine, leader polled to `Z`, threads counted) saw no live thread behind a zombie leader on this machine, and the lead's failure value was not kept, so the cause is the likely one, not shown. The same fix went into `interop::an_engine_killed_with_sigkill_leaves_its_browser_and_the_next_launch_sweeps_the_profile`, which failed once in the first 48 runs at 8 copies ("the dead engine's proxy port still answers") with the same zombie-leader wait (bn-2yvp); 0 in the next 48 |
| teapot-lua `check::budget::tests::stop_joins_with_a_job_that_catches_the_stop` | 100 of 100 | 20 of 20 | **fixed already, by bn-240q** (the halt: a stop halts the running resume at once). The one timeout was in bn-9lfc's check before bn-240q was beneath it. Not a quiet machine (load 4 to 9) |
| cli `requests::mistakes_are_usage_errors_that_say_what_to_type` (`nothing_connected`) | 100 of 100 | 20 of 20; 96 of 96 at 8 copies | **fixed already, by bn-3n0s** (`nothing_connected` counts only connections that send a request) and the bn-9lfc merge (kill.rs's traffic generator stops at the first refused connection, so it no longer feeds another test's engine on a reused port) |
| sim `m2_path::capture_intercept_edit_forward_replay_and_diff_in_one_session_with_an_empty_scope` (m2_path.rs:306) | 100 of 100 | 20 of 20 | **fixed already, by bn-1mdh** (a stale table draws from a synced copy) |
| sim `intercept::a_pause_resume_and_drop_reach_the_table_and_the_header_without_the_poll` | 100 of 100 | 20 of 20 | **fixed already, by bn-1mdh** (held notices for flows already paused; intercept notices inside the reload lock). Real TUI: section 3, check 6 |

**New at 8 copies (not a watch item): script commands are "unrecognized"
under load.** In the second 48 runs, 6 failures in 5 binaries, all one
cause: `script_commands::the_8_1_command_runs_from_the_cli_...` (3),
`script_commands::teapot_stop_ends_a_script_command_that_loops_forever`,
`m3_surface::the_scripts_guide_walks_from_scripts_new_to_a_working_command`
and `m3_exit::the_plan_8_1_script_...` (the root `--help` without `orders`,
right after `commands list` had listed it). `teapot orders.dump --json`
answered exit 1 `unknown-command` "unrecognized subcommand 'orders.dump'",
`advice` empty, nothing on stderr. The CLI asks the engine for its script
commands within `route::LISTING_WAIT` (300 ms per step, bn-61zf); under
load the answer is later, the built-in catalog is used, and the note that
says why is kept off a JSON error. So a script command a running engine
has can be refused as a typo, and the message does not say that the engine
was asked and did not answer in time. Bone text B7 (section 10). Not fixed
here: the 300 ms bound was the lead's bn-61zf decision.

## 5. What M3 built

By area, with the merge commit on `main` (`git log main`):

- **Lua host** (bn-n6he): the `teapot-lua` crate, mlua 0.12 with Lua 5.4,
  layout and shared types (bn-3pqx `45ab67a9`); the hook state on its own
  thread with a bounded hand-off, deadline and late-reply guard (bn-2zkj
  `c336aae9`); instruction and memory limits in it (bn-2zqg `b4e8476b`); the
  check state, a coroutine scheduler with yielding operations, a region per
  job and an explicit stop (bn-1qnr `b9e86418`); its per-resume limit
  (bn-3tp9 `b0044fbd`); per-script health, disable after 20 failures (bn-30oe
  `c0666158`); jobs on the stop path (bn-pba0 `aafccee7`); limits and stops
  that `pcall` cannot swallow (bn-16am `6c6e35db`); a stuck state found and
  replaced (bn-240q `caf59413`).
- **Lua API** (bn-2hiy): flow objects (bn-1px3 `595b19e2`) and their edits
  as the engine's change types (bn-1plx `e08f683e`); `t.on` with filters
  compiled in Rust (bn-2430 `12588b74`); the request and response body
  stages (bn-39op `b84e227d`); headers hooks and the stream decision (bn-s57n
  `5c7aa56a`); `websocket_message`, `flow_error`, `tls_connect`, `start`,
  `stop` (bn-2nel `42b17754`); `t.store`, `t.log`, `t.scope` (bn-1gbx
  `ac744d5b`); `t.flows` (bn-2ps4 `3b104881`); `t.command` (bn-6keo
  `c22ba297`); `t.cmd` (bn-125r `25328787`); `t.http.send` (bn-33ca
  `e21d4581`) and `send_all` (bn-3adi `38fd92e8`, `7c72e33a`); `t.util`
  (bn-4z0j `1bceadfe`); a plain error does not stop later scripts' hooks
  (bn-9lfc `0b6c592d`).
- **Scripts lifecycle** (bn-174h): discovery, load order and atomic load
  (bn-3vtc `2429240e`); trust by digest (bn-2o5i `afcb13e2`); `scripts list,
  reload, run` (bn-3j1u `d7662e70`); `scripts check` (bn-26nu `6887a26c`,
  bn-36rx `1f8c3486`); `scripts new` (bn-2wv9 `a90fb63d`); `scripts trust`,
  `--follow` and the policy lock (bn-1s43 `ad5ec6ef`); `lua eval` (bn-hnd4
  `55cbee33`); the Scripts view and script commands in the palette (bn-1904
  `4269b4de`).
- **Scope suggestion and noise** (bn-fo2a): noise classes at capture
  (bn-272e `1d5059f6`); noise hidden in the TUI (bn-2dne `c0aa9a5e`); `scope
  suggest` (bn-1wd5 `bffe3004`); the scope offer in the TUI (bn-11e7
  `348c8633`).
- **Suites and exit** (bn-2n4p): the trust and policy suite (bn-21o9
  `3e95f9ef`); the hook benchmark (bn-26qc `11ae6067`); M3 CLI snapshots,
  schemas and guide topics (bn-61zf `57a906ca`); the Lua host fault suite
  (bn-a8jf `6f79794c`, merged by the lead after this session began; its file
  is `crates/teapot-engine/tests/lab/lua_faults.rs`, not touched here); and
  the test fixes bn-2rim `226cfdb6`, bn-3n0s `6fb68037`, bn-3kop `72ed7578`,
  bn-2y8p `ba8d5f1d`, bn-1mdh `9b286fdd`.

## 6. Left out of M3, and where it went

- `t.check`, `t.lead`, `t.findings`, the check templates of `scripts new`
  and HTML query by CSS selector: M5 (decided on bn-34t and bn-3pqx; until
  then they raise "not available in this version"). M5 is not yet broken
  into bones: its planning bone is bn-22b. The HTML parser itself lands in
  M4 (teapot-core `html/`, bn-1d7b's decision; bn-4914), Lua's `t.html`
  stays M5.
- `t.sessions`: M4, bn-1vwh.
- `tls_connect` changing the connection: not planned (plan 8.3).
- Follow-ups M3 bones filed for M4: bn-2476 (the Lua stage answers host and
  method filters without a snapshot; no IDNA work for an unchanged host:
  from the benchmark), bn-2mrh (locked `lua eval` in its own Lua state, not
  an `_ENV` sandbox: from bn-21o9), bn-2nfo (a key typed while the TUI
  starts is lost: from bn-21o9), bn-3pxd (`config keys`: every key with
  type, default and range: from bn-61zf), bn-1jao (challenge signatures from
  Lua). M2 follow-ups still open and touched by what this session saw:
  bn-3gnn (TUI small things: F4, F6), bn-7121.

## 7. Decisions the lead made during M3

From the bone comments (bn-152, bn-6keo, bn-1904, bn-30oe, bn-240q, bn-9lfc,
bn-125r, bn-26qc, bn-61zf, bn-2o5i, bn-1s43):

- **The instruction limiter is kept as it is**, with its measured cost
  (about 2.5 times slower on loop-heavy Lua: 10 M instructions about 23 ms
  against 9 ms, because Lua 5.4 takes its slow path with any count hook
  set; a fixed 70 to 80 ns on a tiny hook) and **no per-script opt-out**:
  one hook thread serves every connection, so an unbounded hook is worse
  than a slower loop. The scripts guide now says so in one sentence
  (`teapot guide scripts`, the `[lua]` step).
- **`teapot schema` has no script commands**: they are dynamic, exist only
  while an engine that loaded them runs, and are described by `commands
  list` and their own `--help` (bn-6keo, bn-61zf).
- **A running project script that changes on disk is disabled at the
  watcher's next look** and reported (toast, row, log); it runs again only
  when trusted again, or when its bytes are back at a trusted revision
  (residual risk 6).
- **The digest is per project and covers all of a script's modules**: the
  approval is stored in the user's state directory against the project ID
  and every file's digest, so it does not travel with a copied project
  (bn-2o5i, bn-1s43).
- **`t.cmd` has a refused-from-scripts list**, whatever the level or `yes`:
  trust and approval, scope widening, code not loaded as a script, a
  person's terminal or desktop; refused with exit 4 `not-from-script` and
  audited (bn-125r; the list is the `t.cmd` row of `teapot guide lua-api`).
- **Health disables a script after 20 failed hook calls in a row** (errors,
  limits, timeouts, busy), until `scripts reload`; its commands and jobs keep
  running (bn-152 default 5, bn-30oe).
- **The watchdog replaces a stuck hook state at most 3 times, then Lua is
  off** for the engine run; flows fail open (bn-240q).
- **A plain Lua error in one script's hook does not stop later scripts'
  hooks** for that flow (bn-9lfc; shown again in section 1 with 50 flows).
- Also kept (bn-152 defaults 1 to 4): trusting a new project's scripts needs
  a person at a terminal; scripts keep the whole standard library; Lua
  commands exist only while an engine runs; only the TUI hides noise.
- `t.command` without `mutates` and `level` is `mutates = true, level = 2`
  (bn-6keo; plan 8.2 now says so).

## 8. Residual trust risks (accepted by the lead, 2026-11-21, from bn-1s43)

1. With `scripts trust --changed --digest --yes` an agent can re-trust a
   small plain-ASCII malicious change in a project a person trusted once;
   nobody need have read the diff (the plan's rule for re-trust).
2. "A person at a terminal" is the CLI's own claim: any local process can
   drive it through a pseudo-terminal and type the phrase. (This session did
   exactly that with vessel and with `script`, as the tests do.)
3. `--follow` trusts every saved byte of the named files and all project
   modules with no diff until the engine stops; it is level 3, refused under
   the policy lock, and visible in the pass line, `proxy status` and
   `scripts list`.
4. "What it registers" is a static read of the script file only: names,
   aliases and module code built at run time are not seen; the output says
   so.
5. A complete diff means every changed line is shown whole in printable
   ASCII; it can still mislead.
6. Approvals accumulate: reverting a file to an earlier trusted revision is
   trusted again with no prompt (seen in section 3, screen 23).
7. A trusted script has the full Lua standard library and can read and run
   other files itself (bn-152 default 2).

Closed in bn-1s43: the typed confirmation shows the look (digest, size,
registers, diff or first lines) before the phrase and pins the trust to it
(screen 14).

## 9. Ways a script can still hold a Lua thread past its limits

Accepted by the lead on 2026-11-21 (from bn-240q):

1. `__close` set without `setmetatable` (a late `mt.__close = f`, the 4th
   value of a generic `for`, the string metatable): the hook state is caught
   at 1.2 s, the check state 2 s after a trip or at 10 s; `scripts check`
   warns on the first two. (Section 3, check 7, on the real binary.)
2. Long native calls (pattern backtracking, `string.find` O(n*m), a big
   `load` or `table.sort`): hook state at 1.2 s, check state at
   `lua.check-stuck-after-ms` (10 s) or 2 s after a stop or cancel; the
   inputs are not bounded.
3. Each abandoned thread spins a core and holds up to 256 MiB until the
   process exits; at most 4 per engine run, then Lua is off.
4. While a load in flight waits on a stuck state, the fresh state runs no
   scripts for up to 30 s; flows fail open.
5. Work on the check thread that is not a call, resume or compile is not
   watched.
6. Binary chunks through `load`.
7. Unverified: mlua's thread recycling closing pending to-be-closed
   variables.
8. Up to the bound itself a stuck script holds its thread; flows fail open.

No dedicated test covers a stuck compile.

## 10. Findings for M4 and M5 planning, and bone texts for the lead

API gaps met while writing the exit tests and the scripts of section 3:

- **Hook-state errors are strings, check-state errors are tables.** A hook
  can only recognise the documented `t.cmd` / `t.http.send` refusal by
  matching its text (`tostring(e):find(...)`); in a command, `t.cmd`'s
  errors are tables with `code`, `reason`, `message`, `fix`. `t.check`
  (M5) runs in the check state but per flow, like a hook: give both one
  error shape with a stable `reason` (`not-in-hook` and the others).
- **Health counts hook calls only.** Commands and jobs are not counted and
  never disabled (bn-30oe by design). Passive checks (M5) run per flow in
  the check state: they need the same counters, the same disable rule and
  the same one answer (`Health::disabled`), or a failing check runs on every
  flow forever. And the disable must reach calls already queued (F2).
- **`t.command`'s declaration and its listing use different words**:
  declared `help = ...`, listed as `summary`; and a command that only reads
  must say `mutates = false, level = 1` or it is "destructive" in the TUI.
  M4's new Lua-facing commands (sessions, macros) should pick the default
  per what they do, or the guide's first example should declare both.
- **`scripts list` hooks are display strings** (`"request in:scope
  method:post (line 4)"`): an agent has to parse event, filter and line
  apart. A structured form beside the text (`{event, filter, line}`) is
  what `t.check`'s listing will need too.
- **`scripts check --json` has `findings` and no counts**; the text has
  "0 errors, 0 warnings". Agents reach for `errors`.
- For the check state and `t.check` (M5): the per-resume limit is tested
  (bn-3tp9); the stuck detection for long native calls is 10 s (section 9,
  item 2), long for a check that runs per flow; and a check that calls
  `t.http.send` per flow needs the allocator's per-job budget (M4's jobs,
  bn-1woy) before it can be bounded.

Bone texts for the lead (not filed by this session):

- **B1 (TUI, small).** A failed hidden-noise count shows nothing: show
  "noise count failed: <reason>" on the status line (`noise.rs` keeps it in
  `failure` and nothing reads it). Acceptance: a simulator test where the
  stand-in engine refuses the count shows the reason.
- **B2 (Lua, M4).** A script disabled by health still runs the calls already
  in the hook queue (36 of 50 at 50 concurrent flows, F2). Decide: the hook
  thread skips a disabled script (it needs the disabled set: one atomic per
  script beside the table), or the note says "at least 20". Acceptance: the
  `m3_exit` 50-flow test asserts exactly 20 errors, or the note's text.
- **B3 (TUI).** One hidden count: the filter line's `N hidden` repeats the
  noise line with no filter, is stale while flows stream in, and means
  something else with a filter (F3, screens 05 to 08); and the noise line
  shows in the Scripts view where `n` does nothing (F9).
- **B4 (TUI, with bn-3gnn).** Toasts wrap or end with `…` and put the reason
  before a path: the watcher's and health's disable toasts are cut at 160
  columns (screens 18, 21, 33).
- **B5 (TUI).** The script command dialog asks in TUI words, without
  "--yes" or "destructive" for a level that is only a default (F5); the
  trust box and detail print the command with the TUI's `--project` (F7).
- **B6 (TUI, M2 quit).** An owner TUI whose engine was stopped from another
  client: `q` should quit at once (nothing is active), not ask with a raw
  socket error and then say it leaves the engine running (F8, screen 35).
- **B7 (CLI, script commands, urgent for M3 users).** Under load a script
  command is refused as `unknown-command` "unrecognized subcommand" because
  the listing gave up after 300 ms (section 4). For a first word that is
  not a built-in (not for help), wait as long as a command does, or retry
  once with the normal connect; and when the listing failed, say so in the
  error (in JSON too: `reason` and the note), not "unrecognized".
  Acceptance: the four tests of section 4 pass 48 of 48 at 8 copies.

The same findings are on bn-1d7b as a comment (2026-11-21).

Filed by the lead (2026-11-21): B1, B3 and F9 as bn-2w4y; B2 as bn-2eis; B4
as bn-2m82; B5 with F6 and F7 as bn-2e30; B6 as bn-dqg3; B7 as bn-mn8z (in
M3: fixed before the milestone closed). Also from M3's last reviews, for M4:
bn-20av (header rows for text tables), bn-2k43 (`Lua::stop` blocks the
engine's teardown), the refused-send record, the writer refusing changes to
a final flow, `config keys`, locked `lua eval` in its own Lua state, and the
TUI losing a key typed while it starts.

## 11. For the lead: session two

- **Quiet-machine benchmark** (bn-26qc's first exit item): `just lua-bench`
  with no workers running, to close "non-matching hooks cost under 2 %
  throughput". Numbers go here:

  **Run by the lead, 2026-11-21**, release build of main at `5146e908` plus
  this bone, no worker running. The 1-minute load average was 2.2 to 4.4
  during the run (the desktop; 13 to 59 in bn-26qc's runs). 3 rounds of 6 s
  per scenario.

  | Scenario | Median req/s | vs none | Best req/s | vs none | CPU us/req | vs none | Added p95, one connection |
  |---|---|---|---|---|---|---|---|
  | no-script | 9,213 | | 9,383 | | 182.1 | | |
  | five-unmatched | 9,104 | -1.2 % | 9,460 | +0.8 % | 184.9 | +1.5 % | +5 to +8 us |
  | empty-1 | 9,348 | +1.5 % | 9,378 | -0.1 % | 205.1 | +12.6 % | +22 to +26 us |
  | reads-headers | 9,205 | -0.1 % | 9,250 | -1.4 % | 215.2 | +18.2 % | +33 to +34 us |
  | edits-header | 8,373 | -9.1 % | 8,382 | -10.7 % | 239.0 | +31.2 % | +51 to +54 us |
  | edits-body | 9,286 | +0.8 % | 9,316 | -0.7 % | 214.4 | +17.7 % | +30 to +33 us |
  | five-empty | 9,282 | +0.8 % | 9,329 | -0.6 % | 211.5 | +16.1 % | +29 to +32 us |
  | five-edit | 8,137 | -11.7 % | 8,146 | -13.2 % | 266.9 | +46.5 % | +69 to +71 us |

  **"Non-matching hooks cost under 2 % throughput": met.** Five unmatched
  hooks cost 1.2 % of throughput at the median, nothing at the best round,
  and 1.5 % of CPU per request. What is still weak in this evidence: the
  third round of `no-script` and `five-unmatched` was disturbed (8,150 and
  8,583 req/s), so those two scenarios spread 10 to 13 % between rounds,
  more than the 2 % being measured; the CPU per request (182.1 against
  184.9 us, steady across rounds: 178 to 182 and 182 to 192) and bn-26qc's
  profile (0.5 points of CPU samples) are the steadier witnesses, and all
  three agree. The scenarios with a matching hook spread 1 to 5 %.

  **"One matching trivial hook adds under 200 us at p95": met**, with +22
  to +26 us (`empty-1`); the worst scenario (`five-edit`) adds +71 us.

  Hook round trip (empty hook, no flow): p95 4.0 to 7.6 us back to back,
  10.1 to 13.9 us paced at 1 ms (spike 3's mark: 200 us or less).

  Instruction limiter: 150 ns against 74 ns for a 10-turn loop (+76 ns);
  2.5 to 2.6 times on loops of 250 turns and more. The scripts guide says
  so, and that there is no per-script opt-out.

  Not closed by this run, and already with M4: a hook that edits a header
  costs 9 to 11 % of throughput and five editing scripts 12 to 13 % (the
  snapshot taken before the filters and the IDNA check on each edit:
  bn-26qc's findings, on the M4 performance bone).

- **Agent trial** (bn-35lx criterion 3): a fresh agent given only `teapot
  --help` writes, checks and (with a person trusting it) runs a script; its
  sticking points filed as bones. Run by the lead on 2026-11-21 (24 tool
  calls; fixes in bn-339l `043c4ee6`). Whether bn-339l's "printed commands
  name the default project" also covers the TUI's trust box (F7) was not
  checked here:

  **The trial (lead, 2026-11-21).** A fresh agent (Claude Sonnet) that had
  never seen teapot, told to learn it only from `teapot --help` and what the
  commands print, in a private home and project (`/tmp/claude-1000/t3`,
  binary of main at `57a906ca`).

  Part 1, a user script: done in 24 tool calls, with no help from outside
  the CLI.

  | Step | What worked | Tries |
  |---|---|---|
  | Start the proxy | `teapot proxy start --detach` | 1 |
  | Write the script | `teapot scripts new command trial`, then its own body: a `request_headers` hook adding `X-Trial: 1`, a `response_headers` hook tagging status 400 and above, `t.command("trial.count", ...)` | 1 |
  | Check, load, show | `scripts check trial` (exit 0), `scripts reload`, `scripts list`, `commands list` | 1 each |
  | Traffic | curl through the proxy: refused (403, `out-of-scope`) until `teapot scope add http://127.0.0.1:18473`, found from `flows show` and `guide refused` | 2 |
  | Prove the header | `flows show 3 --json` (`request_sent_head`); the text form did not show it | 2 |
  | Prove the tag and the command | `flows list tag:trial-error`; `teapot trial count`, also `--json` | 1 each |
  | Break it: syntax error | `scripts check` and `scripts reload` exit 3 with file, line and message; the previous revision kept running; traffic flowed | 1 |
  | Break it: run-time error | `scripts check` passes (static); traffic flowed; the failure was visible only in `--json` (`last_failure`) | 2 |

  Part 2, a project script: `scripts new command trial2 --in-project`,
  `scripts check`, `scripts reload` (state `untrusted`, nothing of it runs),
  `scripts trust trial2 --dry-run` (digest and the next command). The agent
  stopped at the typed confirmation, as it must, and reported what a person
  has to type. The look a person gets before the phrase was captured from a
  real pty and showed the same digest as the dry run.

  **The person's step, done by the user.** Typing `scripts trust` at the
  prompt is a person's act; the lead is an agent and may not type it (the
  attempt was refused, rightly). The user typed it on 2026-11-21, after the
  rest of this record was written. What the lead checked afterwards, in the
  trial's environment and with the trial's build (from before bn-339l):

  | Check | Result |
  |---|---|
  | `scripts approvals` | `trial2`, state `current`, digest `90318df6…f968278`: the digest the agent's dry run printed |
  | `scripts list`, no engine | "no engine is running; it is trusted, so it runs when one starts" |
  | `proxy start --detach`, then `scripts list` | `trial2`, project, `running`, both hooks, the command `trial2.count` |
  | Three requests through the proxy (200, 404, 404) | `request_sent_head` of a 404 flow has `X-Trial2: 1`; both 404 flows carry `trial2-error`; 6 calls, 0 errors |
  | `teapot trial2.count --json` | `{"count":2}` |

  The tests say the same of every build: `m3_exit` (section 1) and
  `trust_suite` drive the prompt through a pty and the script runs after it.

  Sticking points, and where each went:

  | Sticking point | Bone |
  |---|---|
  | A flow a hook edited needs its destination in scope; nothing said so before the first refusal | bn-339l (guides) |
  | Text `flows show` did not show the head as sent, though the help promised a note | bn-339l |
  | Text tables have no header row; the hooks cell was a JSON array; a bare `false` in `scope list` | bn-339l (the two cells), bn-20av (header rows, M4) |
  | A running script with hook errors showed only counters in text | bn-339l |
  | The trust digest is not the file's sha256 and nothing said so | bn-339l |
  | `--in-project` wrote to the default project (no `.teapot` at or above the working directory) and the printed commands did not name it | bn-339l |
  | The `Next:` line after `scripts list` did not fit the state | bn-339l |
  | `scripts check` passes a hook that fails at run time, and did not say it is static | bn-339l |

  bn-339l is merged (`043c4ee6`). Its `project_flag` rule does not reach the
  TUI's trust box (F7): that is in bn-2e30.

- **Plan section 11, M3 marked done on 2026-11-21** (bn-35lx criterion 4):
  the plan's three exit criteria are met, the benchmark criterion is closed
  above, and B7 is fixed (bn-mn8z). When the mark was made the typed trust
  in the agent trial was still open; the user did it later that day (above).

- **B7 after its fix** (bn-mn8z, `main` at `5146e908`): the whole cli test
  binary, `m3_exit` included, 8 copies in parallel, 6 rounds:

  **48 of 48 runs passed, 332 tests each, no failure** (the script-command
  tests among them: `script_commands`, `m3_surface`, `m3_exit`).

  Two things from a first attempt at this run, kept for whoever runs the
  suite in parallel next. (1) Started as background jobs of a shell
  (`cmd &`), every copy failed `lua_faults::a_scripts_run_job_ends_when_its_
  client_is_interrupted_or_killed`: a shell gives its background jobs an
  ignored SIGINT, the `scripts run` client inherits it, and the test's
  SIGINT never arrives. Not a product fault (a client that ignores Ctrl-C
  because its parent said so is Unix behaving); the test now reads `SigIgn`
  and skips its SIGINT half with a line saying why. (2) Once in those 48
  runs, `m2_trial::the_trial_session_reads_true_and_a_refused_request_costs_
  no_unit` timed out at `m2_trial.rs:554` (the client's reply after
  `intercept queue drop`, 8 copies in parallel); not seen in the 48 clean
  runs after. A watch item for M4, on bn-1d7b.

## Hook throughput against spike 3 (bn-26qc)

Spike 3 (`spikes/s3/RESULTS.md`) measured the hook hand-off alone: p95 round
trip 11 to 13 us back to back and 25 to 33 us paced at 1 ms, with a flow
table built in Lua. This benchmark measures the same hand-off in the shipped
host, and then the whole proxied request with the Lua stage in the
pipeline, which spike 3 could not.

### How to run

```sh
just lua-bench          # about 15 minutes; needs `oha`; never part of `just check`
```

or the pieces (all `#[ignore]`d, release mode, they assert nothing about
time):

```sh
cargo test -p teapot-lua --release --test limiter_bench -- --ignored --nocapture
cargo test -p teapot-engine --release --test lab_scripts lua_bench::hook_round_trip -- --exact --ignored --nocapture
LUA_BENCH_ROUNDS=5 LUA_BENCH_SECS=4 \
  cargo test -p teapot-engine --release --test lab_scripts lua_bench::proxied_requests -- --exact --ignored --nocapture --test-threads=1
```

Knobs: `LUA_BENCH_SECS`, `LUA_BENCH_ROUNDS`, `LUA_BENCH_ONLY=<scenario>`,
`LUA_BENCH_CALLS`, `LUA_BENCH_PACED`, `LUA_BENCH_CONFIG` (extra
`config.toml` text, e.g. a `[lua]` section), `OHA`. Code:
`crates/teapot-engine/tests/lab/lua_bench.rs` and
`crates/teapot-lua/tests/limiter_bench.rs`.

### Method

- **Round trip** (`hook_round_trip`): `HookCaller::call` from one asupersync
  task (4 workers), one call at a time, an empty hook, real hook thread,
  real instruction limiter, 100,000 calls back to back and 10,000 paced at
  1 ms, 5,000 warm-up calls. Same shape as spike 3, but the call carries no
  flow (spike 3 built a flow table with 4 headers and appended one), so it
  measures the hand-off, not the flow object. Instant-based, from the task.
- **Proxied requests** (`proxied_requests`): a whole engine
  (`engine::run`, 4 proxy workers, a project with `127.0.0.1` in scope, the
  capture writer and SQLite on), scripts in the user script directory
  loaded by the real loader, the testbed as origin on loopback, `oha`
  sending `GET http://127.0.0.1:<port>/hello` through the proxy
  (`-x`). Per scenario and round: a fresh engine, one warm-up second, then
  `oha` at 50 keep-alive connections for throughput (and process CPU per
  request from `/proc/self/stat`), then at one connection for latency. The
  scenarios run interleaved, and the order rotates each round. Sanity
  requests before the timing prove the hooks ran (the edit scenarios show
  the header or body at the origin or client; the unmatched scenario shows
  the header is absent). Loopback only; scratch data under `target/tmp`,
  removed per run.
- **Limiter** (`limiter_cost`): the same Lua loop in a bare `mlua::Lua` and
  in one with `Limiter::install`, each call bracketed by `fresh` and
  `settle` as the hook host does; median of 7 runs.
- Scenarios: `no-script`; `five-unmatched` (5 request hooks with filter
  `host:nope.test`); `empty-1` (one matching empty request hook);
  `reads-headers` (method, path, 3 headers); `edits-header` (request header
  set: the request is re-serialised and goes through the edit scope
  decision); `edits-body` (a response hook replaces the body);
  `five-empty` (5 scripts, one matching empty hook each); `five-edit`
  (5 scripts, each sets its own header).
- Machine: AMD Ryzen Threadripper 9970X, 64 hardware threads, `powersave`
  governor, Linux 7.2.8, rustc 1.100.0, release profile.

### The machine was not quiet

Nine other workers were building and testing the whole time. The 1-minute
load average on 64 threads was **13 to 59, mostly 25 to 45** (spike 3's runs:
2.2 to 2.9). Throughput at 50 connections swung by **70 to 190 percent
between rounds of the same scenario** (for example `no-script` ran 3,715 to
10,548 requests per second in one 5-round run), so a difference of a few
percent in throughput cannot be read from these runs. What the numbers can
show: the best round (the least disturbed one), latency at one connection
(steadier), and a CPU profile (which does not depend on contention). Treat
anything below about 10 percent in the throughput columns as unresolved. A
re-run on a quiet machine is worth doing before the exit review; the
benchmark is built for it.

### Results

**Hook round trip** (empty hook, no flow; three rounds, two repeats; load
average 20 to 37 at the start):

| | p50 | p95 | p99 |
|---|---|---|---|
| back to back | 2.9 to 3.8 us | 3.9 to 7.1 us | 4.5 to 8.3 us |
| paced 1 ms | 7.8 to 11.7 us | 12.6 to 27.9 us (one noisy round: 119 us) | 17.5 to 304 us |

Spike 3: p95 11 to 13 us back to back, 25 to 33 us paced. The shipped hand-off
is at least as fast as the spike's (it does less per call: no flow). It is
well under the 200 us mark of spike 3's pass criterion.

**Proxied requests**, latency at one connection (microseconds), best round
and median over the rounds, and the added p95 against `no-script` (second
repeat: 5 rounds of 4 s, load average 24 to 44):

| scenario | p50 median | p95 median | p95 best | added p95, median | added p95, best |
|---|---|---|---|---|---|
| no-script | 39 | 76 | 74 | 0 | 0 |
| five-unmatched | 45 | 100 | 76 | +23 | +2 |
| empty-1 | 52 | 106 | 92 | +29 | +18 |
| reads-headers | 55 | 106 | 95 | +29 | +21 |
| edits-header | 62 | 130 | 109 | +54 | +35 |
| edits-body | 60 | 114 | 86 | +38 | +12 |
| five-empty | 58 | 207 | 97 | +131 | +22 |
| five-edit | 74 | 137 | 129 | +61 | +55 |

First repeat (7 rounds of 4 s, load 19 to 48), added p95 median / best:
five-unmatched +4 / +7, empty-1 +46 / +23, reads-headers +32 / +28,
edits-header +151 / +53, edits-body +35 / +31, five-empty +20 / +20,
five-edit +82 / +55. The no-script p99 is 0.8 to 1.3 ms in every run (the
loaded machine, not the hooks: it is the same in every scenario).

A matching hook adds about 12 to 30 us at p50 (a round trip of 3 to 8 us
plus building the snapshot and the flow object) and about 20 to 55 us at
p95 in the best rounds. Five matching hooks on one flow cost little more
than one, because the five run in one hand-off on one flow object.

**Throughput at 50 connections**, requests per second (the same two
repeats; the best round of each scenario, then the median):

| scenario | best, 7 rounds | median, 7 rounds | best, 5 rounds | median, 5 rounds |
|---|---|---|---|---|
| no-script | 10,181 | 8,258 | 10,548 | 6,691 |
| five-unmatched | 9,048 | 6,418 | 9,633 | 5,101 |
| empty-1 | 10,154 | 8,346 | 10,398 | 8,014 |
| reads-headers | 10,535 | 8,928 | 10,001 | 7,942 |
| edits-header | 9,056 | 7,330 | 9,211 | 7,398 |
| edits-body | 9,751 | 4,806 | 10,485 | 8,238 |
| five-empty | 8,432 | 6,721 | 10,158 | 8,533 |
| five-edit | 7,794 | 7,088 | 8,877 | 6,159 |

The best rounds put `empty-1`, `reads-headers`, `edits-body` and
`five-empty` within 6 percent of `no-script` in one run or the other, and
`five-unmatched` 9 to 11 percent below; but the medians (which are the ones
that disagree with each other) show the noise is larger than any of these
gaps, and `five-unmatched` is below `empty-1`, which does strictly more
work, in the same runs. The ordering is noise. The CPU per request (process
CPU time over the 50-connection run, 4 s) was 168 us for `no-script`, 191 to
200 us for the three trivial hook scenarios and the unmatched one, 212 us for
`edits-body`, and 252 to 261 us for the two request-edit scenarios, with
about 20 percent spread between rounds of one scenario: also not precise,
and it includes the workers' idle spinning.

**CPU profile** (`perf record -F 499`, user space, 10 s at 50 connections,
one run per scenario; shares of samples):

| | no-script | five-unmatched | edits-header |
|---|---|---|---|
| Lua stage, hook table, filters, scope, noise class, mlua, Lua VM | 0.5 % | 1.0 % | 1.7 % |
| SQLite, rusqlite, the capture writer | 36 % | 36 % | 31 % |

In `edits-header`, an edit adds `idna::uts46` and `names::canonical::canonicalize`
(about 1 % together: the edited destination is canonicalised again for the
scope decision). The proxy's own CPU is dominated by the capture writes, not
by Lua.

**Instruction limiter** (`limiter_cost`, bare `mlua` against the limiter
installed, loop of integer arithmetic; two runs, same result):

| loop iterations (about 4 VM instructions each) | bare | limited | overhead |
|---|---|---|---|
| 10 (a tiny hook) | 69 to 75 ns | 140 to 155 ns | +70 to +80 ns |
| 250 (about 1,000 instructions) | 960 to 1,060 ns | 2.4 to 2.6 us | +147 to +148 % |
| 25,000 | 91 us | 228 to 231 us | +152 to +154 % |
| 250,000 (about 1 M instructions) | 873 to 909 us | 2.2 to 2.3 ms | +152 to +154 % |

### Against the acceptance criteria

1. **Non-matching hooks cost under 2 % throughput: met on the quiet
   machine** (section 11: -1.2 % at the median, +1.5 % CPU per request).
   What these loaded runs showed, kept as written: not shown by the
   throughput runs, and probably met. Five unmatched hooks cost 0.5
   percentage points of CPU samples in the profile (1.0 % against 0.5 % for
   the Lua stage, the filters, the scope and the noise class, with the
   machine's contention not in it), which is about 1 us of a 190 us request.
   Latency at one connection shows +4 to +23 us at the median p95 and +2 to +7
   us at the best. But throughput at 50 connections on this machine varies
   70 to 190 percent between rounds, so a 2 percent difference cannot be
   measured here and the best-round figure (9 to 11 percent below
   `no-script`) is noise of the same size. This criterion needs a re-run on
   a quiet machine to be closed; the profile says it will pass.
2. **One matching trivial hook, p95 added latency under 200 us: met.**
   `empty-1` adds +18 us (best round) and +29 to +46 us (median), `reads-headers`
   +21 to +32 us, `edits-header` +35 to +54 us (one noisy median: +151 us).
   Every scenario's best added p95 is under 60 us; the largest single median
   (+151 us, `edits-header`, first repeat; +131 us for `five-empty` in the
   second) is still under 200 us and comes from rounds with load above 40.
   Spike 3's own mark (round trip p95 200 us or less) holds with a wide margin
   (4 to 7 us back to back, 13 to 28 us paced).
3. **A number that misses gets a bone with the profile: nothing missed
   outright**, so no bone is filed for the two criteria. Two findings for
   the lead are below.

### Findings for the lead

- **The per-instruction limiter makes Lua code 2.5 times slower
  (+150 %).** Lua 5.4 runs every instruction through its
  slow path once any count hook is set, so the hook every 1,000 instructions
  costs about 1.4 ns on every instruction, not 1 hit in 1,000. For hooks of
  tens of instructions (what hooks mostly are) the cost is a fixed 70 to
  80 ns a call: nothing. A CPU-bound hook is about 2.5 times slower than it
  needs to be: 10 M instructions (the default budget) take 9 ms bare and
  about 23 ms limited, which is under the 100 ms deadline either way. Spike
  3 left the limiter on and measured only tiny hooks, so this was not seen
  there. Options, none urgent: leave it (the deadline already bounds a
  hook, and the budget is a second guard), raise `INSTRUCTION_STEP` (does
  not help: the slow path is per instruction, not per hit), or make the
  instruction budget optional per script. Worth a decision before bn-s57n and
  bn-2nel put more hooks on the same thread. No bone filed; say if you want
  one.
- **The proxied path is bound by capture, not Lua.** About a third of the
  CPU is SQLite and the writer; the whole Lua side is 0.5 to 2 %. If hook
  throughput ever matters, the profile says to look at the writer first.
- **A request edit costs about 90 us of CPU more than a header read** in
  the CPU column (261 against 200 us), and the profile shows part of it in
  IDNA canonicalisation of the destination on every edited request (about
  1 % of CPU). A cache or a skip for an unchanged host would remove it. Not
  done: a measurement bone does not tune production code.
- The stage builds a full flow snapshot (a clone of the request, the
  connection facts, the scope and noise class) before it evaluates the
  hook filters, so a flow with unmatched hooks still pays the snapshot and
  buffers the body (`wants_request_body`). It is cheap today (0.5 points),
  but a host or method filter could be answered without a snapshot.

### Where this is not comparable with spike 3

- The spike built a flow table (method, URL, 4 headers) and appended a
  header in Lua; the round-trip test sends an empty call with no flow. The
  real flow object cost is in the proxied numbers, not the round trip.
- The spike ran one task spawned with `Cx::spawn`; the benchmark runs the
  loop in the `block_on` root task on a 4-worker runtime.
- The spike's load average was about 2.5; these runs were at 13 to 59.
- The spike had no proxy: the proxied numbers are new and include the
  capture writer, the relay and the pass and scope decisions.
