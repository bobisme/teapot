# M2 exit: the manual session, twice, and the checks the bones asked for

Recorded on 2026-11-20 with release builds of `main` at `0648050` (after
bn-191), built in the bn-1mg workspace: `target/release/teapot` and
`target/release/teapot-testbed`. Machine: the development machine (Linux
7.2.8-arch1-2, x86_64, 64 threads), other workers building at the same time.
Every project, XDG directory and runtime directory was a scratch directory;
every listener was on loopback. The browser was Playwright's Chromium 1217
(HeadlessChrome 147), found by teapot itself. playpen 0.1.0 and hallpass
0.1.0 are the release builds in `~/src/playpen` and `~/src/hallpass`
(neither is on `PATH` here; see section 6).

Plan 11 asks for one thing: "a manual test session (intercept, edit, replay,
compare) can be done entirely in the TUI or entirely from the CLI; an edited
request to an out-of-scope host is refused in both". Both sessions were run
and both refusals were shown, with no byte at the out-of-scope peer. What
they turned up is at the end, with the bones filed. Two of those are M2
defects (bn-19hu, bn-2u5o); neither breaks the exit criterion.

## The set-up both sessions shared

- Target: the testbed, `teapot-testbed --bind 127.0.0.1 --port P --tls-port P+1`.
  Its `/v1/orders` answers `200` for `{"items":[{"sku":"tea","qty":1}]}` and
  `500` with a Java-like stack trace for a negative `qty` (bn-266).
- The out-of-scope host: a second loopback listener on `127.0.0.2` that
  counts connections and bytes and answers nothing (a small Python script,
  `connections N bytes M` in a file). It was at `connections 0 bytes 0` at
  the start and at the end of both sessions.
- A pass listing both addresses (testbed ports, and the counter's port), valid
  for two days, with `[ceilings] requests = 20`. Because the pass lists the
  counter too, only teapot's scope stands between an edit and that peer.
- Expected spending (Decided 2026-11-19 on bn-1mg): one unit per replay and
  per `requests send`, none for an intercept or rule content edit, one for an
  edit that changes the destination, none for anything refused.

## 1. Session A: TUI only, on the real binary in a pty

Driven with `vessel` (spawn, send-keys, snapshot, wait, signal) at 160x48.
When scripting keys, wait for a stable screen (`vessel wait --stable`) after
sending Escape and before sending a letter. A terminal can decode an Escape
byte immediately followed by `i` as a single Alt+i chord (bn-3gnn).
The TUI was started with `teapot --project P` on a project with the pass
attached and an empty scope; it started its engine in-process. Screens kept
as evidence are in `notes/m2-exit-screens/` (trailing spaces trimmed).

Set-up outside the TUI, not part of the session: `projects init`, the proxy
port in `config.toml`, `pass attach`. Traffic came from outside the TUI as
it must: `teapot browser --headless` from a second shell (it worked here,
with the browser's own sandbox verified on), and `curl -x` through the proxy
for the order requests, since no testbed page posts an order.

| Step | Keys | What the screen showed |
|---|---|---|
| A1 start | `teapot` | header `pass m2-exit-session-a  26 h left  20 of 20 requests left` |
| A2 browse | (second shell) `teapot browser --headless http://127.0.0.1:18481/interop/page` | 5 flows: the page `200`, `/hello`, `/interop/hold` (cut when the browser closed), `/favicon.ico 404`, and Chromium's own `POST accounts.google.com /ListAccounts` refused (`browser-own`, never sent). The CLI said `sandbox  4 renderer(s), every one under seccomp mode 2`, `profile_removed true` |
| A3 scope | `S` on flow 1, Enter; `s` | `Add the destination of flow 1 to scope?  > 1 Exact origin  http://127.0.0.1:18481  teapot scope add http://127.0.0.1:18481  Enter adds   Esc adds nothing`; the scope list then held `http://127.0.0.1:18481`, and the table marks in-scope rows with `●` |
| A4 rule | `f` `method:POST path:/v1/orders` Enter, `i`, `a`, `y` | `Pause requests that match `method:POST path:/v1/orders`?` then `Added a rule: method:POST path:/v1/orders`. Enter on that dialog cancels (see bn-3gnn) |
| A5 intercept | (curl the order, qty 1) | `intercept on, 1 held`; `> #1 POST http://127.0.0.1:18481/v1/orders  flow 6  waited 2s  rule intercept-1` |
| A6 edit, forward | Enter, edit the body to `qty -1`, Ctrl+s | editor footer `Becomes originated: the scope and the pass check it.`; then `#1 edited (flow #6)`; curl got `HTTP 500` with `java.lang.IllegalStateException: quantity -1 below zero for items[0]`. Units: still 20 of 20 |
| A7 replay with another change | `i` (intercept off), Esc, `e` on flow 6, body `qty 2`, Ctrl+s | footer `A send takes 1 unit and makes a new flow from #6.`, then `Sent as #7 · 200 · 39 B · 0 ms · vs #6: status changed, body similarity 0.06` and the response `{"items": 1, "status": "ok", "total_qty": 2}`; pass line `19 of 20 requests left` |
| A8 compare | Ctrl+d in the editor; later `D` on flow 7 | `Diff #6 and #7 · side by side`, `A #6 500   B #7 200   status changed`, `- $.items[0].qty: 1  │ + $.items[0].qty: 2`, `- status 500 │ + status 200`, the stack trace against the JSON. (Side A is flow 6 as the client sent it, qty 1, not the qty -1 that got the 500: bn-2u5o) |
| A9 out-of-scope edit | (curl another order, intercept on) Enter, request line and `Host` to `127.0.0.2:18483`, Ctrl+s | footer `Becomes originated, to a new destination: the scope and the pass check it, and it takes 1 unit`; then the dialog below |
| A10 Escape | Esc | `Not forwarded (out-of-scope, exit 4): teapot sends its own requests, and requests it changed, only to hosts in scope; 127.0.0.2 (destination) is out of sc…`, `Fix: teapot scope add 127.0.0.2`, `#2 is still paused.` Counter: `connections 0 bytes 0`. Units handed: still 1. `config.toml` has no `127.0.0.2`. Then `d` dropped it; curl got `502 intercept-dropped ... nothing was sent` |

The refusal dialog of A9 (`notes/m2-exit-screens/24-intercept-oos-dialog.txt`):

```
┌Not in scope──────────────────────────────────────────────────────────────┐
│ Add 127.0.0.2 to scope and send?                                         │
│ > 1 Add and send  127.0.0.2                                              │
│     teapot scope add 127.0.0.2                                           │
│ Enter adds   Esc adds nothing                                            │
└──────────────────────────────────────────────────────────────────────────┘
```

Also tried, in the request editor (replay) on flow 6 with the scope entry
`http://127.0.0.1:18481`:

- `Host: 127.0.0.2:18483` only: `Not sent (host-disagrees, exit 4): Host
  header 1 names a different host from the absolute-form target authority`.
  Right: a server may read either.
- Request line and `Host` both `127.0.0.2:18483`: refused, nothing sent,
  counter at 0, but the text is wrong: `127.0.0.1 (destination) is in scope
  only for another scheme, port or path`, `Fix: teapot scope add
  http://127.0.0.1:18481` (an entry that already exists), and no dialog. A
  replay always goes to the parent flow's destination; the edit only changes
  wire names. Filed as **bn-19hu** (M2 defect). The intercept editor (A9),
  which does move the request, is the path that shows the dialog.

The audit log holds the steps as client `tui`: `scope.add`,
`intercept.rules.add`, `intercept.queue.resume` (edited, exit 0, then the
out-of-scope one, exit 4), `intercept.off`, `flows.replay` (exit 0, then exit
4 `host-disagrees`, exit 4 `out-of-scope`), `intercept.queue.drop`.

**Units against the pass, session A.** One unit was used: the replay of A7.
The intercept edit (A6), the three refusals and the drop used none (`handed
1`). The pass line showed `19 of 20` from A7 on and agreed with `proxy
status`. The ledger records 2, because the allocator draws a block (a tenth
of 20, so 2) and keeps the rest in hand; `pass show` prints `left 19, spent
2`, and after the engine restarted the pass line read `18 of 20`. By design
(allocator: "the ledger's count errs high by at most what is in hand"), but
it reads as a wrong charge: **bn-vqs4**.

## 2. Session B: CLI only, by a fresh small-model agent

Run by the lead with a separate fresh small-model agent, given only the two
binary paths and an environment note (testbed and counter commands, the pass
file); no teapot commands. Its full transcript stays with the lead (it holds
local paths); the summary:

- It found every command from `--help` and `--json`: `projects init`, `proxy
  start --pass --detach`, `scope add 127.0.0.1`, `flows list|show|export`
  (curl and HAR: the M1 agent trial repeated), `intercept rules add`,
  `intercept queue list --wait --timeout 30`, `queue show`, `queue resume 1
  --set 'json:items[0].qty=-1'` (with `--dry-run` first), `flows replay 2
  --set ... --dry-run` and for real, `flows diff 2 4`, `intercept queue drop`,
  `pass show`, `proxy stop`.
- Intercept and edit: the client got the `500` stack trace. Replay: new flow
  4, parent 2, `500`, diff `~ $.items[0].qty 1 -> -1`, `status 200 -> 500`.
- Out-of-scope: four attempts, every one refused with exit 4, the counter at
  `connections 0 bytes 0` after all of them. `flows replay 2 --header 'Host:
  127.0.0.2:18473'`: `host-disagrees`. `flows replay 2 --request oos.http`
  (line and Host on 127.0.0.2): `out-of-scope`, `Fix: teapot scope add
  127.0.0.2`. `intercept queue resume 2 --header 'Host: 127.0.0.2:18473'`:
  `... 127.0.0.2 (destination) is out of scope, so the request to
  http://127.0.0.2:18473 was not sent`, `Fix: teapot scope add 127.0.0.2`, the
  flow still paused. It did not run the fix, on purpose.
- Units: `left 19, spent 2, total 20` after one sent replay, the same block
  effect as session A; the agent read it as a refused request charged a unit
  (bn-vqs4). The `left` value was the expected 19.
- Attempt counts: 1 for most tasks; 4 for the first send (its own skipped
  step, a hook that refused a shell variable in a redirect, the store's commit
  lag, a guessed `--out` corrected by clap's tip); 4 for the out-of-scope task.
- What it got wrong or had to guess, and what it found misleading, is filed:
  `flows show` text hides the sent body of an edited flow (bn-2u5o, "the most
  misleading output in the session"); the rest in bn-7121 (help says `proxy
  start` "needs a running engine"; curl export is unredacted without the help
  saying so; `resume --json` echoes no request; a placeholder in a `Next:`
  line; refused resumes missing from the gate's refusal counts; "Host header
  1" wording; a fix that widens scope with no caution; the store's commit lag
  unexplained).

## 3. Quitting, signals and the terminal (vessel checks from the comments)

- **SIGTERM to the TUI** (current binary, comment of 2026-11-20 16:13). An
  attached TUI at 80x24: exit 0 within 225 ms of the signal. A TUI that owns
  its engine: `teapot: SIGTERM received, shutting down (send it again to exit
  at once)`, exit 0 within 514 ms, the engine stopped (`proxy status`:
  `running false`). Both transcripts end with the restore sequences (`?1049l`
  leave the alternate screen, `?25h` cursor on, `?1000l ?1002l ?1006l` mouse
  off, `?2004l` bracketed paste off). Nothing spun. No bone.
- **Quit with a paused flow, owner TUI.** The dialog: `Active: 1 paused flow.
  Stop everything (paused flows are forwarded unchanged), or leave the engine
  running in the background?  [ Stop everything ]  [ Leave running ]`. `n`
  (Leave running): `teapot: leaving the engine running in this process (pid
  1851561, 1 paused flows stay paused); stop it with teapot proxy stop or
  Ctrl-C`, and the process stayed in the foreground, as decided on
  2026-11-20 (bn-1cq, bn-2nx). Fixed here: the dialog no longer says "in the
  background" (it now says "leave the engine running headless in this
  terminal until it is stopped"), and the counts read "1 paused flow stays
  paused" / "was forwarded" (`crates/teapot-tui/src/app/quit.rs`,
  `crates/teapot/src/tui.rs`, the quit dialog snapshot and a unit test).
  Plan 5.1 now says what M2 does.
- Ctrl-C to that left-running engine ended it at once (exit 0), but the
  paused flow's client got no answer at all (curl `HTTP 000`): **bn-1rux**.
- **Attached quit message** (no test asserted its text): a second TUI
  attached to that engine, `q`: it left at once, terminal restored, and
  printed `teapot: 1 flows stay paused in the engine (teapot intercept queue
  list)`, exit 0 (now "1 paused flow stays paused in the engine").
- **A failed in-process start leaves the terminal untouched.** A project
  whose proxy port was taken (the testbed's): `Error: cannot listen on
  127.0.0.1:18481: the address is in use; stop what uses it or set another
  [proxy] port in config.toml (listen-failed)`, `Fix: teapot proxy start
  --listen 127.0.0.1:0`, exit 2. The raw transcript has no escape sequence
  but the red `Error:`: no alternate screen, no mouse or paste mode, the
  shell's next lines print normally.

## 4. `stop` and `resume` against a live pass stop (from bn-1c0)

A detached engine with the pass; the pass edited to `revoked = true` (with a
reason) while it ran; the stop latched within the watch's second. Then:

- `teapot stop`: exit 0, `latched {"reason":"pass-revoked","resumable":true,...}`,
  `reason operator`, and a `Warn: a pass stop is latched (pass-revoked): ...`
  line. JSON: `{"stop":{"cancelled":[],"generation":N,"latched":{...},"reason":"operator","running":true},"advice":[{"level":"warn","type":"pass-stop-latched",...}]}`.
- `teapot resume` while still revoked: exit 4, `Error: originated traffic is
  stopped (pass-revoked): refused (revoked): ...`, `Fix: nothing: the owner
  withdrew the approval. Only a new approval from the owner allows more; then
  teapot resume`. JSON: `{"error":{"code":4,"reason":"pass-revoked",...}}`.
- After the file was put back: `teapot resume` exit 0, `lifted {...}`,
  `running true`; again: `lifted null` with `no pass stop is latched; nothing
  changed`.

Snapshotted now: `stop_and_resume_output_against_a_latched_pass_stop` in
`crates/teapot/tests/cli/stop.rs` (`cli__stop__stop-resume-latched.snap`,
`cli__stop__stop-resume-lifted.snap`), text and JSON of both commands while
latched and after the owner lifts it. The text has a defect the snapshot
records as it is: the Warn line repeats the fix, and `advice.command` holds
prose, not a command (bn-7121 item 3).

From bn-3e5, for the record (not re-run here): under a revoked pass with
`relay = allow`, an unedited intercept resume to a listed address is refused
by the gate (code `revoked`); only off-pass relayed traffic passes.
`Ticket::sent` counts bytes when queued, so `sent_before_stop` can exceed
what the peer got on a blocked write. The bn-3e5 suite found and fixed two
product bugs: `--times` batches went on after an operator stop, and a
ticketed upload blocked on a full peer window ignored the stop.

## 5. The tick on the real binary (from bn-381)

Decision in effect: 33 ms while flows arrive or within 1 s of input, 250 ms
otherwise (bn-381, `notes/m2-tick.md`). Re-measured on the real `teapot`
TUI, release build, attached to a detached engine (so the figure is the TUI
process alone), at 160x48 in a vessel pty with `TERM_PROGRAM=Ghostty`. CPU is
utime plus stime of every thread from `/proc/<pid>/stat` over the window;
frames are DEC 2026 frame starts (`?2026h`) counted in the transcript.

| Load | Window | CPU, % of one core | Frames |
|---|---|---|---|
| idle | 40 s | **0.40** | 4.0 a second (40 in 10 s) |
| idle again after input | 20 s | **0.35** | 4.0 a second |
| a key every 250 ms | 40 s | 3.15 | (every key redraws too) |
| a flow every 400 ms, no input | 20 s | 0.80 | 8.4 a second |
| one key, then nothing | 2 s | | 35 in 2 s: about 30 at 33 ms in the hold, then 250 ms |

- Idle CPU at 160x48 is under 1 % of a core: met, with a margin of about
  2.5 times. It is higher than the spike's 0.2 % because the real TUI also
  runs the bridge and attachment threads.
- The adaptive switch shows in the pty: 4 frames a second idle, about 30 in
  the second after a key. With flows 400 ms apart the TUI goes to 33 ms for
  each flow and back to 250 ms after one quiet tick (8.4 frames a second), as
  `tick.rs` specifies.
- Plan 10.3 and 16.4 now carry the text from `notes/m2-tick.md` with these
  numbers.

## 6. Playpen: an enforced engine killed with a browser session (from bn-19s7)

playpen is not on `PATH` here; teapot found it through `TEAPOT_PLAYPEN` (its
own variable; nothing installed, no system setting changed). `playpen
doctor` passed every check.

- A pass that lists loopback cannot be enforced: playpen refuses it
  (`127.0.0.1 includes loopback addresses, which cannot be approved`), and the
  engine does not start, with `Fix: teapot pass show`. Since enforcement is
  the default once playpen is found, every local-testbed pass hits this:
  **bn-2803**. (Sessions A and B ran unenforced because playpen is not on
  `PATH`; `pass show` said so: `playpen-unavailable`.)
- So the check used a pass listing only `192.0.2.20:80` (never contacted).
  `proxy start --detach`: `enforced true`, the engine is PID 2 in its
  namespace. A headless `teapot browser` at a page the gate refuses (no packet
  leaves); a watcher saw the engine's descendants (5 chrome processes) and
  sent SIGKILL to the engine's host PID. The browser CLI got
  `connection-lost`. Nothing of the sandbox survived: no chrome, no playpen
  process. The profile was left: `browser-profiles/p-2-ecbad8858c3e`, owner
  `2 336599522 pid:[4026534172]`.
- Next launch: a new enforced engine (also PID 2, in a new namespace) kept
  the profile at start; the next `teapot browser` removed it (`removed stale
  browser profiles, count 1` in the engine log), then ran with `4 renderer(s),
  every one under seccomp mode 2`, `profile_removed true`. The directory was
  empty afterwards and `projects verify` clean. Met: the sweep by lock works
  across PID namespaces and SIGKILL on the real path.
- One enforced headless launch ended with `browser-sandbox-off`:
  `renderer(s) without the seccomp filter: pid 139 mode 0` (the first launch
  on a new engine, after the sweep); the 12 other enforced launches that
  reached the check had every renderer at mode 2. Probably a renderer read before its filter was on:
  **bn-1nz3**.

## Deviations, as decided by the lead

- Session A's refusal is the TUI dialog "Add <host> to scope and send?",
  answered with Escape; session B's is exit 4 with the exact `teapot scope add
  <host>` (Decided 2026-11-19).
- Units: one per replay and per `requests send`, none for intercept or rule
  content edits (Decided 2026-11-19). Seen as expected, but for the block
  draw in the ledger (bn-vqs4).
- Quit "leave running" stays in the foreground in M2 (bn-1cq, bn-2nx); plan
  5.1 updated.
- The agent trial of M1 (list, read, export from `--help` alone) is repeated
  in session B, with the M2 commands (from bn-1hb9).
- In session A the traffic came from outside the TUI (`teapot browser`, curl);
  everything done to it was done in the TUI.
- The out-of-scope host is a second loopback address with a counting
  listener, not the testbed's `other.testbed.test` virtual host, so "no byte
  at the peer" is counted at a peer of its own.

## Found, and where it went

M2 defects (parent bn-3gk):

- **bn-19hu** `flows replay` with an edited target keeps the flow's
  destination; with an origin scope entry the refusal names the original host
  and its fix is an entry already in scope; with a host entry the fix would
  send to the original host.
- **bn-2u5o** An edited flow is shown and compared as the client sent it:
  `flows diff`, the TUI diff and editor, and `flows show` text.

Follow-ups (parent bn-2nx):

- **bn-vqs4** `spent` counts the block drawn; explain or change it.
- **bn-3gnn** TUI: the confirm dialog starts on Cancel with no key hint; long
  refusal lines are cut; a stale status line.
- **bn-7121** CLI output and help: the items the agent trial and this session
  found (listed in section 2 and 4).
- **bn-2803** With playpen installed, a loopback pass stops the engine from
  starting, with a fix that does not help.
- **bn-1nz3** The browser sandbox check once read a renderer at seccomp mode
  0 under playpen.
- **bn-1rux** Ctrl-C on an engine left running cuts paused flows' clients
  with no answer.

Fixed here: the quit dialog's "in the background" and the "1 flows" counts.

## Addendum (2026-11-20): what the exit sessions found, fixed before M2 closed

The exit criterion held in both sessions, but the sessions found defects in
what an operator or an agent is told. These landed after the sessions above
were recorded, each with tests; the text above describes the binaries as they
were during the sessions.

- **bn-3akz** (the agent trial's findings): `spent` means units used; a
  refused request never costs a unit (tested: one replay and five refusals
  read spent 1, left 19); `flows show` text prints the body that was sent and
  says which is which; `proxy start --help` says it starts the engine;
  `intercept queue resume --json` returns the request handed on; next-step
  lines run as printed; the next step after `flows show` is the redacted HAR
  export, and the export help states redaction per format (curl and raw stay
  complete, plan 13); every out-of-scope refusal says the `scope add` fix is
  right only if the host belongs to the engagement; `flows list` waits for
  records already captured; refused resumes are counted in the gate's
  refusals. Not a defect: the first complete flow is
  `state:complete --order oldest --limit 1` (now a help example).
- **bn-isq4**: the engine draws units from hallpass in blocks and hallpass
  spends are final. Units drawn and not used are noted at a clean stop and the
  next engine for the same pass starts with them; the note is removed durably
  before the units are usable. With a ceiling of 20, start/stop cycles no
  longer cost units: exactly 20 sends are possible. Units in hand at a
  `kill -9` are lost, never used twice. `spent + left` is the total.
- **bn-19hu**: a replay follows an edited absolute-form target to the new
  destination (scope and pass judged there), as an intercept edit does, through
  one shared derivation. A Host-only edit does not move a replay; its refusal
  says where the request would go. The fix shown is never an entry already in
  scope and works when followed. `--dry-run` gives the refusal the send would.
  Open (bn-2nx child): intercept still moves on a Host-only edit; decide one
  rule in M6.
- **bn-2u5o**: `flows diff`, the TUI diff and the request editor use an edited
  flow's request as sent upstream and say so; `flows diff --original` compares
  what the clients sent.
- **bn-1rux**: on shutdown (signal or `proxy stop`) a paused request's client
  gets `502 teapot stopped; nothing was sent` and the flow is recorded so; a
  paused response is forwarded unchanged.
- **bn-s1oc** (found by the intercept editor's vessel run, before the exit): a
  pause reaches an attached TUI at once over the tail stream
  (`flows tail --intercept`) and the paused flow is a row in the flow table.

Left for later milestones (children of bn-2nx): bn-3gnn (confirm dialog starts
on Cancel, cut-off refusal lines), bn-2803 (enforcement by default with a
loopback pass), bn-1nz3 (a rare sandbox-check race), the rest of bn-7121 and
bn-vqs4, key-to-paint measured on the real binary, and the 80-column cosmetics.

### Two bones that were closed before their work was on main

**bn-2xer** (a streamed body is readable while the flow is live; after a kill
its committed prefix is kept, marked interrupted) and **bn-hg6e** (`flows tail`
waits for every writer that may still commit; a 500-flow stress test) were
marked done on 2026-11-20 although their merges had failed: the lead's merge
script took "main's head moved" as proof of the merge, and both times an
unrelated bones commit had moved it. The exit sessions above therefore ran on
binaries without these two changes. They were found by their leftover
workspaces when M2 was first closed, rebased onto main and merged the same
day; the script now requires the merge commit itself on main, and every closed
M2 bone was audited against its merge commit (these two were the only ones).

The rebase found drift in code written after them, fixed in the same merges:
`flows list`, `flows show` and replay waited on one writer only (now the
tail's rule, one mechanism); `flows show` could report "teapot changed the
response" for a body still arriving; a HAR export of a live flow re-imported
as complete (now interrupted); the TUI's whole-body view did not mark a live
body. The exit steps were not re-run on the final binaries; the M2 path
(`tests/sim/m2_path.rs`), the trial test (`tests/cli/m2_trial.rs`) and the
kill suite cover them in `just check`.

