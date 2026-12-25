# Troubleshooting

Start with `teapot doctor` to inspect the installation, runtime directory and
project status. The report names its checks and suggests fixes. The
housekeeping guide covers configuration, CA maintenance and backups.

```sh
teapot guide refused
teapot guide housekeeping
teapot doctor --help
```

A running scan that has sent nothing for 30 seconds says why in `teapot scan
status`. The `waiting` field gives the idle time and what its requests wait
on, for example a timing hold that drains the host. `scan start --wait`
adds "nothing sent for N s" to its progress line.

## The engine is busy or unresponsive

A command that ends with exit 2 and the reason `engine-busy` reached an
engine that did not answer in time. The engine may only be slow. The message
gives the time teapot waited, and says one of three things:

- No answer on the control socket: the command was not sent.
- The engine did not take the whole request: the command did not run.
- The request was sent, so its outcome is unknown: the command may have run,
  or may still run. Look at the state it changes before you run it again.

`teapot proxy status` says whether the engine answers now.

`teapot proxy start --detach` waits up to 60 seconds for the engine it
started. If the start fails, it stops that engine, and the message says so.
If another engine still runs for the project, the message gives its process
ID.

## The engine stopped because its store is gone

An engine whose `.teapot` directory or `project.db` is deleted, renamed or
replaced stops itself within a few seconds. It cuts the requests it is
sending and ends with exit 2 and the reason `store-gone`. The message says
which of the two was removed or replaced; it is on standard error, in the
engine log and on the screen of an attached TUI. What the engine captured
after that moment is not kept. Moving the whole project directory does not
stop it (see the next section), and neither does a missing `.teapot/lock`
alone.

To go on, put the store back or accept the new one, then run `teapot proxy
start`. Stop the engine (`teapot proxy stop`) before you replace a store,
for example with a backup. The engine does not write captured traffic or its
own files into a store that took the place of its own. In the seconds before
it stops, though, a command that changes the configuration changes the
`config.toml` that is there then, and `teapot proxy capture resume` goes on
in the store that is there then.

Three limits remain. While `.teapot` cannot be read, for example after a
`chmod`, the engine cannot tell whether its store is still there: it logs
that once and goes on, within its pass and the pass's window, until the
directory is readable again or you end the process. In an enforced run,
Playpen writes its own report by path, so a copy of the project put at the
old path during the run, with that run's `playpen-*` directory in its
`.teapot`, can get that report. And at its end the engine looks at its store
once more before it writes its last note or an enforced run's report. If
`project.db` alone is replaced in the short time between that look and the
write, the note or report can end up beside the new `project.db`.

## The project was moved while its engine runs

The engine goes on with the directory it holds and captures into it. But most
commands work by path, and the path the engine started with now names nothing,
or a copy. So the engine refuses them, queries too, with exit 2 and the reason
`project-moved`. The message names both places, and the fix is the command
that stops the engine: `teapot proxy stop --project <where-it-is-now>`. Then
start it there with `teapot proxy start --project <where-it-is-now>`.

These still work: `proxy status`, `proxy stop`, `stop`, `version`, `clients
list`, and `intercept queue list`, `show` and `drop`. `resume` and `intercept
queue resume` are refused, since they can read files by path: a stop of the
pass stays in force, and a paused flow stays paused until you drop it or stop
the engine. Commands given the old path do not reach this engine: they work on
what is at that path. Moving the project back also ends the refusals.

A pass inside the project moves with it: the engine goes on checking the file
in the directory it holds, so revoke or edit that one. A copy of it at the old
path changes nothing in that check. Links inside the project are followed at
each check. An absolute link to the project's old path would lead to the copy,
so such a pass counts as unreadable once the project moved, and originated
traffic stops. Request units are charged the same way: to the ledger beside
the pass in the directory the engine holds, never to a copy's, and also when
nothing is at the old path. If that ledger cannot be written, the request is
refused and nothing is sent. A pass counts as inside when its path leads into
the project: as written, through a link, or with a `..`. A pass outside the
project is read and charged by its path, and an enforced engine gets its pass
from its launcher, as before.

So is a pass whose path leads through a bind mount of the project itself. The
mount stays with the project, so the right ledger is charged for as long as it
is mounted. If you remove it while the engine runs, originated requests are
refused, and if you put a copy with an identical pass in its place, the copy's
ledger is charged. Give the pass by its path in the project, not through the
mount.

The check is made when a command starts. A command, job or script that was
already running when the project moved goes on, and can still read or change
what is at the old path; so can one that starts at the very moment of the
move. If the old path cannot be examined, the engine does not take the project
for moved. An engine never removes a project directory, in any of these cases.

## The project's file system does not answer

When the project is on a network mount whose server is gone, every read and
write there can wait for good. An engine told to stop (`teapot proxy stop`,
a signal) still closes its connections first: it cuts the requests it is
sending, its jobs and its browser sessions, and starts no more. Then it waits
for the disk, within two limits:

- After 10 seconds it stops waiting for its disk monitor, logs that the
  project's file system does not answer, and goes on.
- After 5 minutes without any progress it exits with status 2. The reason is
  on standard error and in the engine log, if they can still be written.
  Every record and every body file (at most 20 MiB) that is written starts the
  5 minutes anew, and so does every part of a command that still runs (a
  backup, a check of the project, a long query). A disk that is slow but works
  keeps its time.

One commit or one checkpoint of the project database is a single step, up to
a few hundred MiB when many bodies ended at once, and so is one sync of a file:
a body, or the database copy of a backup. The engine cannot tell one such step
that takes longer than 5 minutes from a disk that does not answer.

If the engine exits this way, everything it captured since the last commit is
lost: what was waiting in memory (up to 64 MiB) and the batch being written,
with all the bodies that ended in it. That batch has no limit in bytes; with
many large bodies it can be gigabytes. A backup that was still running is not
complete: delete it. The note of request units that were drawn from a pass and
not used is lost too. The next engine opens the store as after a crash.

`teapot proxy stop` gives up after 30 seconds (`--timeout`) with exit 2 and
the reason `engine-stop-timeout`; the engine goes on ending. A second SIGINT
or SIGTERM ends it at once, with the same loss. If the system does not let go
of a thread that waits for the mount, the process stays until the mount
answers or is unmounted (`umount -f` or `umount -l`).

## Findings missing from 0.2.1 and earlier

teapot up to and including 0.2.1 ran the passive checks and lead rules on a
flow once, as soon as its response head was in. If the body ended later (a
slow or large page, a stream, a request held at intercept), the checks that
read the body saw none and counted the flow as clean. Nothing said so. Later
versions judge such a flow again when it ends, but they do not go back to the
flows an older engine had already passed.

To check those flows, start the engine and run
`teapot scan start --passive "host:HOST" --wait`, then `teapot findings list`.
It runs the passive checks over the stored history of the host and sends
nothing.

This does not bring back everything:

- Lead rules do not run in a passive scan, so leads from such bodies stay
  missing. Request the page again through the proxy to have them run.
- `csrf.form-no-token` follows a host's cookies in the order they were set. On
  old flows it mostly gives coverage, not findings.
- A flow whose body was never stored, or was deleted, has nothing to check.

## The engine log

An engine started with `teapot proxy start --detach` or `teapot demo
--detach` has no terminal, so it writes a log file. `teapot proxy status`
shows the path as `health.log.file.path` (in `--json`, and in the text
summary), whether it can be written as `health.log.file.state`, and the
number of lines it could not write as `health.log.file.dropped_lines`.

```sh
teapot proxy status
```

In the JSON record the path is `proxy.health.log.file.path`.

The file is `engine-<pid>-<nonce>.log` in `$XDG_STATE_HOME/teapot/logs/`
(`~/.local/state/teapot/logs/` by default), one file for each detached
engine. It is private (mode 0600). It holds one JSON object for each log
line the engine writes (`timestamp`, `level`, `target`, `message` and
fields), and nothing else: the engine's logger is the only writer. Every
line is cleaned first: control characters are escaped, and a secret the
engine registered (the `proxy setup` secret, for example) is masked. A panic
is logged too. The file stays after the engine stops. A foreground `teapot
proxy start` writes `<project-id>.log` in the same directory and to standard
error.

What teapot prints while a detached engine starts (the listener, the
project path) is not in the log. It goes to a capture file that the start
reads, shows in the error if the start fails, and removes. What it shows is
the last lines only, at most 8 KiB, and each line is masked like a log line:
control characters are written out and every registered secret is hidden.
The engine masks each line before it leaves its own process, since only the
engine knows the secrets it registered; the start masks it again with its
own. A secret the engine printed before it registered it is not hidden. A
line longer than 8 KiB is left out. The 8 KiB only limits what is shown: the
start's exit code and error class come from the engine's own exit status and
refusal, the last thing the engine said, which is read whole up to 64 KiB
(masked the same way) however much it said before. A refusal
longer than that is not shown at all (`startup-refusal-withheld`), and the exit
code and class stay the engine's. Once the engine has started, its standard
error is `/dev/null`. If a start fails, run `teapot proxy start` in the
foreground to see everything.

A program a detached engine starts (the browser it probes or launches, a
`playpen` check) gets none of the engine's markers (`TEAPOT_ENGINE_LOG`,
`TEAPOT_DETACHED`, `TEAPOT_ENGINE_INSTANCE`, `TEAPOT_STARTED_BY_TUI`) and, for a probe, `/dev/null` as
standard input. So a teapot started by such a program is not taken for that
engine and does not fail on the engine's lock.

The log is bounded. One file holds at most `[log] max-file-kib` (10 MiB by
default). When it is full, it becomes `.1`, `.1` becomes `.2`, and so on, up
to `[log] keep-files` rotated files (3 by default), and the oldest is
removed. If a line cannot be written (disk full, no permission), the line is
dropped and counted in `dropped_lines`; the engine goes on. In place of a line
longer than 1 MiB, or than one file, the log has a `WARN` line with its length
(`line_bytes`) and how it began (`start`, at most 8 KiB).

The log never holds up the engine. Lines wait in memory for one thread that
writes them, at most 8192 lines and 4 MiB; `health.log.file.queued_lines` is
how many wait now. If the file system does not answer (a dead network mount),
lines past that bound are dropped and counted too. `health.log.file.state` is:

- `ok`: the last write worked;
- `failing`: the last write failed;
- `stuck`: a write has not come back for 5 seconds or more. `stuck_secs` (in
  `--json`) says for how long.

Once the log can be written again, a `WARN` line in the place of the missing
lines says how many there were (`lost_lines`) and when (`first_lost`,
`last_lost`). An engine that ends waits at most 2 seconds for its last lines.

Next to the log
is `engine-<pid>-<nonce>.lock`, which the engine holds locked for as long as
it lives. A set of files whose lock is not held belongs to a dead engine.
The sets of the 5 newest dead engines are kept; a detached start (also one
that fails, such as a port another program holds), and a detached engine that
stops cleanly, remove the older ones. Files from older
builds (no lock) count as dead. See [limits](limits.md).

When a request waits for a turn on a host for more than 30 seconds, the
engine logs one `WARN` line for that wait, for example:

```json
{"level":"WARN","target":"teapot_engine::jobs::lanes","job":"3","lane":"turn","waited_secs":30,"cause":"its slots are all in use (4 in flight)","message":"a request of job 3 has waited 30 s for a turn: its slots are all in use (4 in flight) (this is logged once for this wait; another line says when it ends)"}
```

`job` is the job's id, `lane` is `turn`, `probe` or `hold`, and `cause` is
what it waits on: the host's slots, `[jobs] max-concurrency`, its rate, a
timing hold that drains the host, or a timing probe still in flight. It is
the same text as `waiting` in `teapot scan status`, which also names the
host. The log does not: a host name is logged only at `debug`, in a line
beside each of these. The line is not repeated for the same wait. When the
wait ends later, one `INFO` line says how long it took and how it ended (the
turn was granted, it gave up, or it was cancelled). A wait that ends before
30 seconds logs nothing.

Doctor runs the browser and playpen programs it finds (`--version`, and for a
browser a headless sandbox probe of up to 30 s) on a thread of its own, so the
engine keeps serving. Each call has a time bound and is cancelled with its
request. On a stop, doctor kills the program's process group. A program that
starts a background process in a new session (`setsid`) is not contained, so
doctor runs only the programs the operator configured or discovery found.
A `browser.path` set in the project's config runs only once you approve it,
and doctor does not run it before that. Doctor then reports it as set but
not approved and gives the command that approves it, pinned to the path and
to the digest of `browser.path` and `browser.args`: `teapot browser approve
PATH --digest HEX --yes`. This works with no terminal, so a script or an
agent can use it. Values that changed after doctor showed them have another
digest and are refused. At a terminal, `teapot browser --approve-config`
approves them too. A locked engine refuses `browser approve`, and a Lua
script cannot call it. If the project has an unfinished write-ahead log
(`project.db-wal`, left by a crash or a copy) and no engine runs, doctor
cannot read the approval without writing beside the database. It then says
"approval not checked" and runs no browser; start the engine (`teapot proxy
start --detach`) and run doctor again.

A SIGINT or SIGTERM to `teapot doctor` stops and reaps that group, and the
command then ends as the signal would end it. A SIGKILL of teapot itself
leaves the helper running; the helper is not tied to its parent.

No such wait lasts for ever. A timing hold waits at most 30 seconds for the
requests in flight to its host to end. Then it lets the host go, and its
timing check is reported refused (`lane-drain-expired`), never as a finding.
A request made inside another request waits at most 90 seconds for a turn on
another host. Examples are a CSRF source page and a login step on a sign-in
host. Then it is skipped (`turn-wait-expired`) and the outer request goes on.
A CSRF token that was not refreshed shows as `csrf: not-refreshed`, and a
login shows as `login-stopped`.

A CSRF source page that answers logged out runs no login while the send
holds the session's CSRF turn. The send lets the turn go, logs the session
in again, then looks for a fresh token once more. If the token is still not
fresh, the result shows `csrf: not-refreshed` with the reason
`source-logged-out`, and `relogin` names what the login did.

A token learned from the sign-in form has that form as its source page. When
the login macro's form page is the source, the next send refreshes from the
request's `Referer` instead (the signed-in page that carried the form), when
it has one on the same origin. With no `Referer` the sign-in page is fetched
and the result shows `reason: sign-in-source`: an app that shows the sign-in
form to a signed-in user then gives a sign-in token, and the send can still be
refused. Send a `Referer`, or record the POST from its form page.

CSRF tokens are never learned from an answer the session's logged-out rule
judges logged out (a sign-in page has its own token). When a login or relogin
completes, every token the session holds is marked spent, because apps rotate
tokens when a user signs in. The next send that needs one fetches its source
page first. A token learned after the login is fresh and is not fetched again.
An answer to a send made before the login teaches no token, and neither does
a retry of such a send: a send learns tokens only while the session is still at
the login generation the send went with.

`teapot --remote DEST` names each failure by its reason, and the `Fix:` line
says what to run:

- `ssh-failed`: ssh could not connect, verify the host key or log in. The
  message holds ssh's own last lines (`ssh said:`, from ssh's log), apart
  from what the remote side wrote. Run `ssh DEST true` to see the prompt.
  If it says `--remote needs Linux /proc`, ssh cannot open teapot's pipe for
  its log by name: mount `/proc` without `hidepid` for your own processes.
- `remote-pipe-missing`: the login on DEST found no `teapot`, or one older
  than 0.2.0 without `teapot engine pipe`. A non-interactive ssh session has a
  shorter `PATH` than a login shell, so put `teapot` in a directory on that
  `PATH` or install it system-wide.
- `remote-engine-not-running`: no engine runs for the project on DEST. Start
  one with `ssh DEST teapot proxy start --detach`.
- `remote-identity-mismatch`: the engine that answered on DEST is not the one
  that holds the project's lock there.
- `protocol-mismatch`: the two teapots speak different control protocols.
  The message names both builds; install matching versions.
- `malformed-frame`: something on DEST printed text before teapot did, often a
  shell startup file that writes output for a non-interactive session.
- `remote-master-gone`: the TUI's shared ssh connection to DEST has ended
  (the network dropped, or its ssh master was killed). The TUI logs in once
  per attach and never again by itself, so quit and run
  `teapot --remote DEST` again.
- `remote-session-refused`: sshd on DEST refused a session of the TUI's
  shared ssh connection. The TUI keeps at most 8 sessions open at once on
  it, so it needs sshd's `MaxSessions` to be 10 (the default) or more. The
  TUI says so once and opens no more sessions. Set `MaxSessions 10` or more
  in sshd's config on DEST, then quit and run `teapot --remote DEST` again.
- `runtime-dir-unknown`, or `socket-unsafe` for the TUI over `--remote`: the
  TUI keeps its shared ssh connection's socket under `XDG_RUNTIME_DIR`, on a
  path no other user can change. Set `XDG_RUNTIME_DIR` to your own runtime
  directory, such as `/run/user/$(id -u)`.
- `remote-pipe-failed`: the remote side failed for another reason. Its own
  words are in the message, quoted after `it said:`; the fix is
  `ssh DEST teapot doctor`, because teapot never runs a fix line the remote
  side wrote.

See [Supported platforms and known limits](limits.md) for prerequisites.
Review captures before sharing them because they may contain credentials or
application data.
