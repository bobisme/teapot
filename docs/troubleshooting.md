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
  message holds ssh's own last lines. Run `ssh DEST true` to see the prompt.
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
- `remote-pipe-failed`: the remote side failed for another reason. Its own
  words are in the message, quoted after `it said:`; the fix is
  `ssh DEST teapot doctor`, because teapot never runs a fix line the remote
  side wrote.

See [Supported platforms and known limits](limits.md) for prerequisites.
Review captures before sharing them because they may contain credentials or
application data.
