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

See [Supported platforms and known limits](limits.md) for prerequisites.
Review captures before sharing them because they may contain credentials or
application data.
