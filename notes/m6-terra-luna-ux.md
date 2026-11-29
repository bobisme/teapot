# Teapot first use with Terra and Luna

This repeats the [first-use trial](m6-first-use-ux.md) on the installed Teapot
0.1.0 release, protocol 2. Fresh Codex sessions for `gpt-6.1-terra` and
`gpt-6-luna` each used both interfaces. Terra began with the CLI and Luna
began with the TUI, so each interface had one tester encounter it first.
Both started with `teapot --help` and could use the product's own help,
guides and schemas. They had no prior trial context.

The CLI task was to initialize a project, check readiness, capture one ordinary
GET against the bundled loopback demo, inspect it and its schema as JSON, then
stop the demo and proxy. The TUI task was to open a separate project with one
imported flow, find help, identify the state, inspect the request and response,
and quit. The trials used separate XDG data, state and runtime paths.

## Terra

Terra found the CLI setup through top-level help, `guide capture`, and help for
`projects init`, `doctor` and `demo`. It initialized and checked the project,
used `demo --print-url --json` to obtain the demo and proxy addresses, and
used `flows list`, `flows show 1 --json` and `schema flows show --json`.
The first curl failed outside the workspace launcher. Running it through the
same launcher as Teapot succeeded with HTTP 200. The proxy stopped and the
demo exited after Ctrl-C. The Playpen PATH warning did not prevent the demo.

The installed CLI reproduced bn-1ucp. The captured GET had provenance
`relayed`. The request line changed from absolute form to origin form and
`Proxy-Connection` was removed. The `request-changed` advice incorrectly
credited a rule or script.

Terra opened the TUI with `teapot --project <dir>`. The imported flow was
selected on startup and the flow list stayed visible as it inspected the
detail tabs. It used `?` for help, Escape to close it, Tab to see the HTTP 200
response and body, and `q` to exit. Sending Escape and Tab separately worked
after a combined PTY input failed. The TUI's proxy was stopped on exit.

Terra's scores, in the order discoverability, state visibility, recovery,
output clarity and navigation, were CLI **3/3/2/2/3** and TUI **3/3/2/3/3**.

## Luna

Luna opened the TUI with `teapot --project <dir>`. After the startup message
and an initial loading frame, it saw the imported GET selected in the flow
list. It used `?` for help, Escape to return to the flow, Tab to see the
response, and `q` to exit. It could read proxy port, intercept state, session,
findings and the empty scope prompt. The header said `tui`, which was the
directory basename. Luna could not confirm the full path from the view or help
it used. The header code takes the final component of the path, so two separate
projects named `tui` display the same name. This is tracked in bn-rk4p.

For the CLI, `teapot project init --help` failed with
`error: unrecognized subcommand 'project'` and suggested `projects`. Luna
used the suggestion and completed initialization and the readiness check.
It used `demo --print-url --json`, found the demo's project, captured the GET,
inspected the flow and queried its schema. Like Terra, it recovered from a
failed curl outside the workspace launcher by repeating the command inside it.
It exited the demo with Ctrl-C and confirmed the demo proxy had stopped.

Luna's scores in the same order were CLI **2/3/3/3/3** and TUI **3/2/3/3/3**.

## What changed after the repeat

Both testers completed both workflows. Terra reproduced the wrong provenance
advice, and Luna supplied a separate finding about confirming the active
project. The singular command typo already has a usable correction. Running
the curl client in a different launch context was a trial setup issue.

Both agents found a working TUI invocation on this run. The earlier missing
entry point in top-level help remains reproducible, and both testers saw
`unbound` in the header. Neither reported it as a blocker. The prior UX fixes
bn-2ki5, bn-1skw and bn-1ucp remain tracked. The new project path task is a
follow-up without a new milestone dependency.

These results cover one agent session per model and basic capture and flow
inspection. The order varied between testers, and each tester carried their
experience from the first interface into the second.
