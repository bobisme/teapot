# teapot

![Teapot — Intercept, inspect, and replay HTTP traffic. A hooded figure catches the stream from a giant floral teapot in a bowl above a vaulted cistern.](docs/teapot.webp)

teapot is a terminal intercepting proxy for testing the security of web
applications: a command-line tool and a TUI that sit between a client and a
server, record the traffic, and let you inspect, replay and modify it. It is
meant to do the job of Burp Suite, ZAP or mitmproxy from a shell, and to be as
easy for a coding agent to drive as for a person.

## Status

**Pre-release.** Version 0.1.0, built from source, no packaged release yet.
The first packaged release is the end of milestone 6. The commands and file
formats can still change.

The work goes milestone by milestone ([notes/plan.md](notes/plan.md), section
11). As of 2026-11-22:

- **M0 Spikes and skeleton: done.** [Record](notes/m0-spikes.md).
- **M1 Capture: done.** [Record](notes/m1-exit.md).
- **M2 Manipulate: done.** [Record](notes/m2-exit.md).
- **M3 Extend (Lua): done.** [Record](notes/m3-exit.md).
- **M4 Sessions and discovery: done.** [Record](notes/m4-exit.md).
- **M5 Find (scanner, fuzzer, findings): next.** Planned in
  [notes/m5-plan-fixes.md](notes/m5-plan-fixes.md).
- **M6 Harden and widen (HTTP/2, packaging): not started.**

Each finished milestone has a record in `notes/` that lists its exit criteria
and the test or recorded session that shows each one.

### What works today

Everything in this list is on `main` and covered by tests that run in CI.

Capture (M1):

- An HTTP/1.1 proxy with TLS interception through its own CA (`teapot ca`),
  streaming responses and server-sent events, and WebSocket relay.
- `teapot browser` starts an installed Chromium, Chrome, Brave or Edge that
  already uses the proxy and trusts the CA. `teapot run -- <command>` does the
  same for one command.
- Flows are stored in a project directory (`.teapot/`). `flows list`, `show`,
  `tail`, `diff`, `export` (HAR, curl, HTTPie, raw) and `import` (HAR), with a
  filter language shared by the CLI and the TUI.
- Listener modes: regular, reverse (`--mode reverse:https://host`) and through
  an upstream proxy (`--mode upstream:http://host:3128`).
- `teapot doctor`, `projects backup` and `projects verify`. A project survives
  the engine being killed in the middle of a capture.

Manipulate (M2):

- Scope (`teapot scope`), intercept with rules (`teapot intercept`), match and
  replace rules (`teapot rules`), `flows replay`, `requests send`,
  `decode` and `encode`.
- The TUI: run `teapot` at a terminal. Flow table, message view, filter bar
  with completion, command palette, request editor, intercept editor, diff,
  mouse support.

Extend (M3):

- Lua scripts: hooks on request and response headers and bodies, commands
  defined in Lua that appear in the CLI and the palette, `t.http.send`,
  `t.flows`, `t.store`, `t.scope` and `teapot lua eval`. A project script runs
  only after a person trusts it by digest (`teapot scripts trust`).
- Scope suggestions and noise classification.

Sessions and discovery (M4):

- Jobs with budgets and `teapot jobs list|stop`. Each job's traffic goes
  through a listener of its own, checked against scope and the pass.
- A site map and a parameter inventory built from captured traffic:
  `teapot sitemap show`, `teapot params list` (sensitive values masked unless
  `--values`), and a Sitemap view in the TUI.
- `teapot sessions create|capture|check|use|list|show|set|remove` manages the
  cookies and credentials for one identity. Cookies follow cookie matching
  rules. Extra headers, CSRF tokens, and macro secrets go to the origins the
  session names. Commands that send accept `--session NAME|anon|none`.
  Sessions support logged-out detection and CSRF token refresh.
  The bundled Public Suffix List limits domain cookies and wildcard origins
  to one registrable domain. Unlisted suffixes require exact hosts, with
  `.test` and `.example` reserved for local fixtures. On upgrade, sessions
  keep valid origins and cookies, and drop broad wildcards and domain cookies
  whose older records cannot establish a safe scope. To restore access,
  set specific session origins and sign in again.
- Macros: multi-step sequences in TOML that refer to credentials by name and
  never contain them. `teapot macros record|stop|create|check|run|verify`, and
  `flows replay --macro NAME --step N` to test one step with fresh values in
  the steps before it.
- Challenge pages (bot protection) are recognised and never mistaken for an
  application answer; a job stops sending to a host after three in a row.
- `teapot crawl start|status|stop`: an HTTP crawl, and a browser crawl in a
  sandboxed headless Chromium for single-page applications (the mode is
  guessed from the first page and said). Logout and delete links are avoided;
  a page script's request to a host out of scope is refused.
- `teapot authz compare` and `authz matrix`: replay requests as other sessions
  and anonymously, and mark where another user got the same answer.
- Re-login when a session expires in the middle of an HTTP crawl, and one
  retry of a GET whose outcome is unknown. A request that may have acted and
  got no answer is recorded as outcome unknown and never sent again.
- The TUI's Sessions view (sessions, the authorization matrix, macros) and
  the session and running jobs in its header.

Known limits of M4: the browser crawl authenticates with cookies only and
does not log in again; a pass that lists loopback addresses runs unenforced.

### Not built yet

- The scanner, the fuzzer, findings and leads (M5).
- HTTP/2, WebSocket interception and editing, SOCKS5, packaged binaries (M6).

Known limits today: HTTP/1.1 only. Developed and tested on Linux; nothing else
is tested yet.

## Build and try it

You need the Rust toolchain (the version is pinned in `rust-toolchain.toml`)
and, for `teapot browser`, a Chromium-based browser.

```sh
cargo install --path crates/teapot --locked    # or: just install
teapot doctor            # checks the installation; every failed check names its fix
teapot projects init     # makes a .teapot directory here
teapot proxy start --detach --listen 127.0.0.1:8080
teapot browser https://app.example.test/
teapot flows list
teapot                   # the TUI
teapot proxy stop
```

teapot teaches its own use:

- `teapot --help` lists every command; `teapot <command> --help` has
  arguments, examples and an agent workflow.
- `teapot guide` lists task recipes (`start`, `capture`, `intercept`, `replay`,
  `scripts`, `sessions`, `macros` and others); `teapot guide capture` prints one.
- `teapot schema <command>` prints the JSON schema of a command's arguments
  and result.

Only test systems you are allowed to test.

### HTTP/1 wire fidelity

Normal HTTP/1 forwarding and parsed replay serialize each head, including
unedited heads. The writer trims leading and trailing spaces and tabs from
header values and writes `name: value`, with one space after the colon even
for an empty value. Retained fields keep their order, casing and duplicates.
The relay rejects obsolete request header folding and replaces each permitted
response fold with one space, preserving other interior value bytes,
including non-UTF-8 bytes. It rewrites routing, hop-by-hop and framing fields
for the next hop.
A buffered body's length determines the `Content-Length` when one is sent.

The proxy records received head bytes within capture limits and records the
serialized heads separately. For byte-level HTTP/1 requests, use
`teapot requests send --raw-file ./request.http https://app.example.test`
or `teapot flows replay FLOW_ID --raw-file ./request.http`. Both write the
supplied request bytes directly, subject to the originated-send gate. To
resend a reconstructible stored request, use `teapot flows replay FLOW_ID
--as-sent`. It uses the stored upstream form when available, or the received
form otherwise. Chunked and incomplete captures, imports, and
clearance-bound flows are ineligible for exact stored replay.

## What keeps it inside the lines

- **Scope.** teapot sends or edits a request only toward a host in scope. A
  refusal exits with code 4 and prints the exact command that would allow it.
- **Pass.** An engagement can be bound to a
  [hallpass](https://github.com/bobisme/hallpass) pass: the addresses, the time
  window and the request ceilings the owner approved. Everything teapot
  originates is checked against it. Without a pass teapot says it is unbound.
- **Enforcement.** On Linux, with a pass attached, the engine runs under
  [playpen](https://github.com/bobisme/playpen), so the kernel refuses what the
  pass does not allow, including traffic from the browser and from child
  commands. `--no-enforce` opts out.
- **Stop.** `teapot stop` halts every job and all traffic teapot originates.
- **Credentials.** Session credentials stay in the project database. Macro
  files, command output, logs and the audit log carry names and sizes, not
  values.
- **Confirmation.** Commands that change state on a target or delete data ask
  first, or need `--yes`; `--dry-run` shows what would be sent.

## For agents

Every command takes `--json` and prints one envelope
(`{"<key>": ..., "advice": [...]}`) on stdout; errors go to stderr as
`{"error": ...}` with the command that fixes them. Text output ends with a
`Next:` line that runs as printed. Exit codes: 0 ok, 1 usage error, 2 system
error, 3 gate failed, 4 refused. `teapot guide agents` has the workflow.

## Repository layout

- `crates/teapot`: the binary (CLI front end and TUI launcher).
- `crates/teapot-api`: command declarations, argument and result types, schemas.
- `crates/teapot-core`: pure code: HTTP/1 codec, filter language, diff,
  correlation, crawl frontier, authorization classes.
- `crates/teapot-engine`: the proxy, the pass gate, jobs, sessions, macros and
  the command handlers.
- `crates/teapot-store`: the project database and config.
- `crates/teapot-lua`: the Lua states and API.
- `crates/teapot-tui`: the terminal UI.
- `crates/teapot-testbed`: a deliberately flawed web application the tests run
  against, on loopback.
- `crates/teapot-lab`: the deterministic test harness (virtual network, clock
  and resolver).
- `notes/`: the plan, the layout note of each milestone and the milestone
  records.

## Development

`just check` runs everything that must pass before a commit and in CI:
formatting, clippy and the tests. `just --list` shows the other recipes (fuzz
targets, the Lua benchmark, licence checks). Work is tracked in bones (`bn`)
and done in maw workspaces; [AGENTS.md](AGENTS.md) has the rules.

## Licence

teapot's own code is licensed under either of

- MIT licence ([LICENSE-MIT](LICENSE-MIT))
- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))

at your option.

teapot binaries also include two components, the `asupersync` async runtime and
the `frankentui` (`ftui`) terminal UI library, which are licensed under the MIT
licence plus an "OpenAI/Anthropic Rider". The rider is not part of teapot's
licence and applies only to those two components. It grants no rights to OpenAI,
Anthropic or their affiliates, and restricts those parties' use of any binary
that includes them. The full text is in [THIRD-PARTY-NOTICES](THIRD-PARTY-NOTICES),
which must ship with every binary. See [docs/licensing.md](docs/licensing.md).
