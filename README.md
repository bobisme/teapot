# teapot

![Teapot — Intercept, inspect, and replay HTTP traffic. A hooded figure catches the stream from a giant floral teapot in a bowl above a vaulted cistern.](docs/teapot.webp)

teapot is a terminal intercepting proxy for testing the security of web
applications: a command-line tool and a TUI that sit between a client and a
server, record the traffic, and let you inspect, replay and modify it. It is
meant to do the job of Burp Suite, ZAP or mitmproxy from a shell, and to be as
easy for a coding agent to drive as for a person.

## Install

Releases are published on the
[GitHub Releases page](https://github.com/bobisme/teapot/releases). They target
Linux x86_64 with glibc. Commands and file formats may change before 1.0.

Download `teapot-<version>-x86_64-unknown-linux-gnu.tar.gz` and its adjacent
`.tar.gz.sha256` file from a release. In the download directory, check the
archive for corruption or a mismatched download. The checksum comes from the
same release as the archive, so it does not prove who published the archive.

```sh
# Set version to the release you downloaded.
version=0.2.1
sha256sum -c "teapot-${version}-x86_64-unknown-linux-gnu.tar.gz.sha256"
```

Unpack the checked archive. Copy `teapot` to a directory on your PATH, such as
`~/.local/bin`. Keep the included `THIRD-PARTY-NOTICES` with the binary. The
archive also holds the licences, this README and an `INSTALL` file with the
same steps.

Check the installed binary's build metadata.

```sh
teapot version --json
```

To build from source instead, install the Rust version in `rust-toolchain.toml`
and run `cargo install --path crates/teapot --locked`. The release build and
`just install` include the optional impersonation backend; a default Cargo
build does not. See [packaging](docs/packaging.md).

## Five-minute start

Run `teapot demo` in a terminal. It starts a bundled practice app on loopback,
opens the TUI, and presents a tour of capture, editing, replay and findings.
Follow the checklist in the TUI; Escape closes it, and the command palette can
reopen it. The demo keeps its project after exit. The loopback target cannot be
protected by playpen's network enforcement, so use it as a local practice
fixture. Open the local guide for a headless tour and the demo commands.

```sh
teapot guide demo
```

For an authorized real target, begin with `teapot doctor` and
`teapot guide start`. A Chromium-based browser is needed for browser launch and
browser crawl. Only test systems you are allowed to test.

Start capture with the built-in browser, `teapot browser <url>`. It uses a
throwaway profile and trusts the CA by key pin there, so it installs no
certificate on your system. Run `teapot ca install` only for an external
client. Anyone who holds the CA private key can forge TLS certificates for
every site wherever that root is trusted. See
[Removing the CA](docs/capture.md#removing-the-ca) to undo an install.

## Guides

- [Capture and intercept](docs/capture.md)
- [Phone setup](docs/phone-setup.md)
- [Scope, hallpass and playpen](docs/scope.md)
- [Sessions, macros and authorization](docs/sessions.md)
- [Crawl](docs/crawl.md)
- [Browser visit](docs/browser-visit.md)
- [Scan, findings, leads and fuzz](docs/testing.md)
- [Race testing](docs/race.md)
- [Out-of-band interaction server](docs/oob.md)
- [HTTP/2, WebSocket and SOCKS5](docs/protocols.md)
- [Bot protection](docs/bot-protection.md)
- [Lua scripting](docs/automation.md)
- [For agents](docs/agents.md)
- [Troubleshooting](docs/troubleshooting.md)
- [Supported platforms and known limits](docs/limits.md)

The CLI is the current reference: `teapot --help` lists commands,
`teapot <command> --help` describes one, `teapot guide` lists task recipes,
and `teapot schema <command>` gives its JSON schema.

## HTTP/1 wire fidelity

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

- **Scope.** teapot checks requests it originates or edits against scope. A
  refusal exits with code 4 and prints the command that would allow it.
- **Pass.** An engagement can be bound to a
  [hallpass](https://github.com/bobisme/hallpass) pass: the addresses, the time
  window and the request ceilings the owner approved. Everything teapot
  originates is checked against it. Without a pass teapot says it is unbound.
- **Enforcement.** On Linux, starting the TUI with an enforceable attached pass
  starts a detached engine under Playpen when an engine is absent. Playpen
  restricts network access and runs pass accounting on the host. Teapot checks
  for `pass-broker-v1` and the Hallpass revision it bundles before starting.
  Keep the pass in a separate directory that does not contain the project or
  the working directory. Loopback passes require `--no-enforce`. Check the
  reported enforcement state.
  [Playpen](https://github.com/bobisme/playpen)
- **Stop.** `teapot stop` halts every job and all traffic teapot originates.
- **Credentials.** Session credentials stay in the project database. The
  default output of the session, macro and audit commands, macro files and
  logs carry names and sizes, not values. Two things are the exception.
  `sessions show --values --yes` prints cookie, header and secret values on
  purpose (sensitive output, audited). Captured flows are not covered either:
  `flows show` prints the headers a flow carried, including a `Cookie` header
  a session injected, in full. An error that quotes a typed argument
  shows it without URL user information, the password of a bare
  `user:password@host` (a `git` remote, a proxy setting; any host, one
  label such as `db` included), values under
  sensitive names or secret-formatted values, and never shows a typed header
  or `--set` value.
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
