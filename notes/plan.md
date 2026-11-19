# teapot: plan

A terminal-native intercepting proxy and web security testing tool. CLI for agents and scripts, TUI for humans, Lua for extension. An alternative to Burp and ZAP that borrows its proxy model from mitmproxy.

Status: plan, nothing built yet. Written 2026-11-18, extended 2026-11-19 (hallpass integration, sections 9.5 to 9.15), then revised the same day after two reviews (`notes/plan.review.1.md`, `notes/plan.review.2.md`); section 16 records what was taken from each. Tracked in bones `bn-2vu` and `bn-353`.

---

## 1. Decisions needed before building

Research turned up five things that need your call (the fifth has five parts). Everything after this section assumes the recommended option for each.

### 1.1 Both required libraries carry a licence rider naming Anthropic and OpenAI

`asupersync` and `frankentui` ship the same licence: MIT plus an "OpenAI/Anthropic Rider" (`LicenseRef-MIT-OpenAI-Anthropic-Rider`). I read the full text. In short:

- No rights are granted to OpenAI, Anthropic, their affiliates, or anyone acting "on behalf of, for the benefit of, or under the direction of" them.
- You may not "provide, disclose, distribute, ... host, make available, or otherwise permit access to the Software or any derivative work" to or for those parties.
- "Use" is defined to include "executing, benchmarking, testing, analyzing, indexing".
- The rider must be included unmodified in any distribution of the software or derivative works. Breach terminates the licence automatically.

What this means for teapot:

- A teapot binary links both libraries, so it has to ship the rider, and it cannot be offered to those parties. It is not an OSI licence, so `cargo-deny` and distro packaging will flag it.
- This project is set up to be built by Claude and Codex agents (`.edict.toml` model pools). Whether pointing those agents at the libraries' source counts as "disclosing" it is a legal question I can't answer. The author ships `CLAUDE.md` and `AGENTS.md` in both repos and says he uses Claude and Codex on them himself, which suggests the target is the companies rather than their customers, but the text is broad.

**Decided 2026-11-19: both libraries are accepted, and the rider stays out of teapot's own licence.**

- teapot's own code is `MIT OR Apache-2.0`, the same as hallpass and playpen. `LICENSE-MIT`, `LICENSE-APACHE` and every `Cargo.toml` say that and nothing else.
- The rider travels only with the two libraries. A third-party notices file, generated from the dependency tree and shipped with every binary, reproduces each dependency's licence; the rider appears there, unmodified, under `asupersync` and the `ftui` crates.
- The README says plainly that binaries include two components under MIT plus the OpenAI/Anthropic rider, and that the rider restricts those parties' use of the binary.
- `cargo-deny` gets an explicit exception for `LicenseRef-MIT-OpenAI-Anthropic-Rider`, limited to those crates, so any other non-standard licence still fails the check.
- Approved versions: `asupersync =0.6.2` (features `tls`, `tls-native-roots`, `compression`) and `ftui =0.7.0` with every `ftui-*` crate pinned to it. A version change is a new decision, since a licence can change between releases.

What this does not settle: anyone who receives a binary is bound by the rider for those two libraries, and whether teapot as a whole is a "derivative work" in the rider's sense is a legal question this plan cannot answer. Keeping the project's own licence clean is the ordinary reading. The fallbacks if that ever has to change are ratatui for the TUI (option C in 1.2) and tokio for the runtime.

The plan limits the exposure but does not remove it. Protocol logic, storage, the filter language and the checks are runtime-free crates (section 5). asupersync is used by `teapot-engine`, the control-socket server in `teapot-api`, `teapot-testbed` and later `teapot-oob`; frankentui by `teapot-tui` only. Any binary that includes the engine carries the rider.

### 1.2 Stable Rust: asupersync is fine, current frankentui is not

You said no nightly. Findings:

- **asupersync builds on stable with its default features.** I compiled and ran `asupersync 0.6.2` with `tls`, `tls-native-roots` and `compression` on stable rustc 1.100 (a runtime that binds a TCP listener). Its only nightly gates are `simd-intrinsics` (optional, never enabled here) and `nightly-outcome-try`, a default feature that a build-script probe switches off on stable. The only loss is `?` on `Outcome`.
- **frankentui 0.9.0 and later do not.** `ftui-runtime` has unconditional gates (`unix_send_signal`, `process_setsid`, `linux_pidfd`), and `ftui-widgets` depends on `ftui-runtime` non-optionally. Stable rustc 1.100 rejects `ftui 0.10.0` with E0554. The gates serve one file, `process_subscription.rs`, which teapot does not need.
- **frankentui 0.7.0 does.** The gates first appear in 0.9.0. I compiled `ftui =0.7.0` (all thirteen `ftui-*` crates pinned to 0.7.0) on stable 1.100 with no flags. It pulls in neither tokio nor asupersync.
- **The lower-layer crates build on stable at every version**, including 0.10.0: `ftui-core`, `ftui-render`, `ftui-style`, `ftui-text`, `ftui-layout`, `ftui-tty`. This is what `~/src/seal` uses (`ftui-core`, `ftui-render`, `ftui-style` at 0.2.1, with its own event loop over `TerminalSession::poll_event`, its own model/update/view, and its own widgets behind a `render_backend` facade).

Options:

| Option | What you get | Cost |
|---|---|---|
| A. Full frankentui pinned at `=0.7.0` | Stable, no tricks, the whole widget set and runtime | Frozen on the 2026-09-08 release with no upstream fixes. The research in section 10 was done on 0.10.0 and 0.8 changed the `Subscription` and `Cmd::Log` signatures, so details need re-checking. Has the rider. |
| B. The seal approach: lower-layer crates only, at the current version, with our own loop and widgets | Stable, current, small upstream surface, a loop that can wake on engine events directly | We write every widget, including a multi-line editor, tree, tabs, modals and palette. Some can be lifted from `seal-tui` (palette, input, editor, theme, syntax). Has the rider. |
| C. ratatui | Stable, plain MIT (no rider), mature, large widget ecosystem | Not frankentui. Different rendering model from seal. |
| D. Current frankentui with `RUSTC_BOOTSTRAP=ftui_runtime` scoped in `.cargo/config.toml` | Stable toolchain, current version (verified: `ftui 0.10.0` compiles this way) | Uses unstable std APIs on a stable compiler, which the Rust project does not support. Can break on a rustc upgrade. Not picked up by `cargo install` from crates.io. |
| E. frankentui 0.2.0, the last plain-MIT release | No rider, full widget set already present | Yanked from crates.io, so it would have to be vendored. Nine months old. Not compile-tested. |

**Recommendation:** A, with the TUI written behind a seal-style facade so app code does not import `ftui` types directly. That satisfies both things you asked for (frankentui, stable) today with the least code. If the frozen version becomes a problem, the facade makes B the next step and C the one after. Moving forward to a current release needs upstream to feature-gate the process subscription; worth filing an issue, though the author does not merge outside PRs.

Two side notes:

- If the rider (1.1) is a problem for you, C is the only option that removes it from the TUI. asupersync would still carry it.
- seal declares `license = "MIT"` and depends on `ftui 0.2.1`, which is the first release with the rider. You may want to look at that separately.

### 1.3 HTTP/2 is deferred, and the HTTP/1 stack is ours

asupersync has native HTTP/1 and HTTP/2, but they do not fit a security proxy:

- Its HTTP/1 parser is strict: it rejects malformed header names, duplicate `Content-Length`, `Content-Length` plus `Transfer-Encoding`, and so on, and it does not keep raw bytes. A security tool has to capture, show and send exactly that kind of traffic.
- Its server cannot hand back a connection after `CONNECT` or an upgrade unless it owns the listening socket.
- Its HTTP/2 server and multiplexed client are not exposed for a stream we supply. Only the sans-io `h2::Connection` state machine is.

**Recommendation:**

- Write our own small sans-io HTTP/1 codec. It keeps the original bytes of everything it reads, tolerates oddities that do not change where a message ends, and refuses to forward a message whose framing is ambiguous (6.2). A separate raw-send path writes exactly the bytes it is given, which is what replay of malformed requests and the later request-smuggling tests use.
- Milestones M1 to M5 negotiate `http/1.1` only (ALPN) on both sides, as mitmproxy did for years. Nearly every site still works. The first packaged release is after M6 and includes HTTP/2.
- Add HTTP/2 in milestone 6 on top of asupersync's sans-io `h2::Connection`.
- Do not take the hyper route. hyper would work through `asupersync-tokio-compat`, but it pulls the `tokio` crate back in and its parser is strict too.

### 1.4 Getting past bot protection needs a browser-grade TLS stack, which means tokio and BoringSSL

Targets behind Cloudflare, Akamai and similar services fingerprint the TLS handshake and the HTTP/2 settings. teapot terminates TLS, so the target sees teapot's handshake, and rustls does not look like any browser. `~/src/interloper` solves this with `wreq` (BoringSSL configured to reproduce Chrome's TLS and HTTP/2 fingerprint, `wreq_util::Emulation::Chrome149`), plus challenge detection and clearance replay. Section 9.4 adapts that design.

The conflict: `wreq` is built on tokio and its own hyper and HTTP/2 forks, and BoringSSL needs `cmake` and `clang` to build. You asked for asupersync instead of tokio.

| Option | Cost |
|---|---|
| A. Optional `impersonate` feature: `wreq` on a private tokio runtime thread, isolated in one crate behind the upstream backend trait | tokio and BoringSSL in the build when the feature is on. A few days of work; the approach is proven in interloper. Someone else maintains the browser profiles as Chrome changes. |
| B. Pure route: the `boring` crate adapted to asupersync streams, with our own Chrome ClientHello profile and HTTP/2 fingerprint | No tokio. Weeks of work, depends on our HTTP/2 driver (M6), and we own profile upkeep for every Chrome release. Still needs `cmake` and `clang`. |
| C. No impersonation | Protected targets need an allowlist from the owner or pass-through. |

**Recommendation:** A, switched on in release binaries and off in the default `cargo build`, so the core stays tokio-free and the toolchain needs nothing extra unless you want the feature. Revisit B after M6 if the tokio dependency bothers you in practice.

### 1.5 Engagement rules come from hallpass, and it authorizes addresses, not names

teapot does not get its own engagement rules file. It reads a hallpass pass (`~/src/hallpass`) through the library. Section 9.5 has the design. hallpass's own spec already lists "the web tester using the library per request" as a planned consumer.

Three points need your call:

1. **What a pass covers, and what stays in teapot.** A pass holds literal addresses with ports, a time window, a revocation marker and named ceilings. It has no paths or rates, by design, and host names only as an optional per-destination list that narrows (point 5). So the pass decides *where and when* teapot may send, and teapot's own scope and config keep deciding *which hosts and paths are interesting*, which paths are excluded (logout, delete) and how fast to go. **Recommendation:** keep that split. If you want rate limits or forbidden paths to be part of the written approval, that is a hallpass format change, not a teapot feature.
2. **Traffic teapot only relays.** A browser going through the proxy loads fonts, analytics and CDN scripts from addresses no pass will list. **Recommendation:** the pass always binds traffic teapot originates (replay, crawl, scan, fuzz and the rest). Relayed browser traffic to unlisted addresses is allowed by default and tagged `off-pass`; `pass.relay = "block"` refuses it at the proxy for strict engagements.
3. **Running with no pass.** hallpass's design says a tool with no pass is "unbound, and should say so itself". **Recommendation:** allowed, shown as `unbound` in the TUI header, in `teapot pass show` and in every job's record; scope is still required for attack traffic. `pass.required = true` in the user config makes every traffic-sending command refuse without one.

4. **Enforcement by playpen.** teapot's own gate is a promise; playpen (`~/src/playpen`) makes the kernel keep it, and also covers what teapot does not control (the browser's own connections, child commands, the `impersonate` backend, teapot's bugs). Running under it has costs: no DNS, nothing outside the sandbox can reach the proxy, Linux only (9.5, "Under playpen"). **Recommendation:** `teapot --enforce` and `pass.enforce = true` are opt-in at first. Once the M0 spike shows Chromium and the control socket working inside the sandbox, make it the default whenever a pass is attached and `playpen doctor` passes, with `--no-enforce` to opt out.

5. **Names on shared addresses.** A pass allows an address, but on a CDN or shared host that address also serves strangers, and teapot can send any `Host` header. hallpass now has an optional per-destination `names` list that only narrows (commit `df90119`, confirmed by reading and by the spike in `spikes/hallpass-pin`). **Decision taken, no longer open:** teapot builds on it, so the owner's whole approval stays in one file. Compared with what teapot asked for: exact names, yes; wildcards, none at all (stricter than the `*.` label asked for, so a tenant with many sub-domains must list each one); address and name in one question with its own refusal codes (`name-required`, `name-not-listed`), yes; an unrestricted destination staying valid, yes. hallpass lower-cases and strips a trailing dot but does not split ports, convert internationalized names or unmap IPv4-mapped addresses, so teapot does that first. Section 9.5 has the details and `notes/hallpass-api.md` the API. The scope-based rule remains for passes whose destination lists no names.

Practical notes: hallpass is version 0.1.0 and `cargo search` does not find it on crates.io, and its repository has no git remote, so teapot cannot yet declare a portable dependency on it. Revision `df90119` is pinned in `spikes/hallpass-pin` with a local absolute path, which builds on 1.100.0; it is not in the main workspace (section 12). `default-features = false` drops clap and is confirmed. It is `MIT OR Apache-2.0` and Unix-only, which matches teapot's Linux and macOS first position.

---

## 2. What teapot is

**Users.** A person doing a web application test from a terminal, and an AI agent doing the same through shell commands. Often both at once on the same session.

**Principles.**

1. **One vocabulary.** Every action is a named command with typed arguments. The CLI, the TUI command line, the TUI palette, Lua and the control socket all call the same command registry. Learn it once; `--json` falls out for free.
2. **Works with no setup.** `teapot` opens the TUI with the proxy already listening. `teapot browser` opens a browser that already trusts the CA and uses the proxy. Nothing to configure first.
3. **Guess, then say what was guessed.** Defaults are inferred (scope, noise, sessions, content types, insertion points) and each guess is shown with the one command that changes it.
4. **Safe by default.** Anything that sends attack traffic refuses to touch hosts outside the scope, and, when a hallpass pass is attached, addresses outside the pass or times outside its window (section 9.5).
5. **Small core, scriptable edges.** The built-in checks are Lua scripts using the same API users get.

**Non-goals for version 1.**

- Web or GUI front end.
- An MCP server. The CLI is the agent interface; `--json`, `schema` and `guide` are what an MCP server would have wrapped.
- Transparent, WireGuard and local-capture proxy modes.
- HTTP/3.
- Token randomness analysis (Burp Sequencer).
- Mobile or thick-client tooling.
- TLS below 1.2 to upstream servers (rustls does not support it; see section 12).

---

## 3. Feature scope

"yes" means in the first packaged release, which is the end of M6 (section 11); a milestone in brackets says when it arrives if not in the early milestones. "1.1" means the M6.5 pack that follows the first release. "M7" and "later" mean designed for but built after that. "No" means out of scope.

### 3.1 From mitmproxy

| Feature | v1 | Notes |
|---|---|---|
| Regular (explicit) HTTP/HTTPS proxy | yes | Default mode, `127.0.0.1:8080` |
| TLS interception with a generated CA | yes | Per-install CA, leaf certificates minted per SNI |
| Reverse proxy mode | yes | `--mode reverse:https://target` |
| Upstream proxy chaining | yes | `--mode upstream:http://corp:3128` |
| SOCKS5 mode | yes (M6) | |
| Transparent, WireGuard, local capture | no | |
| Pass-through for pinned or uninteresting hosts | yes | `ignore-hosts`; automatic after repeated client TLS failures for out-of-scope hosts only (section 4) |
| HTTP/1.1 | yes | Own codec |
| HTTP/2 | yes (M6) | Section 1.3 |
| WebSocket capture | yes | Messages recorded and shown; relay only |
| WebSocket intercept, edit, inject | yes (M6) | |
| Intercept (pause, edit, resume, drop) | yes | Requests and responses, by filter |
| Replay with edits | yes | The Repeater equivalent |
| Server-side replay (mock from recording) | later | Cheap once map rules exist |
| Modify headers and body by rule | yes | `rules` |
| Map remote, map local, block | yes | `rules` |
| Sticky cookies and sticky auth | yes | Subsumed by sessions (3.2) |
| Filter expressions | yes | New readable syntax (section 6.4) |
| Save and load flows | yes | SQLite project; HAR import and export |
| Export as curl, HTTPie, raw | yes | |
| Streaming responses and large bodies | yes | Server-sent events, chunked streams and bodies above a limit are forwarded as they arrive and stored up to a cap (6.5) |
| Anti-cache, anti-compression toggles | yes | |
| Scripting with event hooks | yes | Lua (section 8) |
| Headless mode (`mitmdump`) | yes | `teapot proxy start` |
| Custom commands and key bindings | yes | Command registry; TOML keymap |

### 3.2 From Burp and ZAP

| Feature | v1 | Notes |
|---|---|---|
| Proxy history with search | yes | Full-text search over headers and bodies |
| Scope | yes | Host and path patterns; drives safety and noise filtering |
| Site map | yes | Tree of hosts, paths, parameters |
| Repeater | yes | `flows replay`, `requests send`, TUI editor |
| Intruder / fuzzer | yes | `fuzz`: positions, payload lists, match and extract rules |
| Passive scanner | yes | Runs on every in-scope flow (3.3) |
| Active scanner | yes | Runs on request (3.3) |
| Crawler (spider) | yes | Two modes: fast HTTP crawl, and a browser crawl that drives headless Chromium through the proxy for JavaScript-rendered apps (section 9.1) |
| Content discovery | yes | A `fuzz` preset over path segments with bundled wordlists |
| Session handling | yes | Named sessions, login macros, logged-out detection, CSRF token refresh (section 9.3) |
| Authorization testing (Autorize, ZAP access control) | yes | `authz compare`: replay flows as each session and diff |
| Decoder | yes | `decode` / `encode`, with auto-detection |
| Comparer | yes | `flows diff` |
| Findings and reporting | yes | JSON, SARIF, Markdown |
| Extensions | yes | Lua |
| Automation | yes | The CLI itself; exit codes suitable for CI |
| Authorization matrix | yes | Endpoints against sessions, as a TUI grid and `authz matrix` (9.3) |
| Engagement rules (addresses, window, ceilings, revocation) | yes | From a hallpass pass (9.5) |
| Leads queue | yes | Passive "worth a look" list, separate from findings (9.6) |
| Request minimiser and one-line reproduction | yes | `flows minimise`, `findings repro` (9.7) |
| Macros with automatic correlation | yes | Multi-step sequences that stay valid on replay (9.8) |
| Race-condition testing (Turbo Intruder) | yes | `flows race`; HTTP/1 last-byte sync in M5, HTTP/2 single-packet with M6 (9.9) |
| API import and inference | 1.1 | OpenAPI, Postman, GraphQL introspection in; OpenAPI out; documented against observed (9.11) |
| Hidden parameter discovery (Param Miner) | 1.1 | `params discover` (9.13) |
| JWT workbench | 1.1 | `token` (9.14) |
| Run baselines and diffing for CI | 1.1 | `runs` (9.15) |
| Remote attach over SSH, phone setup by QR code | 1.1 | 10.4, section 4 |
| Request smuggling toolkit | M7 | Needs the byte-exact codec, which v1 already has (9.9) |
| Cache poisoning probes | M7 | 9.13 |
| Out-of-band detection (Collaborator) | M7 | Self-hosted `teapot oob serve` (9.12) |
| Nuclei template support | M7 | HTTP templates only (9.10) |
| SAML and OAuth workbench | M7 | 9.14 |
| Sequencer, Burp-format import | no | |

### 3.3 Checks in version 1

All checks are Lua files compiled into the binary and overridable from the project directory.

**Passive** (no extra traffic):

- Security headers: missing or weak `Content-Security-Policy`, `Strict-Transport-Security`, `X-Content-Type-Options`, framing protection, `Referrer-Policy`, `Permissions-Policy`.
- Cookies: missing `Secure`, `HttpOnly`, `SameSite`; misuse of `__Host-` and `__Secure-` prefixes; session token in URL.
- CORS: wildcard with credentials, `null` origin allowed.
- Information disclosure: server and framework version banners, stack traces, internal IP addresses, source maps, directory listings, secrets matching known key formats.
- Transport: mixed content, sensitive forms over HTTP, cacheable authenticated responses.
- JWT: `alg: none`, long or missing expiry, sensitive claims.
- CSRF: state-changing form or request with no token and no `SameSite` protection.
- Reflection: a request parameter value appears in the response (feeds the active XSS check).

**Active** (sends requests; scope required):

- Reflected XSS, with context detection (HTML, attribute, script, URL).
- SQL injection: error-based, boolean differential, time-based.
- OS command injection (time-based).
- Path traversal and local file inclusion.
- Server-side template injection.
- Open redirect.
- CRLF and header injection.
- Host header injection.
- CORS origin reflection.
- XML external entities (in-band).
- Exposed files: `.git/HEAD`, `.env`, backups, common admin paths.
- Authorization: the `authz compare` engine run as a check.

Blind SSRF and the other out-of-band classes arrive with the interaction server in M7 (9.12), as do request smuggling and cache poisoning checks (9.9, 9.13). The codec is built to allow them from the start.

Things that are suspicious but not vulnerabilities are not findings. They go to the leads queue (9.6).

---

## 4. What "intuitive" and "intelligent" mean here

Concrete behaviours, each a testable requirement.

**Intuitive**

- `teapot` with no arguments on a terminal opens the TUI with the proxy running. When output is not a terminal it prints a short quick-start instead.
- `teapot browser` launches Chromium or Chrome with a throwaway profile, the proxy set, and the CA trusted by key pin. No system certificate install.
- `teapot run -- <command>` runs any command with `HTTP_PROXY`, `HTTPS_PROXY` and the CA variables for curl, Python, Node and Go set.
- The TUI always shows a footer with the keys that work right now. `?` opens help for the current view. The mouse works everywhere.
- Keys are mnemonic and match the CLI verbs: `r` replay, `e` edit, `i` intercept, `f` filter, `s` scan, `/` search, `:` command line, `Ctrl-P` palette.
- The `:` line accepts the same commands as the shell (`:flows list host:api status:5xx`).
- Filters read like a search box: bare words search everything; `host:`, `status:`, `method:` narrow it. No `~u`-style operators to memorise.
- Flow IDs are short integers. `@last`, `@-2` and `@sel` (the TUI selection) work anywhere an ID does.
- Errors say what went wrong and give the command that fixes it. Unknown commands and flags suggest the nearest match.
- If port 8080 is taken, teapot uses the next free port and says so.
- `teapot demo` starts the bundled vulnerable app on loopback and opens the TUI with a checklist tour ("intercept this login", "replay it with `qty=-1`", "scan this form"). Each item ticks off when you do it. This replaces the tutorial video.
- `teapot proxy qr` (1.1) prints a QR code a phone can scan to reach the setup page (proxy address, CA download, per-platform steps).
- One stop key, and `teapot stop`, halts every job and all traffic teapot originates.

**Intelligent**

- **Scope guess.** The first site you browse is offered as a scope: the exact origin, with including its subdomains as a separate choice. A suggestion colours and filters the view at once, but it does not authorize anything. Attack traffic needs a scope the operator confirmed, with `teapot scope add` or one key in the TUI.
- **Noise hiding.** Browser background traffic, telemetry, fonts and static assets are captured but hidden by default. One key toggles them. The status bar shows how many are hidden.
- **Content understanding.** Bodies are decompressed and pretty-printed by sniffed type, not only by header: JSON, forms, multipart, XML, HTML, JWT, base64-wrapped JSON, GraphQL (operation name shown in the list).
- **Session detection.** Login requests, session cookies and bearer tokens are recognised and offered as a named session. Expiry is detected from response changes.
- **CSRF handling.** Tokens that change per response are recognised, and replays refresh them automatically.
- **Insertion points.** Fuzz and scan find every injectable position, including JSON leaves, path segments, cookies, and values nested inside encodings.
- **Deduplication.** Scan and crawl treat `/item/1` and `/item/2` as one endpoint.
- **Baselines.** Active checks learn which parts of a response vary on their own before judging a difference.
- **Pinned clients.** An out-of-scope host whose clients keep rejecting our certificate is switched to pass-through, with a notice. An in-scope host, or one on a name-restricted pass destination, is never switched automatically, because pass-through also ends the name checks of 9.5; teapot shows the `ignore-hosts` command instead.
- **Next steps.** Text output ends with the likely next command; JSON output carries the same in `advice`.
- **Leads.** teapot keeps a ranked list of things worth a look (a parameter that looks like an object ID, an admin-looking path, a value that differs between two users) so nobody has to scroll history to decide what to test next (9.6).
- **Correlation.** In a recorded multi-step sequence, teapot works out which response values feed later requests, so any step can be replayed or fuzzed with the rest kept valid (9.8).
- **Minimal reproductions.** Every finding carries the smallest request that still triggers it (9.7).
- **Scope from the pass.** When a hallpass pass is attached, its informational `hostname` fields seed the scope suggestion (9.5).

---

## 5. Architecture

### 5.1 Process model

One engine per project, many clients.

```
            ┌────────────────────────── engine (one process per project) ─────────────────────────┐
 browser ──▶│ listener ─▶ connection task ─▶ flow pipeline ─▶ upstream pool ──▶ target            │
            │                 │                │  ▲                                                │
            │                 │                ▼  │ hooks                                          │
            │                 │           Lua host (two states)                                    │
            │                 ▼                                                                    │
            │            event bus ──▶ store writer (own thread, SQLite) ──▶ project.db + blobs    │
            │                 │                                                                    │
            │            command registry ◀── control socket (Unix, NDJSON)                        │
            └─────────────────┼────────────────────────────▲──────────────────────────────────────┘
                              ▼                            │
                    TUI (in-process or attached)     CLI commands, agents, Lua `teapot.cmd`
```

- The engine owns the proxy, the store writer, the Lua host and the command registry.
- `teapot proxy start` runs it headless. `teapot` (TUI) starts it in-process if none is running for the project, otherwise attaches.
- Either way the engine exposes a control socket, so an agent can drive the session a human is watching.
- CLI commands connect to the socket. Read-only commands (`flows list`, `findings list`) fall back to opening the database read-only when no engine is running, so recorded projects are always inspectable.
- **One engine, provably.** The engine holds an exclusive lock file in the project for its whole life. Start-up, migrations and removal of a stale socket all happen under that lock, so two simultaneous starts end as one engine and one attached client. Every project has a random ID, created with it.
- **Handshake.** A client's first message is answered with the project ID, an engine instance ID and the protocol version, and the client checks them before sending a command. A socket that exists but does not answer is reported as "engine busy or unreachable", never treated as absent, so a slow engine cannot cause a second writer to start.
- **`@sel` belongs to one TUI.** With one TUI attached it resolves to that TUI's selection; with several, the CLI must name the client or give an ID. `@last`, `@-2` and `@sel` are resolved once, when the command is accepted, and the reply states the IDs they resolved to.
- **Quitting the TUI.** If the TUI owns the engine and jobs, paused flows or launched browsers are active, quitting asks: stop everything, or leave the engine running in the background. On a lost terminal (SIGHUP) the engine keeps running headless.
- Control protocol: newline-delimited JSON over a Unix socket in `$XDG_RUNTIME_DIR/teapot/<project-id>.sock`, mode 0600. Request is `{id, command, args}`. Reply is the same envelope the CLI prints. Streaming commands (`flows tail`) send one object per line. A slow client that falls behind is told there was a gap and re-reads from the store; the engine never buffers without limit for it.

### 5.2 Workspace layout

| Crate | Contents | Runtime dependency |
|---|---|---|
| `teapot-core` | Flow model, HTTP/1 codec, body decoding, filter language, scope, insertion points, diffing, inference heuristics | none (sans-io) |
| `teapot-store` | SQLite schema, writer thread, queries, HAR import and export | none (threads) |
| `teapot-lua` | Lua host thread, the `teapot` Lua API, bundled checks | none (threads) |
| `teapot-engine` | Listener, TLS and CA, connection tasks, upstream pool with the hallpass gate, replay client, crawler, scanner, fuzzer, sessions, macros, event bus | asupersync |
| `teapot-oob` (M7) | Out-of-band interaction server: DNS and HTTP listeners, interaction log, polling API | asupersync |
| `teapot-api` | Command registry, argument and result types, JSON schemas, control socket server and client | asupersync (server), std (client) |
| `teapot-tui` | Views, widgets, engine bridge | frankentui |
| `teapot` | `clap` front end, output formatting, `doctor`, `guide` | none |
| `teapot-impersonate` | Optional upstream backend with browser TLS and HTTP/2 fingerprints | tokio (private runtime), behind a feature |
| `teapot-testbed` | A deliberately vulnerable web app for end-to-end tests | asupersync |

The split keeps everything that parses hostile input free of async code, so it can be fuzzed and property-tested directly, and keeps frankentui in one crate. asupersync reaches four crates, as the table shows (see 1.1). `teapot-testbed` is built up milestone by milestone (section 11), not at the end.

### 5.3 Dependencies

Versions current on crates.io on 2026-11-18. Pin the two pre-1.0 libraries exactly.

| Need | Crate | Notes |
|---|---|---|
| Async runtime, TCP, DNS, timers, channels, signals | `asupersync =0.6.2` | Features: `tls`, `tls-native-roots`, `compression`; never `simd-intrinsics` |
| TLS | `rustls 0.23` (ring) through asupersync's `TlsAcceptor` / `TlsConnector` | Both accept a raw rustls config and any stream |
| Certificates | `rcgen 0.14` | CA and leaf minting |
| TUI | `ftui =0.7.0` and every `ftui-*` crate pinned `=0.7.0` | Newest release that builds on stable (1.2). Extras features: `syntax`, `clipboard`, `help`, `theme` |
| Lua | `mlua 0.12`, features `lua54`, `vendored`, `serialize` | Builds on stable; Lua compiled in, no system dependency |
| Storage | `rusqlite 0.43`, bundled, with FTS5 | Used directly on our own thread, not through asupersync |
| CLI | `clap 4` (derive) | |
| HTTP/1 header parsing | `httparse 1.10` with its lenient options, wrapped by our codec | Falls back to our own scanner when it refuses |
| HTML | `html5ever` (via `scraper`) | Crawler, form extraction, reflection context |
| Compression | `flate2`, `brotli`, `zstd` | Size-limited decoders |
| Engagement rules | `hallpass` 0.1.0, `default-features = false` | Not publishable yet: no remote (1.5, 12). Pinned revision `df90119`. Brings `time`, `toml`, `sha2`, `serde`, `serde_json`, `thiserror` |
| Misc | `serde`, `serde_json`, `url`, `regex`, `publicsuffix`, `blake3`, `toml` | |
| Logging | `tracing`, `tracing-subscriber` | Structured, to a size-capped rotating file; credential headers masked |
| After the first release (M6.5, M7) | A QR encoder; a YAML parser for OpenAPI and Nuclei templates (`serde_yaml` is unmaintained); RSA and ECDSA signing for the JWT workbench (`ring` is already in the tree through rustls) | Chosen and compile-tested at the start of the milestone that needs them |
| Tests | `insta`, `proptest`, `cargo-fuzz` | |

Explicitly not used in the default build: `tokio`, `hyper`, `h2`, `reqwest`, `asupersync-tokio-compat`.

Optional `impersonate` feature (decision 1.4): `wreq 6` and `wreq-util 3` (both Apache-2.0), which bring tokio, a hyper fork and BoringSSL (needs `cmake` and `clang`). Confined to a `teapot-impersonate` crate with its own runtime thread.

### 5.4 Threads and the async boundary

- **asupersync runtime** (multi-thread): all network I/O. Structured concurrency suits a proxy: each connection is a region, and closing it cancels its upstream work.
- **Store writer thread**: owns the write connection. Receives batches from the event bus and commits every 50 ms or 500 events. Readers use their own WAL connections and keep read transactions short (never across a UI frame or an idle `tail` wait), so the WAL can be checkpointed; the writer checkpoints periodically and truncates on clean shutdown.
- **Indexer thread**: full-text indexing, behind the writer and never inside its commit (6.6).
- **Lua hook thread**: one Lua state for the synchronous proxy hooks only. The engine sends a hook call and awaits a reply with a deadline (section 8).
- **Lua check thread**: a second Lua state for passive checks, lead rules, commands and active checks. A check that sends a request yields its coroutine while asupersync does the I/O, so many probes are in flight on one thread and none of them delays a hook. More check threads are added only if measurement asks for them.
- **TUI thread**: frankentui's loop.

Bridging uses bounded queues, counted in records and in bytes, with std channels on the thread side. No lock is held across an await. What happens when a queue is full is decided per queue, not left to chance:

- **Capture to the store** applies backpressure: the proxy stops reading more body from the peer until the writer catches up. A browser may slow down; evidence is not silently lost. If the store fails (disk full), capture stops and the engine says so persistently in status.
- **Notifications to a UI or tailing client** are lossy by design: at most one "something changed" notice is outstanding, and the client re-reads from the store.
- **Stop and cancel** travel on their own path and are never queued behind data.

`teapot proxy status` shows queue depth in bytes, the age of the oldest uncommitted flow, and any capture failure.

---

## 6. Core components

### 6.1 Flow model

A flow is one request and its response, with everything needed to reproduce it.

- `id`: integer, per project, monotonic.
- Connection facts: client address, server address, TLS version, cipher, SNI, ALPN, upstream certificate chain.
- Request and response: start line, headers as an ordered list of raw name and value bytes, body reference, trailers, timestamps (start, headers done, body done).
- Raw bytes exactly as received, and separately the bytes as sent after edits.
- State: `live`, `intercepted`, `complete`, `error`, `passthrough`.
- Origin: `proxy`, `replay`, `crawl`, `scan`, `fuzz`, `script`; with a parent flow where relevant.
- Annotations: tags, note, session name, matched rules, findings.
- WebSocket flows add an ordered message list (direction, opcode, payload reference).

Header names and values are bytes, not strings. Order, casing and duplicates are preserved.

### 6.2 HTTP/1 codec

Sans-io: fed bytes, yields events (`Head`, `BodyChunk`, `End`, `Malformed`).

Three jobs that the first draft ran together are kept apart: capturing, forwarding, and sending raw.

- **Capture is tolerant and complete.** The original bytes of every message head are kept, within fixed limits, with each oddity recorded as an anomaly on the flow: bare LF, whitespace before the colon, obsolete line folding, invalid characters, duplicate headers.
- **Forwarding requires one unambiguous framing.** Oddities that do not change where the message ends are forwarded and noted. A head whose length is ambiguous or invalid (conflicting `Content-Length` values, `Content-Length` with `Transfer-Encoding`, an unparseable chunk size) is not forwarded: the client gets a 400, or a 502 if the fault is the server's, the flow is kept with its bytes and marked `malformed`, and the connection is closed. **A parse error never opens a tunnel**: once the next byte could belong to a different message, it cannot be assigned to a flow, a pass decision or a user. If a body turns out to be cut short after earlier chunks were already forwarded, the flow is marked `interrupted` and both connections are closed and not reused.
- **Forwarding writes a valid next-hop message.** Headers keep their order and casing, but a request received in proxy form is rewritten for the origin: absolute-form target to origin-form, and `Proxy-Authorization`, `Proxy-Connection` and the hop-by-hop headers named in `Connection` removed, so proxy credentials never reach the target. The flow records both what the client sent and what went upstream. An edited message is re-serialised from the header list with `Content-Length` corrected.
- **Raw send is exact and explicit.** `flows replay --raw`, `requests send --raw` and the smuggling toolkit write the bytes they are given, with no correction. This path is only reachable from commands, so it is always originated traffic under scope and pass.
- **Framing is decided in one place**, as one of empty, fixed length, chunked or until-close, from the method and status as well as the headers: responses to `HEAD`, and `1xx`, `204` and `304`, have no body whatever `Content-Length` says; an HTTP/1.0 response may end at close, and that connection is not reused.
- Handles `CONNECT`, `Upgrade` (an explicit, permitted protocol switch, which is the only way a stream becomes a WebSocket relay or a tunnel), `Expect: 100-continue` (relayed before the body is read), chunked bodies with trailers, and pipelining (read in order within a bounded read-ahead).
- **Limits**, all configurable: 64 KB of headers and 256 header lines per message; timeouts for connect, TLS, headers and idle keep-alive; a cap on concurrent connections. Decoders for inspection stop at 20 MB of output, an expansion ratio of 100, and three nested encodings; `deflate` is accepted both zlib-wrapped and raw.
- **Loop guard.** A request whose target is one of teapot's own listeners (directly or through a `map-remote` rule) is refused, except for the setup page.
- Fuzzed with `cargo-fuzz` from the first commit, since it parses attacker-controlled input.

### 6.3 Proxy and TLS

Connection handling:

1. Accept. Peek the first bytes: TLS ClientHello, HTTP request, or (later) SOCKS.
2. For `CONNECT host:port`: reply 200, then peek again. TLS goes to interception; anything else becomes a raw tunnel recorded as a TCP flow summary.
3. Hosts matching `ignore-hosts` are tunnelled untouched. The tunnel's target still goes through the pass gate (9.5), and a tunnel is recorded as a TCP flow summary.
4. Interception: accept TLS with a rustls `ResolvesServerCert` that mints (or fetches from cache) a leaf certificate, ALPN `http/1.1`. The name is the SNI name, or the `CONNECT` authority when the client sends no SNI. That is always the case for `https://192.0.2.10/`, since TLS does not allow an IP address as a server name; the certificate then carries an IP subject alternative name, not a DNS one. Bare-IP targets are normal in pass-driven work, so this is tested from M1.
5. Run the HTTP/1 loop: read request, run the pipeline (6.5), send upstream, read response, run the pipeline, reply.

Certificates:

- CA generated on first run in `~/.local/share/teapot/ca/`, key mode 0600, ECDSA P-256. `teapot ca show|export|install|regenerate`.
- Leaf certificates are ECDSA P-256, minted in well under a millisecond, and built to what current browsers accept: a subject alternative name (DNS or IP), not a CA, server-authentication usage, start time backdated a day for clock skew, valid for under 398 days. They are cached in memory by name in a bounded least-recently-used cache (about 2,000 entries), so a client cannot grow it without limit by inventing names.
- `http://teapot.invalid/` served through the proxy offers the CA for download with per-platform instructions (mitmproxy's `mitm.it` idea). It answers `GET` and `HEAD` only and is off in reverse mode, where it could shadow the target.

Listeners:

- The main listener is for the operator's browser and tools.
- Every browser the engine starts for a job (a crawl, a clearance solve) gets its own loopback listener on a free port, tied to that job. Whatever arrives there is known to be that job's traffic, whatever page script caused it, and is held to scope and pass as originated traffic (6.5, 9.1).

Upstream:

- Connection pool keyed by scheme, host, port, proxy and TLS settings.
- Certificate verification on by default with the system roots. `--insecure` or a per-host rule lets a failed verification through. The verifier is wrapped so that the chain the server presented and the verification result are recorded on the flow either way.
- Client certificates per host.
- Upstream proxy support (HTTP `CONNECT`; SOCKS5 later).

WebSocket: after a 101 the stream goes to a frame relay built on asupersync's frame codec. The `Sec-WebSocket-Extensions` offer is stripped from the handshake so messages are uncompressed and readable.

### 6.4 Filter language

One language for the TUI filter bar, `flows list`, intercept rules, rule matching and Lua hook selection.

```
login                          bare word: search URL, headers and bodies
host:api.example.com           field match (glob)
status:5xx  status:>=400       classes and comparisons
method:post  path:/admin/*     
req.header:authorization       header present;  req.header:content-type=json  value contains
res.body:"stack trace"         body contains (quoted phrase)
body~/user_id=\d+/             regular expression
type:json  size:>1mb  time:>2s 
is:intercepted  is:replay  has:finding  tag:todo  session:admin  in:scope
a b        AND                 a or b      OR          -a  /  not a      NOT        ( )
```

- Compiles to a predicate over a flow, and where possible to SQL so history queries stay fast. Body search uses the FTS index.
- On the command line `not a` is the form to use, because a leading `-` reads as a flag. `--filter '<expr>'` takes any expression, `-a` included, and the TUI filter bar accepts both.
- The TUI offers completion for field names and for values seen in the project (hosts, tags, sessions).
- Errors point at the offending token and suggest the nearest field.

### 6.5 Flow pipeline

Each request and response passes through ordered stages. Lua hooks and built-in features are both just stages.

Each direction runs in two phases, headers then body, so that traffic which never ends, or is too big to hold, is not made to wait for its end.

**Headers phase.** Runs as soon as the head is parsed: scope tagging, header rules, Lua `request_headers` / `response_headers` hooks, and the decision to buffer or stream. A message is streamed when:

- the response is `text/event-stream`;
- its declared length is above the buffer limit;
- a rule or a headers hook says so;
- or a chunked body passes the buffer limit part-way, in which case it switches to streaming at that point and the flow says that body stages were skipped.

**Body phase, buffered.**

- Request: session application (cookies, headers, token refresh) → rules (block, map, modify) → Lua `request` hooks → intercept (if a rule matches) → pass and scope decision on the final request → upstream.
- Response: decode for inspection (forwarded bytes untouched unless edited) → rules → Lua `response` hooks → intercept → session learning (new cookies, logged-out detection) → client → passive checks (off the hot path) → store.

**Body phase, streamed.** Chunks are forwarded as they arrive and recorded up to the capture cap. Body rules, body hooks and intercept do not run; header edits made in the headers phase still apply. Passive checks see the captured prefix.

A stage may edit the message, answer it locally, drop it, or tag it. Every edit is recorded so the flow shows both what the client sent and what went upstream.

**Provenance decides which policy applies.** Each flow carries where it came from, fixed when it enters the engine and kept through edits and retries:

- **Relayed**: a request from a client on the main listener that no stage changed. Only this gets the relay allowance of 9.5.
- **Originated**: everything teapot sends on its own account (replay, crawl, scan, fuzz and the rest), everything arriving on a job's listener (6.3), and any relayed request that teapot changed in destination, credentials or content: by a rule, a session, a Lua hook or the intercept editor. An edited request is teapot's request.
- If it cannot be told which, it is originated.

The decision is taken on the final request, immediately before it is written, including when the connection comes from the pool.

### 6.6 Storage

A project is a directory:

```
.teapot/
  project.db        SQLite, WAL
  blobs/ab/cdef…    bodies over 256 KB, named by BLAKE3 hash
  config.toml       declared settings: scope, rules, pinned hosts, pass path and policy, rates, browser
  scripts/          project Lua scripts and check overrides
  macros/           macro definitions (no credentials)
  lock              held by the running engine
```

Each thing has one home. `config.toml` holds what a person declares and might commit: no secrets. Commands that change it rewrite it atomically and tell the engine; a hand edit takes effect on `teapot config reload` (policy keys excepted while locked, section 13). `project.db` holds what the engine observes and anything sensitive: flows, live session state (cookies, tokens), clearances, findings, jobs. The project directory is created mode 0700 and every file in it 0600, including SQLite's side files, temporary files and blobs.

- Project lookup: `--project <dir>`, else the nearest `.teapot/` walking up from the working directory, else a default scratch project under `~/.local/share/teapot/projects/default`. `teapot projects init` creates one here.
- Tables: `flows`, `messages`, `blobs` (small bodies inline, deduplicated by hash), `ws_messages`, `findings`, `leads`, `sessions` (live state), `clearances`, `sitemap_nodes`, `params`, `api_specs`, `jobs` (crawl, scan, fuzz runs, each with a snapshot of the scope and settings it ran under), `baselines`, `events` (audit log of commands run, each with the pass ID and digest in force; arguments that are secrets are recorded as references, not values).
- **Headers are not rows.** A message's headers are stored as one ordered blob on `messages`, exact in bytes, order, casing and duplicates. The fields that filters use most (method, host, port, path, status, content type, sizes, duration, origin, session, scope and noise flags) are indexed columns on `flows`. A fuzz run at a few hundred requests a second would otherwise mean thousands of header-row inserts per commit. Filters on an arbitrary header go through the text index or scan the rows the other terms selected.
- **Full-text index, built behind the writer.** One index over URLs and header text, and one over decoded text bodies keyed by body hash, so a body is indexed once however many flows share it; in a fuzz run most responses are the same page. Indexing runs on its own thread in small batches and never inside a capture commit. A new flow may take a moment to become searchable by body, and status shows the backlog. The index is complete, secrets included: finding where a token appears is a core use, and the database is owner-only. Redaction is applied to what leaves the project (section 13).
- Macros are written as TOML under `.teapot/macros/` so they can be read, edited and committed. They refer to sessions and credentials by name and never contain values.
- Raw bodies are stored as received. Decoded views are computed on demand.
- **Completeness is recorded, never implied.** Each stored body has its captured length, its observed length when known, and a state: `complete`, `truncated` (over the 20 MB default cap; the rest streamed through) or `interrupted`. An operation that needs the whole body (replay, diff, minimise) refuses when only a prefix exists and says why, so an empty or short body is never mistaken for the real one.
- **Write order.** A blob file is written to a temporary name, synced, renamed into place and its directory synced before the database row that refers to it is committed, so a committed row never points at a missing file. Syncs are batched with the 50 ms commit. On start-up, flows left `live` by a crash are marked `interrupted`, and blob files no row refers to are removed, under the engine lock.
- **Disk budget.** A per-project budget covers the database, its WAL, the index, temporary files and blobs. When it or the disk is exhausted, capture stops, the proxy keeps relaying, and the failure stays visible in status until dealt with.
- **Backup.** `teapot projects backup <dest>` pauses blob cleanup, takes a consistent database snapshot through SQLite's backup interface (copying `project.db` alone can miss committed transactions still in the WAL) and copies the blobs it refers to. `teapot projects verify` opens a project and checks every reference and hash.
- Schema versioned with migrations from the start. Benchmarked in M1 with 100,000 flows, mixing ordinary browsing with fuzz output that is 80% duplicate bodies, for ingest rate, `flows list` latency and search latency.

---

## 7. CLI

Follows the repository's CLI conventions (`.agents/edict/design/cli-conventions.md`): noun then verb, three output formats, object envelope with `advice`, errors on stderr with a fix, `--dry-run` on mutations.

**Exit codes.** The convention's three, plus two of teapot's own so that a script can tell "found something" and "not permitted" from a mistake without reading stderr:

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Usage or input error |
| 2 | System or runtime error (I/O, network, engine unreachable) |
| 3 | A gate failed: findings at or above `--fail-on`, or a run too incomplete to judge (9.15) |
| 4 | Refused by scope, pass or policy lock |

JSON output carries a stable `reason` beside the code. One thing to settle with the sibling tools: hallpass and playpen use 2 for "refused" and 1 for every other error, which is neither this table nor the repository convention.

**Destructive commands**, by the convention's levels:

- Level 2 (`--yes` when not interactive): `flows delete`, `projects remove`, `ca regenerate`, `pass detach`, `flows minimise` and `macros verify` on requests that are not `GET` or `HEAD`.
- Level 3 (typed confirmation at a terminal, no flag skips it): `ca export --with-key`, `smuggle probe --confirm`, `scripts trust` for a project not trusted before, `browser --unsafe-no-sandbox`.

One deliberate difference: you asked for `--json` everywhere, so `--json` is a documented flag on every command (equal to `--format json`), not a hidden alias.

### 7.1 Command map

```
teapot                                   TUI (terminal) or quick-start text (pipe)
teapot guide [topic]                     task-oriented walkthroughs for agents and humans
teapot schema [command]                  JSON schema of any command's arguments and output

teapot demo                              vulnerable practice app plus a guided tour
teapot stop                              halt every job and all traffic teapot originates

teapot proxy start|stop|status           run the engine headless; --listen, --mode, --detach
teapot proxy qr                          QR code for phone setup (1.1)
teapot engine pipe                       bridge standard input and output to the control socket; used by --remote
teapot pass attach <file>|show|detach    hallpass pass for this project
teapot pass check <url|host:port>        would the pass allow this, and why not
teapot hosts add|remove|list|suggest     pin what a name resolves to
teapot --enforce …                       run the engine under playpen with the attached pass
teapot browser [url]                     launch a pre-configured browser
teapot run -- <cmd…>                     run a command through the proxy
teapot ca show|export|install|regenerate

teapot flows list [filter]               history; --filter, --limit, --sort, --fields
teapot flows show <id>                   --part request|response|headers|body, --raw, --decoded
teapot flows tail [filter]               stream new flows as they complete
teapot flows replay <id>                 resend; --set, --header, --body, --session, --times
teapot flows diff <a> <b>
teapot flows export <ids|filter>         --as har|curl|httpie|raw
teapot flows import <file.har>
teapot flows tag|note|delete …
teapot flows minimise <id>               smallest request with the same response; --keep <filter>
teapot flows race <id> --times 20        send copies so they arrive together
teapot requests send <method> <url>      send a new request (curl-like), or --raw <file>

teapot intercept rules add|list|remove   pause flows matching a filter
teapot intercept queue list              flows currently paused
teapot intercept queue resume|drop <id>  resume with optional --set / --header / --body edits
teapot rules add|list|remove|toggle      block, map-remote, map-local, set-header, replace

teapot scope add|remove|list|clear|suggest
teapot sitemap show [host]               tree, or --json
teapot params list [filter]              every parameter seen, with locations and sample values
teapot params discover <id|url>          guess unlisted parameters, headers and cookies
teapot api import <file|url>             OpenAPI, Postman collection, GraphQL introspection
teapot api infer [host]                  write an OpenAPI description of what was observed
teapot api diff [host]                   documented against observed

teapot sessions list|show|capture|create|check|use|remove
teapot authz compare <filter> --sessions admin,user,anon
teapot authz matrix [filter]             endpoints against sessions
teapot macros record|stop|create|list|show|run|check|verify|remove
teapot token decode|edit|sign|crack|attack   JWT in 1.1; SAML in M7

teapot leads list|show|dismiss|promote   things worth a look, ranked
teapot jobs list|stop [--all]
teapot runs save <name>|list|diff <name> baselines for CI

teapot crawl start <url>|status|stop
teapot scan start [filter|url]           --passive, --active, --checks, --profile, --points, --rate, --max-requests, --max-time
teapot scan status|stop
teapot checks list|show
teapot fuzz start <id> --at <position> --payloads <list>   --match, --extract, --rate
teapot fuzz status|results|stop
teapot findings list|show|export|dismiss      export --as json|sarif|markdown
teapot findings repro <n>                minimal request, as teapot and curl commands; --verify resends it

M7:
teapot smuggle probe <url>               request smuggling detection
teapot cache probe <url>                 unkeyed inputs and poisoning, always with a cache buster
teapot templates list|run <dir>          Nuclei HTTP templates
teapot oob serve|status|poll             out-of-band interaction server

teapot scripts list|new|check|run|reload|trust
teapot lua eval '<code>'                 off while the policy is locked (section 13)
teapot decode|encode <text>              auto-detects on decode; --as base64|url|hex|html|jwt

teapot projects init|list|show|remove|backup|verify
teapot config list|get|set|unset|path|reload
teapot doctor [--fix] [--target <url>]
teapot version
```

The commands marked 1.1 in section 3.2 (`api`, `params discover`, `token`, `runs`, `proxy qr`, `--remote`) are listed here because the command set is designed as a whole; they ship in M6.5.

Global flags: `--project`, `--pass <file>`, `--enforce` / `--no-enforce`, `--lock-policy`, `--remote <user@host>` (10.4), `--format text|pretty|json`, `--json`, `--no-color`, `--quiet`, `--yes`, `--dry-run`.

### 7.2 Designed for agents

- **Self-teaching help.** Every command's `--help` has a one-line summary, usage, real examples and an "agent workflow" block showing the calls before and after it. `teapot guide` gives end-to-end recipes ("test a login form", "find IDORs").
- **Stable JSON.** Always an object, a named collection key, and an `advice` array. `teapot schema` publishes the shapes; they are snapshot-tested so changes are deliberate.
- **Token-efficient text.** ID first, two-space columns, no prose, a `Next:` line. `--fields` selects columns. Bodies are truncated by default with the exact command to get the rest.
- **No hidden state.** Nothing depends on a previous command's environment. The project is found from the working directory or `--project`.
- **Idempotent where possible.** `proxy start` when already running returns the running instance. `scope add` of an existing entry is a no-op.
- **Blocking and non-blocking jobs.** `scan start --wait` blocks and exits 3 if findings at or above `--fail-on` exist, or if the run was too incomplete to judge; without `--wait` it returns a job ID for `scan status`.
- **Budgets before sending.** Every job has a request budget and a time budget. `--dry-run` on `scan`, `fuzz` and `crawl` prints the estimated request count beside what is left of the pass ceiling, so an agent can see the cost before it spends it.
- **Safe to hand to an agent, within stated limits.** Active commands refuse out-of-scope targets with exit 4 and name the `scope add` command. With a pass they also refuse anything the pass does not permit. An engine started with a pass locks its policy for its lifetime (section 13): no client can detach or swap the pass, loosen `pass.*`, trust scripts or run `lua eval`. That stops drift through teapot's own interface. It does not contain an agent that shares your shell, which can edit files and run other programs; that is what playpen is for. Rate limits are on by default. Every state-changing command is written to the project's audit log.
- **"What should I look at next" is a command.** `teapot leads list --json` gives an agent a ranked work list, each lead with the command that follows it up.
- **Terminal safety.** Captured bytes are escaped in `text` and `pretty` output so a hostile response cannot inject terminal control sequences. `--raw` is the explicit opt-out.

### 7.3 Example

```
$ teapot flows list host:api.example.com status:5xx --limit 2
412  POST  api.example.com  /v1/orders       500  1.2kb  json  83ms
398  GET   api.example.com  /v1/users/17     502  0      -     30s
Next: teapot flows show 412

$ teapot flows replay 412 --set json:items[0].qty=-1 --json
{"flow":{"id":431,"parent":412,"status":500,"length":1310,"time_ms":91,
 "diff":{"status":"same","body_similarity":0.97}},
 "advice":[{"level":"info","type":"next","message":"teapot flows diff 412 431"}]}
```

---

## 8. Lua scripting

`mlua` with vendored Lua 5.4. Scripts are trusted code, as mitmproxy add-ons are; this is documented, not sandboxed.

There are two Lua states, each on its own thread, and every script is loaded into both:

- **The hook state** runs the synchronous proxy hooks, which sit in the path of live traffic. A hook may transform the message and read snapshots (`t.store`, `t.scope`, the flow). It may not send traffic or call a command: `t.http.send` and `t.cmd` return a documented error there, because either could wait on this same thread and stop every connection. The engine waits for a hook with a deadline. On timeout the flow continues unedited, the flow and script are recorded, and a late reply is ignored.
- **The check state** runs passive checks, lead rules, Lua-defined commands and active checks. Calls that wait on the network (`ctx:send`, `ctx:baseline`, `ctx:timing`, `t.http.send`) yield the calling coroutine while asupersync does the I/O, so one thread carries many probes in flight, and a five-second timing probe delays nothing else. A stopped job drops its coroutines and discards late responses.
- Globals are not shared between the two. State a hook and a check both need goes through `t.store`, which the engine backs.
- An instruction limit applies per hook call and per coroutine resume. It cannot interrupt a blocking native call, which is one more reason hooks may not make them.

### 8.1 Shape of a script

```lua
-- .teapot/scripts/add-debug-header.lua
local t = require("teapot")

t.on("request", { filter = "in:scope method:post" }, function(flow)
  flow.request.headers:set("X-Debug", "1")
end)

t.on("response", { filter = "type:json" }, function(flow)
  local body = flow.response:json()
  if body and body.debug then flow:tag("debug-enabled") end
end)

t.command("orders.dump", { help = "List order IDs seen" }, function(args)
  return t.flows.list("path:/v1/orders/*"):map(function(f) return f.request.path end)
end)
```

### 8.2 API surface

- **Hooks:** `request_headers`, `request`, `response_headers`, `response`, `websocket_message`, `flow_error`, `tls_connect`, `start`, `stop`. Each takes an optional filter so the host only crosses into Lua for matching flows. The headers hooks run before the body is read and can mark a flow to be streamed (6.5); the body hooks do not run on streamed flows.
- **Flow objects:** read and write access to method, URL parts, ordered headers, body (raw, text, JSON, form), plus `flow:tag`, `flow:note`, `flow:drop`, `flow:respond{…}`, `flow:intercept`.
- **Checks:** `t.check.passive{ id, title, severity, run = function(flow) … end }` and `t.check.active{ …, run = function(ctx) … end }`. An active check receives insertion points and helpers: `ctx:send(point:with(payload))`, `ctx:baseline()`, `ctx:differs(a, b)`, `ctx:timing(…)`, `ctx:report{…}`.
- **Leads:** `t.lead{ id, title, weight, run = function(flow) … end }` (9.6).
- **Engine access:** `t.http.send` (bound by scope and pass like everything else; not available in hooks), `t.flows.list/get`, `t.sessions`, `t.scope`, `t.findings`, `t.store` (per-script key/value, kept by the engine and visible from both states), `t.log`.
- **Commands:** `t.command` registers a command that then exists in the CLI, the TUI palette and the control socket. `t.cmd("flows.replay", {…})` calls any command.
- **Utilities:** encoders and decoders, hashing, JWT parsing, HTML query by CSS selector, regular expressions, JSON.

### 8.3 Loading

- Order: bundled scripts, then `~/.config/teapot/scripts/`, then `.teapot/scripts/`. A later script with the same check ID replaces an earlier one.
- Project scripts run only at a revision the user approved. Approval is `teapot scripts trust`, stored in the user's own state directory against the project ID and each file's digest, so it does not travel with a copied project. A changed file is disabled and reported until trusted again; a trusted new revision is swapped in atomically. For script development, `teapot scripts trust --follow` approves changes to the project's scripts as they are saved, until the engine stops; it is refused while the policy is locked.
- `teapot scripts check` reports syntax and API errors without running anything.
- `teapot scripts new <kind>` writes a commented template (hook, passive check, active check, command).

---

## 9. Testing features

### 9.1 Crawler

Two modes behind one command. `teapot crawl start <url>` picks the browser mode when the first page is a JavaScript shell (little HTML, a root mount element, script bundles) and a Chromium is installed; `--mode http|browser` overrides the guess.

Common to both:

- Seeds from a URL or from proxy history.
- Stays in scope. Depth, page, time and rate limits. Endpoint deduplication by path shape and parameter names.
- Uses a named session if given, so it crawls authenticated areas and stops when the session logs out.
- Avoids destructive-looking links, buttons and forms by default (logout, delete), configurable.
- Everything requested is an ordinary flow with origin `crawl`.

**HTTP mode.** Fast and dependency-free. Follows links, forms (submitted with typed dummy values), `robots.txt`, `sitemap.xml`, and URLs found in JavaScript and JSON by pattern. Also reads script bundles and source maps for route tables and API paths, which finds a useful share of a single-page app's endpoints without running it.

**Browser mode.** For React-style apps where the HTML is empty until scripts run.

- Launches headless Chromium with a throwaway profile and the CA pin, pointed at a proxy listener that exists only for this job (6.3).
- Because the browser's traffic goes through our proxy, the crawler does not have to extract requests from the page. Its only job is to make the app exercise itself; every API call it triggers is captured as a normal flow.
- Because the listener is the job's own, every request the page causes is attributed to the crawl: a script that fetches a third-party URL, or a redirect off scope, is refused as originated traffic whatever `pass.relay` says, and counted against the job's budget. Out-of-scope subresources are refused; the list of what was refused is in the job's result, since a page that depends on a refused script may not render.
- Control is the Chrome DevTools Protocol over `--remote-debugging-pipe`: JSON messages separated by a NUL byte, on file descriptors 3 and 4 of the child. Handled on a plain thread. No WebSocket client and no browser-automation crate, so nothing pulls tokio in.
- Chromium's own background traffic is switched off by flag (background networking, component updates, sync, first-run, default apps) and its resolver is told to resolve nothing itself, so it has no path around the proxy. The exact flag set is fixed in spike 5, which counts what still escapes.
- Profiles live under the user's cache directory (not the runtime directory, which is memory-backed, and a profile is tens to hundreds of megabytes), are removed on exit, and stale ones are swept at start-up.
- The browser's own sandbox stays on. Target pages are hostile, and a renderer bug with the sandbox off is code running as the user. If the sandbox cannot start (the open question under playpen, 9.5), the browser is not launched; `--unsafe-no-sandbox` is the explicit, confirmed way to do it anyway.
- Per page: wait for the network to go quiet, collect links and client-side routes, then work through interactive elements (buttons, menu items, tabs, inputs, forms) and watch for new requests, route changes or DOM changes after each.
- A page state is identified by route plus a hash of its interactive elements, so the crawl terminates on apps that render the same view under many URLs.
- Version 1 is deliberately shallow: one interaction deep from each state, forms filled with typed dummy values, hard time and action budgets. Multi-step state exploration (wizards, drag and drop, canvas apps) comes later.

Needs a Chromium or Chrome on the machine. `doctor` reports whether one was found, and HTTP mode works without it.

Browser choice (applies to `teapot browser` too):

- Default is whatever stock Chromium, Chrome, Brave or Edge is installed. Nothing is bundled or downloaded.
- `browser.path` and `browser.args` in config select a different Chromium-based executable. It must accept the standard flags we pass (`--remote-debugging-pipe`, `--proxy-server`, `--user-data-dir`, `--ignore-certificate-errors-spki-list`).
- `--headed` runs the crawl in a visible window, which gets past the simplest headless detection and lets you watch.
- Anti-detection builds such as CloakBrowser are not a dependency. It is a closed binary that needs a licence key on every launch, forbids redistribution, and is documented for use through its Playwright and Puppeteer wrappers, not as a plain executable. Whether it accepts the flags above is unknown.
- A stealth browser would gain little here anyway: teapot terminates TLS, so the target sees teapot's TLS handshake, not the browser's. The fix belongs on teapot's upstream side (section 9.4).

### 9.2 Scanner and fuzzer

- **Insertion points** come from `teapot-core`: query and form parameters, JSON and XML leaves, multipart parts, cookies, selected headers, path segments, and nested values (for example JSON inside base64 inside a cookie).
- **Scan job**: selected flows × insertion points × active checks, deduplicated by endpoint shape. Global and per-host rate limits and concurrency. Pause, resume, stop. Progress and results persisted in `jobs`.
- **Keeping the product small.** Left alone, that product is ruinous: 50 endpoints with 40 insertion points each, 12 checks and 15 payloads is 360,000 requests. So:
  - `--profile light|standard|thorough`, default `standard`, sets how much is tried.
  - Every job has `--max-requests` and `--max-time`, with defaults. `--dry-run` prints the estimate beside the pass ceiling that is left.
  - Insertion points carry a class. Ambient ones (`User-Agent`, `Referer`, the session cookie) are tested once per host and session, not once per endpoint, except in `thorough`. `--points query,body,path` selects classes.
  - A cheap probe goes first: two or three harmless requests per insertion point measure whether it reflects, errors or changes the response. In `light` and `standard` the heavy payload sets go only where something responded. This can miss a blind-only issue on a silent parameter, which is what `thorough` and the out-of-band checks (M7) are for.
- **Timing checks** are confirmed alone. A suspected delay is re-tested on a per-host lane that runs one probe at a time, with other scan traffic to that host paused, and is reported only if it scales: a zero-delay control and two different delays, judged against the host's measured latency. A scanner's own concurrency otherwise produces delays that look like `SLEEP(5)`.
- **Findings** carry check ID, severity, confidence, the evidence flows, the insertion point, a description and remediation text. Duplicates across endpoints are grouped.
- **Fuzzer** is the user-driven version of the same machinery: pick positions (`--at query:id`, `--at json:user.role`, or `§markers§` in a raw request), pick payloads (file, range, bundled list, Lua generator), set match and extract rules. Results are a table with status, length, time and difference from the baseline, sortable in the TUI.
- Bundled payload lists are small and curated. Larger lists are a path away (`--payloads ~/SecLists/…`).

### 9.3 Sessions and authorization

A session is a named identity: a cookie jar, extra headers, and optionally a way to log in and a way to tell it has logged out.

- `sessions capture <name>` records the next login seen through the proxy (or takes `--from <flow-id>`) and stores the request as the login macro.
- Logged-out detection is inferred from the response difference between authenticated and unauthenticated requests (redirect to login, 401, marker text) and can be set explicitly.
- When a replay, crawl, scan or fuzz request comes back with a clear logged-out response, the server refused it, so the login macro runs once and the request is retried. A session that is logged out again straight after is paused, with the evidence, instead of looping.
- When the outcome is unknown (a timeout, or a connection lost after the request was sent), nothing is retried automatically unless the method is `GET` or `HEAD`. The action may have happened. The flow shows that bytes were sent and no response came, and repeating it is the operator's decision.
- CSRF tokens are tracked per session and substituted into outgoing requests.
- `--session <name>` works on every command that sends traffic.
- `authz compare` replays a set of flows as each named session (and as no session) and classifies each response as same, different or denied. This is the main IDOR and access-control workflow.
- `authz matrix` shows the same data as a grid: one row per endpoint shape, one column per session, each cell allowed, denied, different or blocked (a challenge, 9.4). A cell is highlighted when it is surprising: an endpoint that only ever appeared in the admin session's own traffic but answers a plain user the same way. The TUI grid opens the pair of flows behind any cell.
- The login macro is the one-step case of a macro (9.8).

### 9.4 Bot protection

Adapted from `~/src/interloper` (`transport.rs`, `solver.rs`), which does this in production against Cloudflare-fronted sites. Three parts.

**Upstream backends.** As in interloper, the wire sits behind one trait with more than one implementation:

- `native`: asupersync and rustls with our HTTP/1 codec. Byte-exact, can send malformed requests. The default.
- `impersonate` (feature, decision 1.4): `wreq` with a browser emulation profile, so the target sees a real Chrome, Firefox or Safari TLS and HTTP/2 fingerprint. It speaks HTTP/2 upstream, which also covers HTTP/2-only targets before M6. It rebuilds requests, so it cannot send malformed ones, and header order follows the profile.
- Chosen per host. The profile is picked to match the client's `User-Agent`, so a Firefox user is not presented upstream as Chrome.

**Challenge detection.** A response is classed as a challenge, not as content:

- Markers from interloper: the `cf-mitigated` header, and "just a moment" or `challenge-platform` near the top of the body. Equivalents for Akamai, DataDome, PerimeterX and Imperva are added as Lua-overridable signatures.
- A challenged flow is tagged `challenge`. The scanner, fuzzer, crawler and `authz compare` treat it as "blocked", never as a response to compare. Without this a WAF turning on mid-scan produces false findings.
- On the first challenge from a host on the `native` backend, teapot switches that host to `impersonate` if available and says so ("api.example.com is behind Cloudflare; now presenting a Chrome fingerprint. Undo: ...").

**Clearance.** Lessons taken directly from interloper:

- A clearance is the cookies (for example `cf_clearance`) plus the `User-Agent` that earned them. It is void under any other `User-Agent`, so replays send that one, with client hints (`Sec-CH-UA` and friends) that agree with it.
- It is bound to the egress IP. The browser that earns it must leave through teapot, which it already does.
- Cached per host, shared by every session on that host.
- A site may challenge only some paths. To earn a clearance for a GET, load that URL; for other methods, load the origin.
- One solve, then one retry. If the retry is challenged again, drop the clearance and stop with a clear error; never loop.

Where teapot differs: it needs no external solver service. The solver is a browser, and teapot has two.

- In manual use, your own browser runs the challenge script. With the impersonating backend its traffic passes, and teapot records the clearance from the flows.
- In jobs (replay, scan, fuzz, HTTP crawl), a challenge pauses the job, the built-in Chromium driver (9.1) loads the challenged URL through the proxy, the clearance is captured, and the job resumes. `--headed` lets you click through an interactive check yourself.
- Interloper's note applies: the automation browser's version must agree with the `User-Agent` it presents, or Turnstile times out. The driver uses the browser's real `User-Agent` and never overrides it.

Limits, stated plainly: this handles fingerprint checks and JavaScript interstitials. It does not solve image CAPTCHAs, and an active scan sends payloads a WAF will block on content no matter what the handshake looks like. For a full test of a protected target, an allowlist from the owner is still the right answer; `teapot doctor --target <url>` reports which protection it sees and what teapot can do about it.

### 9.5 Engagement rules: hallpass

A hallpass pass is the written approval for a test as a TOML file: who approved it, literal addresses with protocol and ports, a validity window, a `revoked` marker, and named ceilings with a ledger beside the file that counts spends across processes. teapot is a consumer of it through the `hallpass` library. Decisions for you are in 1.5.

**Attaching.** `teapot pass attach engagement.pass.toml` records the path in the project config. `--pass <file>` and `TEAPOT_PASS` do the same for one run. teapot never writes the pass. `teapot pass show` prints what `hallpass status` prints (owner, reference, window, destinations, counters) plus how teapot is applying it.

**The gate.** hallpass authorizes addresses, never names, so the check sits where teapot opens a connection:

1. Resolve the host.
2. Ask `Pass::permits_named` for each resolved address with the port, `tcp` and the wire name (below). teapot first turns an IPv4-mapped IPv6 address into its IPv4 form (`IpAddr::to_canonical`); hallpass does not, it refuses the mapped form with `embedded-ipv4`, as it does for NAT64, 6to4, Teredo, ISATAP and SIIT forms. Those are not unmapped: the request fails.
3. Connect only to an address that was allowed, and to that exact address. The socket is opened to the checked address; the name is used only as the TLS server name and the `Host` header. No library is ever handed the name to resolve again, so a DNS answer that changes cannot move a request off the pass.
4. Every redirect, every new connection in the pool and every retry is a new check. A pooled connection is reused only for the address and name it was checked for.
5. If a name resolves to several addresses and some are allowed, teapot uses an allowed one and notes the others on the flow. If none is allowed, that is a refusal to report, never something to route around: the request fails, a job stops work on that host, and the message names the address and says the owner's DNS changed or the pass is incomplete. teapot does not try another name, another backend or a cached older address.

**Names on a shared address.** An allowed address is not enough on the web. If it belongs to a CDN or a shared host, a request with a different `Host` header or server name reaches a site whose owner approved nothing. teapot can send any `Host` it likes, and some checks do so on purpose (host header injection, virtual-host discovery, request smuggling), so this needs its own rule.

- The fix is in hallpass at `df90119`: an optional `names` list on a destination that can only narrow ("this address, and only for these names"). Tools that do not speak names get no allow from such a destination. The API is `Pass::permits_named(&Target, Option<&HostName>, now, needed) -> Decision`; `Pass::permits` is the same with no name. `notes/hallpass-api.md` has the full surface.
- Semantics, read from the source and checked by the spike: the address, protocol and port must match a destination first; a name never grants. The first matching destinations are then looked at together: if any matching destination lists no `names`, or lists the query's name, the answer is `Allowed` with that destination's label. If every matching destination lists names and none has this one, the refusal is `name-required` when no name was given and `name-not-listed` when one was. An unrestricted destination allows any name or none. A name is compared as a whole; `example.com` does not match `app.example.com`, and the reverse.
- When a destination carries that list, teapot checks every name it is about to put on the wire against it: the `CONNECT` authority, the TLS server name, every `Host` header, the authority in an absolute request line, and `:authority` once HTTP/2 exists. All of them, because they can differ. A mismatch is refused like an unlisted address.
- Canonical form, as hallpass enforces it: a pass file must spell each name in lower case, without a trailing dot, in full (`HostName::canonical` refuses anything else). A query is read by `str::parse::<HostName>()`, which accepts upper case and one trailing dot and returns the lower-case name. Both refuse: a port (`a:443`), a non-ASCII name, a wildcard (`*.example.com`, in the pass and in a query), an IP literal, an empty name, an empty label, a label over 63 characters, a name over 253, any character other than letters, digits, `-` and `_`, a label starting or ending in `-`. Single labels and underscores are accepted. A pass lists at most 64 names per destination (`MAX_NAMES`), no duplicates, and an empty list is an error.
- So teapot does this before asking, and hallpass does not: split off and discard the port; remove the brackets of an IPv6 literal (an IP literal carries no name, so it is asked with no name, which a named destination refuses with `name-required`); convert an internationalized name to its `xn--` ASCII form (hallpass has no IDNA; teapot needs a UTS 46 conversion, to be chosen in M1); remove at most one trailing dot, since a second one is refused. A name that still fails to parse is not asked as "no name": on a destination that lists names the request is refused, and teapot refuses it everywhere to keep one rule. Two `Host` headers that disagree are refused on such a destination; checking only the first would let the second reach another tenant. hallpass sees one name per question, so teapot asks once per distinct wire name.
- Gaps against what the plan wanted: no leading `*.` wildcard exists, so an owner who approves "everything under example.com on this address" must list every name or leave the destination unrestricted (stricter than asked, and safe). IDNA and port handling are teapot's job, as above. Nothing else is missing: address and name in one call, own refusal codes, unrestricted destinations valid.
- Checks that work by sending a foreign `Host` are skipped on such a destination and listed as skipped with the reason. They still run where the pass leaves the address unrestricted, which is the owner saying the whole address is theirs.
- Relayed browser traffic is held to the same rule.
- For a destination that lists no names, the same wire names must match teapot's scope for any traffic teapot originates. That is weaker, because scope is set by the operator and not by the owner, and `pass show` says so.
- playpen sees packets and cannot enforce names; under enforcement this rule is still teapot's alone.

One gate covers every backend. Through an upstream proxy, teapot resolves the name itself and asks the proxy to `CONNECT` to the permitted address. Some corporate proxies refuse a bare address or have their own view of DNS; then the request fails with that explanation, and teapot does not fall back to asking the proxy by name. The `impersonate` backend has `wreq`'s own redirect following switched off, so every hop comes back through the gate, and is handed the address the same way; whether `wreq` lets us pin the address per request is to be confirmed when that backend is built. If it does not, hosts under a pass use that backend only under playpen (below), where the kernel holds it to the pass, and otherwise stay on the native backend.

**What is bound.** Originated traffic, as defined in 6.5, is always bound: replay, `requests send`, scan, fuzz, race, macros, minimiser, parameter discovery, every M7 probe, everything a job's browser sends (crawl, clearance solving), and any relayed request that teapot edited. Traffic it relays unchanged for your own browser follows `pass.relay` (decision 1.5): allowed and tagged `off-pass` by default, refused with a local 403 that names the address when set to `block`.

**The window and revocation.**

- A job does not start unless `check_window` passes. It is scheduled to stop at `valid_until`.
- Each request passes its timeout as the `needed` time, so nothing is sent that could still be running when the window closes.
- The pass is re-read every second while the engine runs, and edits are judged by playpen's rules so the two tools never disagree:
  - a pass that permits nothing (revoked, expired, not yet valid, unreadable, invalid) stops every job and all originated traffic, with the reason;
  - a changed `id` or owner, or a change to any destination in use, does the same;
  - any other edit is reported once and the engine carries on under the destinations and end time loaded at start. A new destination or a later `valid_until` applies from the next engine start. Ceilings are the exception: hallpass reads them under the ledger lock at each spend, so a raised or lowered total applies at once.
- One second, against playpen's two, so that under playpen teapot normally stops itself and records why before playpen's SIGTERM arrives.
- This judgement exists today inside playpen (`pass::PassWatch`). Two consumers should not each carry a copy; moving it into the hallpass library is the better home, and is a change to ask for there.
- So the kill switch for a whole engagement is one line in the pass, `revoked = true`, and it stops every hallpass-aware tool, not only teapot. `teapot stop` is the local one.

**Ceilings.** teapot spends one counter, `requests`: one unit per request it originates. If the pass lists `requests`, it is enforced; if the pass has no such counter, the owner set no request limit and nothing is spent.

- A hallpass spend takes a file lock, re-reads the pass, verifies the whole ledger and syncs to disk. That is right for six phone calls and too slow per request for a fuzzer, so the engine keeps one allocator for all jobs: it draws from hallpass in blocks (for example 100, shrinking as the ceiling nears) and hands exact units to whichever job asks, so several small jobs do not each strand most of a block. Single replays spend 1.
- A command that needs a known number of requests at once reserves them all first: `flows race --times 20` obtains 20 units before it opens a connection, so a race is never half-run when the ceiling arrives.
- A block that is not used up stays spent. hallpass has no refund, and the count erring high is the safe direction.
- When the ceiling is reached the job stops with the hallpass refusal message. The TUI header and `jobs list` show what is left.
- Each block spend also re-checks window and revocation under the lock, which is a second path for revocation to land.

**Scope and pass together.** Scope is host and path patterns and says what is interesting. The pass is addresses and says what is permitted. Attack traffic needs both. The pass's `hostname` fields grant nothing but are a good guess, so `teapot scope suggest` offers them. `teapot pass check <url>` explains a refusal in one line: which address the name resolved to and which rule refused it.

**Evidence.** Every job and every audit-log entry records the pass ID and digest in force. Reports (`findings export`) open with the approval: owner, reference, operator, window, digest.

**Pinned names.** `teapot hosts add app.example.test=192.0.2.10` fixes what a name resolves to for this project (useful on its own for staging hosts and virtual-host testing). The upstream connector looks here first, then asks the system resolver. With a pass attached, `teapot hosts suggest` resolves each `hostname` in the pass and each in-scope host, and offers to pin those whose address the pass lists. The operator confirms each one; the pass's text never decides what a name means, which is playpen's rule too.

**Under playpen.** playpen runs a command in a network namespace whose firewall admits only the pass's destinations, and kills it when the pass is revoked or expires. `teapot --enforce …` replaces itself with:

```
playpen run --pass <attached pass> [--only <labels>]
            --host <each pinned name>=<addr>
            --expose <control socket directory> [--display]
            --report .teapot/playpen-report.json
            -- teapot …
```

What each tool does for the other:

- teapot knows HTTP: it refuses with a useful message before sending, counts requests against the ceiling, and records the approval in its evidence.
- playpen knows packets: it covers everything teapot does not control. That means the browser's own connections that bypass the proxy (QUIC, WebRTC, background services), commands started by `teapot run`, Lua scripts, the `impersonate` backend (which settles the open question above: under playpen it cannot leave the pass even if `wreq` resolves for itself), and any bug in teapot's gate.
- The target state is a playpen report with zero dropped packets. A drop means something got past teapot's gate, so the launcher prints playpen's drop list when the engine exits, and `teapot pass show` keeps the last one.

What changes inside the sandbox, and how teapot handles each:

| Inside playpen | Consequence | Handling |
|---|---|---|
| No DNS; names resolve only through `--host` | An unpinned name does not resolve | Pinned names are passed as `--host`. A failed lookup says `pin it: teapot hosts add NAME=ADDR`, and is never reported as "target down" |
| Unlisted destinations are rejected by the kernel | Relayed browser traffic to third parties fails whatever `pass.relay` says | Under playpen, `pass.relay` is forced to `block`, so teapot answers the browser itself and playpen's drop counter stays meaningful |
| A blocked connect fails at once with "No route to host" | Could be mistaken for a dead host, or by a check for a difference | After teapot's own gate allowed the address, this error is classed as `egress-blocked` (the sandbox was started narrower than the pass), and jobs treat it like a challenge: blocked, not a result |
| Nothing outside can connect in, and the host's loopback is unreachable | A browser, phone or tool outside the sandbox cannot use the proxy. `proxy qr` and the interaction server cannot run inside | The browser is started by the engine (`teapot browser`, the crawl), so it is inside. `proxy qr` refuses with the reason. `oob serve` runs elsewhere and is never sandboxed |
| The runtime directory is replaced with a private one, and host Unix sockets are denied unless exposed | A CLI or agent in another terminal cannot see the control socket | The engine puts its socket in a directory the launcher created on the host, under the user's runtime directory, and passed with `--expose`. Clients find it by project ID, and the handshake of 5.1 confirms which engine answered; no path stored inside the project is trusted for this. To be confirmed by spike: that a host process can connect to a socket the sandboxed engine created there |
| Clients outside only send commands | `teapot run -- cmd` typed outside would run `cmd` outside the sandbox | Under enforcement, `teapot run` from outside is refused and says to start it from a shell inside. `teapot browser` is unaffected because the engine starts it |
| A headed browser needs the display socket | `teapot browser` shows nothing | The launcher adds `--display`. Headless crawling needs nothing |
| Loopback destinations in a pass are refused by playpen | A local practice target cannot be enforced | `--only` leaves the label out, or run without enforcement. `teapot demo` needs no pass and no playpen |
| Rules and end time are fixed at start | A widened pass does not apply to the running engine | Same rule in teapot (above), so the two always agree |
| Revocation ends in SIGTERM, then SIGKILL after 3 seconds | The engine may be killed mid-write | On SIGTERM: stop traffic, flush the store, exit, well inside 3 seconds. SQLite's WAL keeps the project consistent even if killed |
| An upstream proxy is one approved address | playpen sees only the proxy; where it forwards is invisible | teapot's gate still checks the real target. Stated in `pass show` when both are in use |

Requirements are playpen's: Linux, unprivileged user namespaces, `nft`, `pasta`, not root. `teapot doctor` runs `playpen doctor --format json` and reports the result. On macOS there is only teapot's own gate.

Not yet known, and added to M0: whether Chromium starts inside playpen's nested user namespace with its own sandbox on, and the control-socket question in the table. If the sandbox cannot run there, an enforced engine launches no browser; teapot never drops the sandbox on its own (9.1).

**Running the TUI under enforcement.** Either `teapot --enforce` runs engine and TUI together inside the sandbox on the terminal it inherited, or `teapot proxy start --enforce --detach` runs the engine inside and `teapot` attaches from outside through the exposed socket.

**Limits.**

- hallpass is advisory, and so is teapot's gate on its own: it binds teapot, not the machine. Enforcement is playpen, above.
- A target behind a CDN has shared addresses that change. The owner has to list them, and the origin's own address is the better thing to put in a pass. teapot reports the exact address that was refused so the gap is easy to see.
- The window uses the system clock.
- The out-of-band server (9.12) receives connections and is not a destination. The payloads that cause them are ordinary requests and are bound.

### 9.6 Leads

A finding claims something is wrong. A lead says "a person would look here". They are kept apart so that findings stay trustworthy and leads can be generous.

- Produced by passive Lua rules (`t.lead{ id, title, weight, run = function(flow) … end }`), by the same host that runs passive checks, off the hot path.
- Bundled rules: a parameter whose value looks like an object ID (numeric, UUID, encoded); a value that differs between two sessions on the same endpoint; a parameter that takes a URL, a file name or a file path; input reflected in the response; admin, debug, internal or versioned paths (`/v1/` when everything else is `/v3/`); state-changing requests with no CSRF defence; uploads; redirects driven by a parameter; verbose errors; GraphQL endpoints with introspection on; JWTs with unusual algorithms or claims; endpoints present in a script bundle but never requested; an OAuth flow with no `state`.
- Ranked by weight, by how rarely the pattern appears in the project, and by whether the endpoint has been tested yet (fuzzed, scanned, replayed with edits).
- Each lead names its follow-up command: `teapot authz compare 412 --sessions admin,user`, `teapot fuzz start 398 --at query:file --payloads traversal`.
- `leads dismiss` takes a scope (this lead, this rule on this endpoint, this rule everywhere) so the list learns. `leads promote` turns one into a finding with your note.
- In the TUI, a Leads tab and a marker on flows that have one.

### 9.7 Request minimiser and reproductions

`teapot flows minimise 412` finds the smallest request that still gets the same response.

- Removes headers, cookies, query and form parameters and JSON leaves by delta debugging: halves first, then single items.
- "Same" means the status and the baseline-aware body similarity from the scanner (9.2), so content that varies on its own does not fool it. `--keep 'status:200 res.body:"role":"admin"'` replaces that with a filter the response must match.
- Answers the everyday question of which cookie or header actually matters, and reports it: "needed: cookie `sid`, header `X-Tenant`; not needed: 14 others".
- Request budget, pass spending and scope apply. Requests that are not GET or HEAD need `--yes`, since every probe repeats the action.
- Every finding gets a minimised reproduction when the scan ends. `teapot findings repro 7` prints it as a `teapot requests send` line and a `curl` line; `--verify` sends it and says whether the finding still reproduces, which is also the retest command after a fix.

### 9.8 Macros with automatic correlation

A macro is a recorded sequence of requests that can be run again and stay valid: log in, add to basket, check out.

**Recording.** `teapot macros record checkout`, then do the steps in the browser, then `teapot macros stop`. Or build one from history: `teapot macros create checkout --from 401,405,412`. Noise (assets, telemetry) is left out.

**Correlation.** For each value in a later request (parameters, headers, cookies, JSON leaves, path segments) that is long or random enough to matter, teapot searches the earlier responses for the same value: `Set-Cookie`, JSON leaves, hidden form fields, `Location`, headers, inline script data. A match becomes an extraction rule on the earlier step (JSON pointer, CSS selector, header name, or a regular expression as a last resort) and a substitution in the later one.

**Checking, without sending.** `macros check` works from the recording alone. It reports every value it could not explain ("step 4 sends `nonce=9f3a…`, which appeared in no earlier response"), which is usually a value made by client-side script, and lists which steps change state.

**Verifying, by sending.** `macros verify` runs the macro twice and confirms that every value that differed between the runs is covered by a rule and every step got the same class of response as when recorded. It is a separate, explicit command because a macro's steps are real actions: verifying a checkout places two orders. It names each state-changing step and how many times it will run, and needs `--yes`. Use it against a staging site or the testbed. A macro that was only checked is marked unverified wherever it is used.

**Use.**

- `teapot macros run checkout --session user` replays the whole sequence.
- `teapot flows replay --macro checkout --step 3 --set json:qty=-1` runs steps 1 and 2 fresh, then the edited step 3.
- `fuzz start` and `scan start` take `--macro checkout --step 3` the same way, re-running the earlier steps as often as the application demands (once per request, or once per expiry).
- Sessions use a macro for login (9.3).
- Macros are TOML under `.teapot/macros/`, readable and editable, with the rules written out. A Lua hook can compute a value the rules cannot.

### 9.9 Race conditions and request smuggling

Both exist because teapot owns its HTTP stack down to the byte.

**Race conditions (M5).** `teapot flows race 412 --times 20` sends copies of a request so that the server processes them at the same moment.

- HTTP/1: open the connections first, send each request except its last byte, then release all the last bytes together.
- HTTP/2 (with M6): all requests on one connection, completed in a single packet.
- `--with 415` races different requests against each other. `--macro … --step n` races one step of a sequence.
- The result table groups responses by status and body so the anomaly stands out: "19 × 409 Conflict, 1 × 200 OK" is nothing; "20 × 200 OK" on a one-time coupon is a finding.
- Needs the native backend. Counts as 20 requests against the pass.

**Request smuggling (M7).** `teapot smuggle probe <url>`.

- Variants: `Content-Length` against `Transfer-Encoding` in both orders, obfuscated `Transfer-Encoding`, `CL.0`, and HTTP/2 downgrade cases.
- Detection is by timing first, which does not affect other users. Confirmation by a differential response is a separate step behind `--confirm`, with a plain warning: on a live site a confirmed smuggle can corrupt another user's request.
- Also available as an active check, off by default.

### 9.10 Nuclei templates (M7)

`teapot templates run ~/nuclei-templates/http/ --tags exposure` runs community templates as active checks.

- Supported: the `http` protocol (path-based and raw requests), variables, payloads and attack modes, matchers (status, word, regex, size, binary, and the common expression helpers) and extractors.
- Not supported: the other protocols (DNS, network, headless, code, file). Templates that need them, or use a helper we have not implemented, are skipped and counted, never half-run. `templates list --unsupported` says which and why.
- Out-of-band placeholders work once the interaction server (9.12) exists.
- Template requests go through the ordinary pipeline: scope, pass, rate limits, sessions, challenge detection. Results are ordinary findings with the template ID as the check ID.
- Templates are not bundled. The user points at a checkout.

The template format is described here from memory, not from a fresh read of its documentation; reading the current schema is the first task of this work.

### 9.11 API import and inference (1.1)

- **Import.** `teapot api import openapi.yaml` (OpenAPI 3, Swagger 2), a Postman collection, or `teapot api import --graphql <url>`, which sends the introspection query. Imported operations appear in the site map marked "not yet seen", with example requests built from the schema. `crawl start --from-api` requests them, safe methods only unless told otherwise.
- **Infer.** `teapot api infer api.example.com` writes an OpenAPI description of what was observed: path templates (the endpoint deduplication from the crawler), parameters with types and sample values, request and response schemas merged across samples, and which sessions could reach each operation.
- **Diff.** `teapot api diff` compares documented with observed. Observed but undocumented endpoints and parameters become leads (shadow API). Documented but never seen is the list of what the test has not covered.

### 9.12 Out-of-band interaction server (M7)

Blind SSRF, blind XXE and blind command injection only show themselves when the target calls out. `teapot oob serve --domain oob.example.net` is the place it calls.

- Runs on a host you control, with the domain's name servers pointed at it. Listens for DNS and HTTP, and HTTPS with a certificate you supply. Automatic certificates and SMTP come later.
- The engine asks it for payload host names, each with a random label tied to the job, check, flow and insertion point that used it. Interactions are matched back by label, including ones that arrive hours later.
- The engine polls over HTTPS with a token. `teapot oob status` checks the delegation and reachability and says exactly what is wrong.
- Unlocks the blind variants of the SSRF, XXE, command injection and template injection checks.
- Everything is self-hosted. A payload host name tells a third-party service which target is being tested, so there is no default public server.

### 9.13 Hidden parameters and cache poisoning

**Hidden parameter discovery (1.1).** `teapot params discover 412` looks for query parameters, body fields, headers and cookies the application reads but never advertises.

- Candidates come from a bundled word list, from every parameter name already seen in the project, and from names found in script bundles.
- Many candidates go in one request. When the response changes against the baseline, the set is halved until the name responsible is found. A few hundred requests cover tens of thousands of names.
- Results are added to the parameter inventory as `discovered`, and each is a lead.

**Cache poisoning (M7).** `teapot cache probe <url>` finds inputs that change the response but are not part of the cache key (headers such as `X-Forwarded-Host`, and unkeyed parameters), then checks whether the changed response is stored. Every probe carries a unique cache-buster parameter, so the poisoned entry is one only teapot will ever request.

### 9.14 Token workbench

`teapot token` works on a token given as text or taken from a flow (`--from 412`), and `--apply 412` replays that flow with the result.

- **JWT (1.1).** `decode`; `edit` claims and header; `sign` with a supplied key; `crack` an HMAC secret against a word list; `attack` runs the known forgeries against an endpoint and reports which are accepted: `alg: none`, RSA public key used as an HMAC secret, `kid`, `jku` and `x5u` injection, expired token, signature removed.
- **SAML (M7).** Decode and re-encode (base64 and deflate), edit assertions, strip signatures, and the signature-wrapping variants.
- **OAuth and OpenID Connect (M7).** Flows are recognised passively and produce leads (no `state`, no PKCE on a public client, token in a URL). Active checks cover `redirect_uri` validation.

### 9.15 Baselines and run diffing (1.1)

For running teapot in CI against a staging site.

- `teapot runs save main` stores the current endpoint set and findings as a named baseline. It can be exported as a file and committed.
- A baseline also stores how the run ended, the check set and its version, the scope, and which endpoints and insertion points were actually evaluated.
- `teapot runs diff main` reports what is new and what is gone: endpoints, parameters, findings. Something is "gone" only if this run evaluated it and did not find it. An entry that was skipped, blocked by a challenge or never reached is "not evaluated".
- `teapot scan start --wait --baseline main --fail-on new` exits 0 only for a run that completed, is comparable with the baseline, and found nothing new. New findings exit 3 with reason `findings`. A run that was cancelled, stopped by the pass, mostly blocked, or made with a different check set also exits 3, with reason `incomplete` or `incomparable`, so an interrupted scan cannot turn a build green.
- This needs findings to have a stable fingerprint: check ID, endpoint shape and insertion point, never flow IDs or timestamps. That is a requirement on the findings model from M5 onward.

---

## 10. TUI

Built on frankentui's Elm-style `Model` (`update`, `view`, `subscriptions`), pinned at 0.7.0 (section 1.2).

The inventory and bridge details below were read from the 0.10.0 source. The widgets named below all exist in 0.7.0 (checked by file), and the `Model` trait has the same shape, but 0.8 changed the `Subscription::run` and `Cmd::Log` signatures, so spike 2 in M0 re-checks this section against 0.7.0 before any TUI code is written.

All frankentui types stay inside a `render_backend` module in `teapot-tui`, as in `seal-tui`. Views and widgets use our own `Event`, `Style` and drawing surface types. That keeps a move to the lower-layer crates only, or to ratatui, inside one module.

### 10.1 Layout

```
┌ teapot  example.com  ● proxy :8080  ⏸ intercept off  session: admin  3 findings ────────────┐
│ pass example-2026-11  7 h left  412 of 500 requests left                                     │
│ Flows │ Sitemap │ Leads │ Findings │ Jobs │ Sessions │ Scripts                              │
├──────────────────────────────────────────────┬───────────────────────────────────────────────┤
│  #   Method Host            Path     St  Size│ Request │ Response │ Timing │ Notes           │
│ 431  POST  api.example.com  /orders  500 1.3k│ POST /v1/orders HTTP/1.1                      │
│ 430  GET   api.example.com  /me      200  412│ Host: api.example.com                         │
│ 429  GET   example.com      /        200  18k│ Content-Type: application/json                │
│ …                                            │                                               │
│                                              │ { "items": [ { "id": 7, "qty": -1 } ] }       │
├──────────────────────────────────────────────┴───────────────────────────────────────────────┤
│ filter: host:api status:5xx                              142 shown · 1,208 hidden (noise)   │
│ r replay  e edit  i intercept  s scan  f filter  / search  : command  ? help                │
└──────────────────────────────────────────────────────────────────────────────────────────────┘
```

Views: Flows (list plus detail), Sitemap (tree plus flows under the node), Leads, Findings, Jobs (crawl, scan, fuzz, race progress and results), Sessions (with the authorization matrix and macros), Scripts (status and log). Overlays: intercept editor, request editor, command palette, help, confirm dialogs, the `teapot demo` tour checklist.

The pass line appears only when a pass is attached. With none it is the single word `unbound` in the header. It turns to a warning colour in the last ten minutes of the window or the last tenth of a ceiling.

### 10.2 What frankentui provides and what we build

Provided and used as is: virtualized list, tree, tabs bar, text input with history, text area (rope, undo, line highlighter hook), command palette, modal stack, toasts, help overlay from the keymap, pane splitting, scrollbar, status line, JSON view, syntax tokenizers (JSON, HTML, JS, CSS), key map with chords and a TOML file format, mouse hit testing, focus management, OSC 52 clipboard, headless `ProgramSimulator` and snapshot harness.

To build:

- **Flow table** on the virtualized list: column layout, typed sort keys, header click. The built-in `Table` materialises every row and sorts cell text, which will not do for 100,000 flows.
- **HTTP message view**: header and body rendering, HTTP and XML tokenizers, body virtualization for large responses.
- **Hex view.**
- **Diff view.**
- **Grid view** for the authorization matrix and the fuzz and race result tables (cells, not rows, are selectable).
- **Filter and command line with completion** (text input plus popover).
- **Engine bridge** (below).

### 10.3 Engine bridge

frankentui has no handle for sending messages into a running program from outside. The supported route is a custom `Subscription`, which runs on its own thread and sends messages to the program.

- In 0.7.0 the signature is `fn run(&self, sender: std::sync::mpsc::Sender<M>, stop: StopSignal)` (checked in the published source).
- In 0.10.0 the sender is a bounded queue (256 messages, at most 64 handled per loop pass, blocking `send`), and a message does not wake the loop; the loop wakes on terminal input or on its tick. Whether 0.7.0 behaves the same is for spike 2 to establish. The design below is safe either way.

Design:

- The TUI keeps a view store: an index of flow summaries for the current filter, kept behind an `Arc` it shares with a bridge thread.
- The bridge thread receives engine events, applies them to the store, and keeps at most one `Dirty` message outstanding: it sends another only after the UI has acknowledged the last, and the UI then looks at the store's current revision. A stalled UI therefore holds one message, not one per frame, and the engine never blocks on the UI.
- An attached client that falls behind resumes from the last revision it saw, or reloads a snapshot if there is a gap.
- The TUI runs a 33 ms tick while anything is live, and drops to a slow tick when idle.
- Flow details and bodies are fetched on demand through `Cmd::task`.
- All engine logging goes to a size-capped rotating file under the user's state directory and to an in-app log view, as structured events with cookie and authorization values masked. Nothing else may write to the terminal (frankentui's one-writer rule).
- **Health.** `teapot proxy status --json` reports, from lock-free counters: client connections, pooled upstream connections, writer queue depth and commit lag, indexing backlog, hook latency, active jobs, disk use against budget, what is left of the pass window and ceiling, and the last playpen drop count. The TUI header shows a marker when any of them is unhealthy.
- **`teapot doctor`** checks: that asupersync's real reactor is running and not its timer fallback; the CA's expiry and key mode; database integrity; that a Chromium was found, and its version; `playpen doctor`; and with `--target`, what protection the target shows.
- Alt-screen mode only. Inline mode has known scrollback bugs upstream.

### 10.4 Attached mode

The TUI talks to the engine only through the command registry and event stream, the same interface the control socket exposes. That is what lets it attach to a headless engine, and what guarantees the CLI can do everything the TUI can.

**Remote attach (1.1).** `teapot --remote user@jumpbox` (TUI or any CLI command) runs `ssh user@jumpbox teapot engine pipe` and speaks the control protocol over that process's standard input and output. `engine pipe` is a small command that connects its two ends to the engine's Unix socket. Authentication and encryption are SSH's; teapot opens no network control port, which keeps the rule in section 13. The engine, the pass and the egress address all stay on the jump box, which is where an engagement usually requires them to be.

---

## 11. Milestones

Each milestone ends with something usable. Milestone 0 exists to retire the risks in section 12 before real code depends on them.

Two names for what ships: M1 and M2 together are the **capture preview** (HTTP/1 only, no scanner), usable by you and not packaged. The **first packaged release** is the end of M6. M6.5 is release 1.1.

**M0. Spikes and skeleton**

- The licence decision is recorded (1.1). Put it into effect before the spikes link the libraries: licence files, the third-party notices file, the README line and the `cargo-deny` exception.
- Workspace, `justfile` with `check` (fmt, clippy, test) and `install`, CI on stable.
- Each spike has a pass mark set in advance. The numbers are budgets chosen now, not measurements; a spike that misses one triggers the stated fallback or a recorded decision to accept it.
- Spike 1: asupersync on stable. Accept a `CONNECT`, mint a certificate, terminate TLS, forward a request upstream over TLS, relay the response. Pass: the real reactor is confirmed active; at least 1,000 requests a second through loopback interception, and no slower than mitmproxy on the same machine; no connection or task left over after 10,000 requests.
- Spike 2: frankentui `=0.7.0` on stable. Confirm the widget inventory and the `Subscription` bridge against the 0.7.0 API. Feed a list through the bridge at 5,000 events a second, then stall the UI and the writer in turn. Pass: 95th-percentile key-to-paint time of 50 ms or less, 15% of one core or less, and memory that stays flat while stalled. If it fails, repeat with the seal approach (own loop on the lower-layer crates).
- Spike 3: `mlua` with the two states of section 8. A hook round trip from an asupersync task, while the check state runs 50 coroutines each waiting two seconds on a simulated response. Pass: 95th-percentile hook round trip of 200 µs or less, and no measurable hook delay caused by the waiting checks.
- Spike 4: the spike-1 proxy path under asupersync's lab runtime with virtual TCP and injected resets and stalls. Pass: identical results across 100 seeds.
- Spike 5: playpen. Under `playpen run --pass`, with a local pass: the spike-1 proxy reaches a pinned name through the system resolver; a client on the host connects to a control socket the sandboxed process created in an `--expose`d directory; Chromium starts headless and headed (`--display`) through the proxy with its own sandbox on. Pass: zero drops for a clean run including Chromium's background traffic, the destination named for a deliberate stray request, and the Chromium sandbox result recorded either way.
- Exit: go or no-go on each library against its pass mark, with the method and machine, in `notes/m0-spikes.md`.

**M1. Capture.** Headless proxy and read-only CLI.

- HTTP/1 codec with fuzz target, including the framing rules and limits of 6.2. Regular proxy mode, TLS interception (bare-IP targets included), CA commands, pass-through, WebSocket relay.
- The two-phase pipeline of 6.5, with streaming, from the start: server-sent events, chunked streams, large bodies, `100-continue`.
- Store and writer: the write order, completeness states, disk budget and bounded queues of 5.4 and 6.6. Background indexer. Storage benchmark.
- Command registry and control socket, with the engine lock and handshake of 5.1. Exit codes. Logging and `proxy status` health.
- The upstream connector with the hallpass gate (9.5) built in from the first commit: resolve, ask, connect to the permitted address; name canonicalization. `pass attach|show|detach|check`, relay policy, `off-pass` tagging, the policy lock (section 13). Everything later that sends traffic inherits it.
- Pinned names (`hosts`). `--enforce` launcher for playpen, the exposed control socket, `egress-blocked` classification, clean exit on SIGTERM.
- `proxy`, `flows list|show|tail|export`, `browser`, `run`, `ca`, `doctor`, `config`, `guide`, `schema`, `projects backup|verify`.
- Filter language (parser, predicate, SQL compilation).
- Testbed, first part: plain and TLS endpoints, a server-sent-event stream, chunked and oversized responses, a WebSocket echo, deliberately malformed responses.
- Exit: browse a real site through `teapot browser`, including a page with a live event stream; an agent can list, read and export what happened; killing the engine mid-capture and restarting leaves a project that passes `projects verify`.

**M2. Manipulate.** TUI and the mutating commands.

- Scope first: `scope add|remove|list|clear`, confirmation in the TUI, and provenance (6.5). Nothing in this milestone sends or edits before these exist.
- Pass window, revocation watch and `requests` spending through the shared allocator. `teapot stop`. Pass line in the header.
- TUI: flow table, message view, filter bar with completion, palette, help.
- `flows replay` (and `--raw`), `requests send`, `flows diff`, `intercept`, `rules`, `decode`/`encode`.
- Request editor and intercept editor in the TUI. Attached mode. Quit behaviour (5.1).
- Exit: a manual test session (intercept, edit, replay, compare) can be done entirely in the TUI or entirely from the CLI; an edited request to an out-of-scope host is refused in both.

**M3. Extend.** Lua.

- The two Lua states, hooks (headers and body), flow objects, `t.command`, `t.http`, `scripts` commands, trust by digest.
- Scope suggestion and noise classification, on top of the scope controls from M2.
- Exit: the example script in 8.1 works; a Lua-defined command appears in the CLI and the palette; a hook that calls a command gets the documented error and other flows keep moving.

**M4. Sessions and discovery.**

- Sessions: capture, logged-out detection, CSRF refresh, the retry rules of 9.3. `authz compare` and `authz matrix`.
- Macros: recording, correlation, `check` and `verify`, `--macro … --step n` on replay. The login macro is built on this.
- HTTP crawler, then browser crawler on per-job listeners. Site map and parameter inventory. Sitemap and Sessions views.
- Reverse and upstream modes.
- Challenge detection and tagging (needed before any job can trust a response).
- Testbed, second part: a login and an authenticated area, a single-page section, a planted IDOR, a checkout with a rotating token and an order counter that can be reset, an endpoint that performs its action and then drops the connection.
- Exit: crawl the testbed while authenticated, including its single-page section, whose API endpoints only the browser crawl can reach; a page script's request to an off-scope host from the crawl browser is refused; `authz compare` finds the planted IDOR; the checkout macro replays with a rotating token and passes `macros verify`; the dropped-connection endpoint is recorded as unknown outcome and its counter shows one action, not two.

**M5. Find.**

- Insertion points with classes. Passive and active check APIs. The bundled checks in 3.3.
- Scan jobs with profiles, budgets, the probe-first stage and the timing lane. Fuzzer. Findings with stable fingerprints, exports (JSON, SARIF, Markdown). Findings and Jobs views.
- Leads: rule API, bundled rules, ranking, Leads view.
- Minimiser and `findings repro`. `flows race` (HTTP/1).
- `--macro` on `fuzz` and `scan`.
- Testbed, third part: one planted instance of each bundled check, clean control pages, a one-time coupon, an endpoint with random 100 to 400 ms jitter beside one that really sleeps.
- Exit: `teapot scan start --wait` against the testbed finds every planted issue with no false positives on its clean pages or its jittery endpoint; the run stays inside its request budget; each finding's reproduction passes `--verify`; `flows race` finds the coupon race.

**M6. Harden and widen.**

- HTTP/2 on asupersync's sans-io connection, and the single-packet race on it. WebSocket intercept and edit. SOCKS5 mode.
- `impersonate` backend, automatic clearance capture through the browser driver, `doctor --target`.
- `teapot demo` and its tour.
- Performance pass. Packaging (binaries, with the licence rider). Documentation.
- Exit: the first packaged release. The feature tables in section 3 are checked against the built binary, supported platforms and known limits are written down, and the M2 manual session is repeated on the installed binary.

**M6.5. Release 1.1.** Six features that nothing else depends on, moved out of the first release so that it ships sooner and deeper. Any one can be pulled forward if an engagement needs it.

- API import, inference and diff (9.11).
- Hidden parameter discovery (9.13).
- JWT workbench (9.14).
- Run baselines and `--fail-on new` (9.15).
- Remote attach over SSH (10.4) and `proxy qr`.

**M7. Advanced attacks and ecosystem.** After 1.1, in this order unless you say otherwise.

- Out-of-band interaction server and the blind checks that depend on it.
- Request smuggling toolkit. Cache poisoning probes.
- Nuclei HTTP templates.
- SAML and OAuth workbench.

Later still: deeper browser-crawl state exploration, server-side replay, automatic certificates and SMTP for the interaction server.

---

## 12. Risks

| Risk | Effect | Mitigation |
|---|---|---|
| Licence rider on both libraries (1.1) | Limits who teapot can be given to; may conflict with agent-driven development | Decided (1.1): accepted, with teapot's own code under `MIT OR Apache-2.0` and the rider in a third-party notices file. frankentui stays in one crate; asupersync is in every crate that does network I/O |
| frankentui 0.9+ needs nightly (1.2) | We stay on 0.7.0 and get no upstream fixes | `render_backend` facade; fallbacks are the seal approach, then ratatui; issue upstream |
| TUI research was done on 0.10.0, not 0.7.0 | Some API details in section 10 may differ | Spike 2 in M0 |
| Both libraries are single-author, pre-1.0, with breaking releases about monthly | Upgrade churn | Exact pins; upgrade deliberately, never automatically |
| asupersync's stable support is tested upstream on 1.95 and 1.99; it builds on 1.100 today | A compiler upgrade could break the build | Pin the toolchain in `rust-toolchain.toml`; CI builds on it |
| asupersync falls back silently to timer-paced polling if its reactor fails to start | Proxy runs but slowly | `doctor` and startup check assert the real reactor is active |
| asupersync pulls a large dependency tree (crypto, protobuf, actors, RaptorQ) | Long builds, large binary, wide audit surface | Minimal features; measure in M0; `sccache` |
| Writing our own HTTP/1 codec | Bugs in a security-critical parser | Sans-io, fuzzed from day one, property tests, corpus from real traffic |
| HTTP/2 arrives in M6 | Until then the capture preview cannot inspect HTTP/2-only targets (some gRPC) | Stated limitation of the preview; pass-through for those hosts; negotiated protocols checked on the packaged build |
| rustls has no TLS 1.0/1.1 or legacy ciphers | Cannot intercept very old servers | Stated limitation; pass-through; revisit if it matters in practice |
| frankentui loop does not wake on external messages | UI latency up to one tick | 33 ms tick while live; measured in M0 |
| frankentui's documentation disagrees with its code in places | Wasted time | Work from source and examples; our own notes in `notes/` |
| One Lua thread on the hot path | Throughput ceiling when many hooks match; a slow hook delays traffic | Hook filters evaluated in Rust first; hooks may not send or call commands; deadline on every hook; checks run in a second state; measured in spike 3 |
| Two Lua states do not share globals | A script written as if they did misbehaves quietly | `t.store` is the shared state; `scripts check` warns when a global is written in one role and read in the other |
| Strict forwarding refuses traffic a lenient proxy would pass | Some nonconforming clients or servers fail through teapot | Only ambiguous framing is refused; the flow keeps the bytes and says why; `ignore-hosts` for a host that must work |
| Streamed bodies skip body rules, body hooks and intercept | An edit the user expected does not happen on a large or endless response | The flow says which stages were skipped; header edits still apply; the buffer limit is configurable |
| Probe-first scanning skips insertion points that show no reaction | A blind-only issue on a silent parameter is missed in `light` and `standard` | `thorough` tests everything; out-of-band checks in M7; the job result counts what was skipped |
| Active scanning hits the wrong target | Real-world harm | Scope required; hallpass gate on the connected address, window, ceilings and revocation (9.5); rate limits; audit log; `--dry-run` prints the requests |
| hallpass is 0.1.0, a day old, with open issues on ledger tampering and some IPv6 forms | Its API or format may change; its guarantees are advisory | Same author, so changes are coordinated; one module in `teapot-engine` wraps it; playpen for enforcement |
| hallpass has no git remote and is not on crates.io | M1's gate cannot declare a portable dependency: a relative path breaks inside maw workspaces and an absolute path is machine-specific | Pinned revision `df90119` is proven in `spikes/hallpass-pin` only; hallpass must be published to a git remote or crates.io before the gate crate depends on it (16.4) |
| playpen is also new, and its sandbox changes the ground under teapot (no DNS, no inbound, private runtime directory, Unix sockets denied) | Enforced mode may not support the browser or outside clients | Spike 5 in M0; enforcement opt-in until it passes; teapot's own gate works without it |
| playpen's documents lag its code (the Unix-socket default-deny of 2026-11-19 is in the code and commit message, not yet in `docs/spec.md`) | Details in 9.5 may be off | Spike 5 exercises the real binary; the launcher is one small module |
| hallpass spends are slow by design (lock, full ledger check, sync) | A fuzzer cannot spend per request | One engine-wide allocator drawing in blocks; unused units stay spent |
| A pass lists addresses but most web targets are named and many sit behind CDNs | Legitimate requests refused until the pass lists the right addresses | `pass check` names the refused address; advice to list the origin; relayed traffic not blocked by default |
| An allowed address is shared with other sites (CDN, shared hosting) | A request with another `Host` reaches someone who approved nothing | Name restriction per destination in hallpass (landed at `df90119`, no wildcards); every wire name checked after teapot's own canonicalization; foreign-`Host` checks skipped there; scope match for destinations without names |
| The first release still carries a lot | Later delivery; shallow versions of everything | Six self-contained features moved to M6.5; milestone exits are testbed-checked; the testbed is built alongside, not at the end |
| The spike pass marks are budgets, not measurements | A mark may prove unrealistic or too easy | Missing one forces a recorded decision, not an automatic failure; the numbers are revisited once in M0 |
| Correlation guesses wrong, or a value is made by client-side script | A macro that silently sends stale values | `macros check` lists unexplained values without sending; `macros verify` runs twice where repeating is safe; unverified macros are marked; rules are visible and editable |
| Race and smuggling probes can affect real users of a live site | Harm outside the test | Smuggling confirmation behind `--confirm`; cache probes always carry a cache buster; both off by default in scans |
| Nuclei templates use a large and moving feature set | Partial compatibility | HTTP protocol only; unsupported templates skipped and counted, never half-run |
| The interaction server needs a public host, a delegated domain and inbound DNS | Setup friction; an exposed service to maintain | `oob status` diagnoses setup; separate crate with a small surface; M7 |
| Malicious responses attack the tool or the terminal | Escape injection, decompression bombs, memory exhaustion | Output escaping; size and ratio limits on decoders; body limits; fuzzing |
| Browser crawl is open-ended (state explosion, flaky timing, apps that never go network-idle) | Crawls that hang or miss content | Hard budgets; shallow exploration in v1; a single-page section in the testbed as the acceptance test; manual browsing through `teapot browser` always works |
| Targets behind bot protection (Cloudflare, Akamai) reject proxied or headless traffic | Crawl and scan get challenge pages, and may report them as findings | Section 9.4: challenge detection, impersonating upstream backend, clearance capture through the built-in browser; allowlisting by the target owner for anything beyond that |
| The impersonating backend brings tokio and BoringSSL, and its browser profiles go stale as Chrome updates | Larger build; protection starts failing again until `wreq-util` is bumped | Optional feature in one crate; `doctor --target` checks that the profile still passes |
| Windows | Neither library is proven there | Linux and macOS first; Windows not promised for v1 |

---

## 13. Security of teapot itself

- Listener binds to loopback by default. Binding elsewhere requires an explicit address and prints a warning.
- Control socket: mode 0600 in the user's runtime directory. No TCP control port; remote use goes through SSH (10.4). Clients check the engine's identity before sending anything (5.1).
- The pass is read-only to teapot. A pass that cannot be read or validated permits nothing, as in hallpass itself.
- **Policy lock.** An engine started with a pass (`--pass`, `TEAPOT_PASS`, an attached pass, `--enforce`) or with `--lock-policy` fixes its policy for its lifetime: the pass path, `pass.relay`, `pass.required`, enforcement, and script trust. `pass attach`, `pass detach`, `config set pass.*`, `config reload` of those keys, `scripts trust` and `lua eval` are refused with exit 4, from any client. Changing any of them means stopping the engine and starting it again, which is a person's act at a terminal. `--allow-eval` at start-up keeps `lua eval`, with Lua's `os`, `io`, `debug` and native-library loading removed.
- **What the lock is and is not.** It stops the policy drifting through teapot's own interface, by accident or by an agent's initiative. It is not containment. A process that shares the user's shell can edit files, restart the engine or run another tool. Containing an untrusted agent is playpen's job, or a container's.
- `teapot demo` binds its vulnerable app to loopback only. `proxy qr` needs the listener on a LAN address; it asks first, serves the setup page under a random path, and the existing non-loopback warning applies.
- The interaction server (M7) is the one component meant to face the internet. It parses hostile DNS and HTTP, so it gets its own crate, fuzz targets and no access to project data: it stores interactions and nothing else.
- CA private key: mode 0600, generated per install, never exported except by `ca export --with-key`.
- Upstream certificate verification is on by default; failures are visible on the flow.
- Captured data is treated as hostile: escaped on output, size-limited on decode, never interpreted as commands.
- **Opening a project is read-only.** A project copied from someone else can be inspected in full (`flows`, `findings`, the TUI) without anything in it being run. What can cause execution or reach outside the project needs the user's approval first: Lua scripts, `browser.path` and `browser.args`, and rules that map requests to local files. Approval is kept outside the project, in the user's state directory, against the project ID and the digest of each approved item, so it cannot arrive with a copied directory and it lapses when the content changes (8.3).
- **Stored data is private; what leaves is redacted.** The project is owner-only (6.6), and inside it nothing is hidden from its owner: the search index covers credentials, because finding where a token appears is part of the work. Outputs meant for other people are redacted by default: reports from `findings export`, HAR exports, logs, diagnostics from `doctor`, and the audit log, which records secret arguments as references. Redaction covers cookies, authorization headers, configured sensitive fields and URL parameters, and matched secret formats; bodies are left out of reports unless selected. `--no-redact` is the explicit opt-out. Exports whose purpose is to be run again (`flows export --as curl|raw`, `findings repro`) are complete, say so on stderr, and are written mode 0600 when written to a file.
- Macros and `config.toml` never contain credential values, so committing them is safe.
- The engine's browsers keep their own sandbox on (9.1).
- Every command that changes state or sends traffic is recorded in the project's `events` table.

---

## 14. Testing strategy

- **Core (sans-io):** unit and property tests; fuzz targets for the HTTP/1 codec, filter parser, body decoders and insertion-point extraction.
- **Engine:** deterministic tests under asupersync's lab runtime with virtual TCP streams (connection handling is written generic over the stream type for this reason). Fault injection for resets, stalls and partial writes.
- **End to end:** the `teapot-testbed` vulnerable app with planted, catalogued issues and clean pages. Scanner tests assert exact expected findings.
- **Interoperability:** scripted runs with curl, a Python client, Node and headless Chromium through the proxy.
- **CLI:** snapshot tests of `text` and `json` output and of every `--help`; schema snapshots.
- **TUI:** frankentui's `ProgramSimulator` and snapshot harness for each view and overlay.
- **Lua:** each bundled check has a test against testbed fixtures.
- **Pass gate:** lab-runtime tests with a virtual resolver, a virtual clock and peers that count the bytes they receive. Asserted at the peer, not from teapot's own report.
  - Must reach only the permitted peer: a name that resolves to one listed and one unlisted address, with everything else in order.
  - Must reach no peer: an unlisted address; a name with no allowed address (fails, does not fall back); an IPv4-mapped form of an unlisted address; a `Host`, server name or `CONNECT` authority not on a destination's name list, including upper case, trailing dot and internationalized spellings; two `Host` headers that disagree; a server name and `Host` that differ; a pooled connection asked to carry a different name; a redirect off the pass; an unreadable pass; an exhausted ceiling, including a 20-request race with 19 units left.
  - A name whose answer changes between requests: each request goes to an address that was checked for it.
  - Expiry, `teapot stop` and revocation during a job: bytes already sent are told apart from new sends, and there are no new sends once the engine has seen the stop.
  - Both `pass.relay` settings, each with an untouched relayed request, an edited relayed request, and a request from a job's browser.
  - hallpass's injected clock makes the window cases deterministic.
- **Proxy behaviour:** an event stream delivered chunk by chunk while still open; `HEAD` with a non-zero `Content-Length`; `Expect: 100-continue`; `Proxy-Authorization` absent upstream; a bare-IP HTTPS target; conflicting length headers refused with nothing forwarded and no tunnel opened; a body cut short mid-stream; a decompression bomb; a request aimed at teapot's own listener.
- **Storage:** kill the writer between blob and row, fill the disk, reopen, back up and restore; `projects verify` passes each time and no row points at a missing blob. A stalled writer and a stalled UI at 5,000 events a second stay inside their memory budgets, and `teapot stop` still acts.
- **Credential leakage:** a marker credential is planted in a header, a cookie, a URL, a body and a command argument. It must not appear in any report, HAR export, log, diagnostic or audit entry, nor in `config.toml` or a macro file; and file modes are checked.
- **Trust and policy:** a copied project with a changed hook, a custom browser command and a stale socket file opens for reading, starts nothing and contacts nothing. A locked engine refuses `pass detach`, `pass attach`, `config set pass.required false` and `lua eval` over the socket.
- **Engine identity:** two simultaneous starts on one project; two projects with the same directory name; two attached TUIs and `@sel`; a stale socket; a live but unresponsive engine.
- **Uncertain outcomes:** the testbed endpoint that acts and then disconnects is called through replay, a macro and a scan; its counter rises once each time and the flow is recorded as unknown outcome.
- **Runs (1.1):** the same fixture observed fully, interrupted half-way, and under a changed check set gives exit 0, 3 `incomplete` and 3 `incomparable`.
- **Testbed for 1.1:** a hidden debug parameter (`params discover`), a JWT endpoint with a weak secret, an undocumented endpoint beside an OpenAPI file (`api diff`).

---

## 15. Research notes

Facts the plan relies on, and how each was established.

| Fact | Source |
|---|---|
| `asupersync 0.6.2`, `ftui 0.10.0`, `mlua 0.12.2` are on crates.io | `cargo search`, 2026-11-18 |
| Licence text of both libraries | Read `LICENSE` in both repositories |
| frankentui's three nightly gates, their single point of use, and `ftui-widgets` depending on `ftui-runtime` | Read source |
| Stable rustc 1.100 rejects those gates; the gated std APIs compile and run on stable with `RUSTC_BOOTSTRAP` | Compiled a test program |
| `asupersync 0.6.2` (default features plus `tls`, `tls-native-roots`, `compression`) builds on stable 1.100 and runs a runtime that binds a TCP listener; `cargo check` from cold took about a minute | Compiled and ran a spike |
| `ftui 0.10.0` fails on stable 1.100 with E0554, and compiles with `RUSTC_BOOTSTRAP=ftui_runtime` | Compiled a spike both ways |
| `ftui =0.7.0` with all `ftui-*` crates at 0.7.0 compiles on stable 1.100; no tokio or asupersync in its lockfile | Compiled a spike (a trivial program using the prelude, not a running TUI) |
| The nightly gates first appear in `ftui-runtime 0.9.0`; 0.2.0 to 0.7.0 have none | Downloaded the published crates and read `lib.rs` |
| The rider first appears in 0.2.1; 0.2.0 is plain MIT and is yanked | crates.io metadata and the published `LICENSE` files |
| `seal-tui` uses `ftui-core`, `ftui-render`, `ftui-style` 0.2.1 with its own loop and widgets | Read `~/src/seal` |
| interloper's bot-protection design: `wreq` with `Emulation::Chrome149`, challenge markers, per-host clearance bound to `User-Agent` and egress, one solve then retry; `wreq` depends on tokio and is Apache-2.0 | Read `~/src/interloper` source and the cached crate manifests |
| hallpass: pass format (literal addresses, window, `revoked`, ceilings), `load`, `Pass::permits`, `check_window`, `spend` with its lock and full-ledger check, `tally`, digest, Unix-only, `MIT OR Apache-2.0`, `cli` feature, playpen's re-read pattern, "web tester" listed as a planned consumer | Read `~/src/hallpass` README, `docs/spec.md`, `docs/PASS-FORMAT.md`, `docs/DESIGN.md`, `Cargo.toml`, `src/lib.rs` on 2026-11-19. Not compiled against |
| playpen: user and network namespace with an nftables allow list built from the pass, pasta for connectivity, no DNS (`--host` only), no inbound, host loopback unreachable, loopback destinations refused, ceilings not spent, pass re-read every 2 s with SIGTERM then SIGKILL after 3 s, edit rules, `--only`, `--report` with drop counters, Linux only | Read `~/src/playpen` README, `docs/spec.md`, `docs/DESIGN.md` on 2026-11-19. Not run |
| playpen replaces the runtime directory, denies host Unix sockets through Landlock, and has `--expose` and `--display` | Commit message of `663b02b` and the option definitions in `src/cli.rs`; the docs do not cover it yet, and the working tree has uncommitted changes. Not run |
| asupersync has a system-resolver path (`to_socket_addrs`) beside its own DNS client, so `/etc/hosts` entries can be honoured | `grep` of the source; not exercised |
| hallpass is not on crates.io | `cargo search hallpass` returned nothing, 2026-11-19 |
| hallpass has no git remote | `git remote -v` in `~/src/hallpass` is empty, 2026-11-19 |
| hallpass at `df90119`: `permits_named`, `HostName`, `MAX_NAMES`, refusal codes and canonical-name rules as in 9.5; builds on 1.100.0 with `default-features = false` | Read `src/` and `docs/`; `spikes/hallpass-pin` has ten passing tests against it (bn-263) |
| Nuclei template format, race techniques (last-byte sync, single-packet), smuggling variants, parameter-guessing by batching | From memory, not re-read for this plan; each is re-checked when its milestone starts |
| asupersync nightly gates limited to `simd-intrinsics` and `nightly-outcome-try` (probe-disabled on stable) | Source read by a research agent; consistent with the spike |
| asupersync TLS accepts raw rustls configs and arbitrary streams; HTTP/1 parser is strict; no public upgrade/`CONNECT` handoff; HTTP/2 exposed only as sans-io core or a listener | Source read by a research agent; not exercised |
| frankentui widget inventory, `Subscription` bridge, queue sizes, loop wake behaviour | Source read by a research agent; not exercised |

Not yet verified, and covered by M0: end-to-end TLS interception on asupersync, frankentui bridge latency under load, and lab-runtime testing of the proxy path.

---

## 16. Disposition of the reviews

Two reviews were written against this plan at commit `4fa5a6c`: `notes/plan.review.1.md` (11 changes) and `notes/plan.review.2.md` (11 changes). This section records what was done with each, so that a later reader can see what was decided and why without reading three documents side by side.

Of 22 changes, 18 were accepted (five of them with a detail noted below) and 4 were adjusted. None was declined outright. The diffs in the reviews were not applied mechanically: they overlap and in two places contradict each other, so the affected sections were rewritten.

"Accepted" means the substance is in the plan, in the section named. "Adjusted" means the problem was accepted and the remedy changed; the reason is given.

### 16.1 Review 1

| # | Change | Disposition | Where |
|---|---|---|---|
| 1 | Keep ambiguous HTTP messages out of the forwarding path | Accepted. The raw-tunnel fallback is gone: a parse error never opens a tunnel. Capture, forwarding and raw send are now three separate things | 1.3, 6.2 |
| 2 | Scope and provenance before M2 can send | Accepted. Scope controls moved to the start of M2; an edited relay counts as originated; the contradictory test case is fixed | 4, 6.5, 9.5, 11, 14 |
| 3 | Record dependency decisions; give "first release" one meaning | Accepted. The licence decision gates the spikes that link the libraries; "capture preview" and "first packaged release" are defined; the feature tables agree with the milestones | 1.1, 3, 5.2, 11 |
| 4 | Make captured credentials private throughout | Adjusted | 6.6, 13, 14 |
| 5 | Prevent duplicate actions after an uncertain response | Adjusted | 9.3, 9.8, 11, 14 |
| 6 | Crash and disk-full contract for the store | Accepted, with syncs batched into the existing commit interval so the cost stays off the request path | 6.6, 14 |
| 7 | Bound the writer and UI queues | Accepted. The claim that the UI queue "cannot fill" was wrong for a stalled consumer | 5.4, 10.3, 11 |
| 8 | Opening a project is read-only; trust bound to content | Accepted, plus `scripts trust --follow` so that script development is not a confirmation on every save | 8.3, 13, 14 |
| 9 | The Lua thread must not wait on itself | Accepted. Merged with review 2's change 4 | 8 |
| 10 | Incomplete coverage is not a clean CI result | Accepted | 7, 9.15, 14 |
| 11 | Engine identity and reconnect behaviour | Accepted | 5.1, 14 |

**Change 4, adjusted.** Taken: owner-only directories and files, credential references in macros and in the audit log, redaction by default for everything meant to be shared. Not taken:

- *Excluding sensitive fields from the search index.* Searching for a token to see where it appears and where it is reflected is a core part of the work, and the index lives in a database only its owner can read. Review 2's change 7 redesigns the same index and keeps it complete.
- *Redacting command renderings by default.* `flows export --as curl` and `findings repro` exist to be run again. Redacted, they do nothing. They are complete, say so, and are written owner-only.

**Change 5, adjusted.** Taken: no automatic retry when the outcome is unknown (a timeout or a lost connection after sending), and macro verification is no longer run by default, since verifying a checkout twice places two orders. Not taken: pausing on every inferred logout. A clear logged-out response means the server refused the request, so logging in once and retrying is safe, and it is what makes a long scan through an expiring session possible. A session that is logged out again immediately is paused.

### 16.2 Review 2

| # | Change | Disposition | Where |
|---|---|---|---|
| 1 | Close the agent-safety contradiction with a policy lock | Accepted. The sentence "no teapot command can widen a pass" was false as written. The lock is now stated together with what it does not do | 7.2, 13, 14 |
| 2 | Harden TLS interception, wire-name checks, upstream and budget handling | Accepted | 4, 6.3, 9.5, 14 |
| 3 | One source of truth in `.teapot/`; engine and TUI lifecycle | Accepted | 5.1, 6.6, 9.5 |
| 4 | Lua that does not block on active checks | Adjusted | 5.4, 8, 11 |
| 5 | Isolate engine-managed browsers; no silent `--no-sandbox` | Adjusted in one detail | 6.3, 9.1, 9.5, 11 |
| 6 | Two-phase pipeline for streaming; proxy normalization; limits | Accepted, except one line (below) | 6.2, 6.5, 8.2, 11 |
| 7 | SQLite storage and indexing | Accepted as design; the figures are to be measured | 5.4, 6.6, 11 |
| 8 | Scanner request explosion and timing false positives | Accepted | 7, 9.2, 11 |
| 9 | CLI contract gaps | Accepted, with one open point | 6.4, 7, 10.4 |
| 10 | Spike pass marks, testbed schedule, trim the first release | Accepted, with a caveat on the numbers | 3.2, 5.3, 11 |
| 11 | Logging, health counters, `doctor` checklist | Accepted | 5.3, 10.3 |

**Change 4, adjusted.** The problem is real and was the plan's worst concurrency fault: a five-second timing probe on the only Lua thread would have frozen every hook. The remedy is taken in its smallest form: two Lua states (hooks; everything else, with coroutines that yield on network calls), not a pool of two to four workers. One check thread with coroutines already carries many probes in flight. More threads are added if spike 3 or later measurement shows the need.

**Change 5, adjusted.** Per-job proxy listeners, the sandbox rule and the CDP details are taken as proposed. Browser profiles go under the user's cache directory, not `$XDG_RUNTIME_DIR`: the runtime directory is memory-backed and a profile is tens to hundreds of megabytes. The Chromium flag list, including the resolver rule, is treated as a proposal to be confirmed in spike 5, not as settled.

**Change 6, one line not taken.** The review's diff keeps the sentence that an unframeable message switches the connection to a raw relay. Review 1's change 1 removes it, and review 1 is right: a tunnel opened on a parse error is past every gate.

**Change 7.** The structure is taken (headers as one blob, hot fields as columns, body index keyed by hash and built off the commit path, short read transactions). The throughput and size figures in the review are estimates; the M1 benchmark replaces them.

**Change 9, open point.** The five exit codes are taken. They extend this repository's convention (1 usage, 2 system). hallpass and playpen use 2 for "refused" and 1 for every other error, which matches neither. The three tools should agree; which way is the owner's call and is not settled here.

**Change 10.** The pass marks are in M0, stated as budgets. One was changed: "at least twice mitmproxy's throughput" became "no slower than mitmproxy, and at least 1,000 requests a second", because there is no evidence yet for a factor of two and a mark nobody believes is not a gate. The six self-contained features moved to M6.5 as proposed.

### 16.3 Where the reviews disagreed

| Topic | Review 1 | Review 2 | Taken |
|---|---|---|---|
| A message that cannot be framed | Refuse it; never tunnel | Left the raw-relay fallback in place | Review 1 |
| Credentials in the search index | Exclude by default | Index everything, deduplicated by body hash | Review 2; redaction applies to what leaves the project |
| The Lua thread | Forbid waiting calls in hooks; deadline | Split hooks from checks; coroutines | Both; they are the two halves of one fix |
| Browser traffic provenance | Carry origin through the engine; stricter when unsure | Give each managed browser its own listener | Both; the listener is how the origin is known |

### 16.4 Still open after the reviews

These need the owner, and no review could settle them:

- The licence rider (1.1) was decided on 2026-11-19 and is no longer open.
- The hallpass and playpen decision (1.5). Part 5 (names) is closed: hallpass has the field, without wildcards. The other parts stand.
- hallpass has no remote and is not on crates.io, so M1's gate cannot declare a portable dependency until it is published to one. Pinned revision `df90119`; the spike uses a local absolute path. Also for the hallpass project (`notes/hallpass-api.md`): moving playpen's pass-watch edit judgement into the library, and the exit codes.
- Exit codes across teapot, hallpass and playpen.
- Whether any of the six M6.5 features should come back into the first release.
