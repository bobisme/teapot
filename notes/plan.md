# teapot: plan

A terminal-native intercepting proxy and web security testing tool. CLI for agents and scripts, TUI for humans, Lua for extension. An alternative to Burp and ZAP that borrows its proxy model from mitmproxy.

Status: plan, nothing built yet. Written 2026-11-18, extended 2026-11-19 (hallpass integration, sections 9.5 to 9.15). Tracked in bone `bn-2vu`.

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

**Recommendation:** you decide whether this is acceptable; it does not block the design. The plan limits the exposure either way: protocol logic, storage, the filter language and the checks are runtime-free crates (section 5), so the two libraries stay behind `teapot-engine` and `teapot-tui`.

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

- Write our own small HTTP/1 codec (sans-io, byte-preserving, lenient on read, exact on write). This is also what later makes request-smuggling tests possible.
- Version 1 negotiates `http/1.1` only (ALPN) on both sides, as mitmproxy did for years. Nearly every site still works.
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

1. **What a pass covers, and what stays in teapot.** A pass holds literal addresses with ports, a time window, a revocation marker and named ceilings. It has no host names, paths or rates, by design. So the pass decides *where and when* teapot may send, and teapot's own scope and config keep deciding *which hosts and paths are interesting*, which paths are excluded (logout, delete) and how fast to go. **Recommendation:** keep that split. If you want rate limits or forbidden paths to be part of the written approval, that is a hallpass format change, not a teapot feature.
2. **Traffic teapot only relays.** A browser going through the proxy loads fonts, analytics and CDN scripts from addresses no pass will list. **Recommendation:** the pass always binds traffic teapot originates (replay, crawl, scan, fuzz and the rest). Relayed browser traffic to unlisted addresses is allowed by default and tagged `off-pass`; `pass.relay = "block"` refuses it at the proxy for strict engagements.
3. **Running with no pass.** hallpass's design says a tool with no pass is "unbound, and should say so itself". **Recommendation:** allowed, shown as `unbound` in the TUI header, in `teapot pass show` and in every job's record; scope is still required for attack traffic. `pass.required = true` in the user config makes every traffic-sending command refuse without one.

4. **Enforcement by playpen.** teapot's own gate is a promise; playpen (`~/src/playpen`) makes the kernel keep it, and also covers what teapot does not control (the browser's own connections, child commands, the `impersonate` backend, teapot's bugs). Running under it has costs: no DNS, nothing outside the sandbox can reach the proxy, Linux only (9.5, "Under playpen"). **Recommendation:** `teapot --enforce` and `pass.enforce = true` are opt-in at first. Once the M0 spike shows Chromium and the control socket working inside the sandbox, make it the default whenever a pass is attached and `playpen doctor` passes, with `--no-enforce` to opt out.

5. **Names on shared addresses.** A pass allows an address, but on a CDN or shared host that address also serves strangers, and teapot can send any `Host` header. The hallpass agent proposes an optional per-destination name list that only narrows. **Recommendation:** yes, add it to hallpass now, so the owner's whole approval stays in one file. What teapot needs from it: exact names (a leading `*.` label if you want wildcards, nothing looser); a way to ask about an address and a name together with its own refusal code; and an unrestricted destination staying valid, meaning "the whole address is the owner's". Section 9.5 has teapot's side, including the weaker scope-based rule used until the field exists.

Practical notes: hallpass is version 0.1.0 and `cargo search` does not find it on crates.io, so it is a git or path dependency for now (`default-features = false`, which drops clap). It is `MIT OR Apache-2.0` and Unix-only, which matches teapot's Linux and macOS first position.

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

"v1" means in the first release. "Later" means designed for but not built. "No" means out of scope.

### 3.1 From mitmproxy

| Feature | v1 | Notes |
|---|---|---|
| Regular (explicit) HTTP/HTTPS proxy | yes | Default mode, `127.0.0.1:8080` |
| TLS interception with a generated CA | yes | Per-install CA, leaf certificates minted per SNI |
| Reverse proxy mode | yes | `--mode reverse:https://target` |
| Upstream proxy chaining | yes | `--mode upstream:http://corp:3128` |
| SOCKS5 mode | later (M6) | |
| Transparent, WireGuard, local capture | no | |
| Pass-through for pinned or uninteresting hosts | yes | `ignore-hosts`; automatic after repeated client TLS failures |
| HTTP/1.1 | yes | Own codec |
| HTTP/2 | later (M6) | Section 1.3 |
| WebSocket capture | yes | Messages recorded and shown; relay only |
| WebSocket intercept, edit, inject | later (M6) | |
| Intercept (pause, edit, resume, drop) | yes | Requests and responses, by filter |
| Replay with edits | yes | The Repeater equivalent |
| Server-side replay (mock from recording) | later | Cheap once map rules exist |
| Modify headers and body by rule | yes | `rules` |
| Map remote, map local, block | yes | `rules` |
| Sticky cookies and sticky auth | yes | Subsumed by sessions (3.2) |
| Filter expressions | yes | New readable syntax (section 6.4) |
| Save and load flows | yes | SQLite project; HAR import and export |
| Export as curl, HTTPie, raw | yes | |
| Streaming large bodies | yes | Bodies above a limit stream through and are stored truncated |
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
| Race-condition testing (Turbo Intruder) | yes | `flows race`; HTTP/1 last-byte sync in v1, HTTP/2 single-packet with M6 (9.9) |
| API import and inference | yes | OpenAPI, Postman, GraphQL introspection in; OpenAPI out; documented against observed (9.11) |
| Hidden parameter discovery (Param Miner) | yes | `params discover` (9.13) |
| JWT workbench | yes | `token` (9.14) |
| Run baselines and diffing for CI | yes | `runs` (9.15) |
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
- `teapot proxy qr` prints a QR code a phone can scan to reach the setup page (proxy address, CA download, per-platform steps).
- One stop key, and `teapot stop`, halts every job and all traffic teapot originates.

**Intelligent**

- **Scope guess.** The first site you browse becomes a suggested scope ("Scope set to `*.example.com`. Undo: `teapot scope clear`").
- **Noise hiding.** Browser background traffic, telemetry, fonts and static assets are captured but hidden by default. One key toggles them. The status bar shows how many are hidden.
- **Content understanding.** Bodies are decompressed and pretty-printed by sniffed type, not only by header: JSON, forms, multipart, XML, HTML, JWT, base64-wrapped JSON, GraphQL (operation name shown in the list).
- **Session detection.** Login requests, session cookies and bearer tokens are recognised and offered as a named session. Expiry is detected from response changes.
- **CSRF handling.** Tokens that change per response are recognised, and replays refresh them automatically.
- **Insertion points.** Fuzz and scan find every injectable position, including JSON leaves, path segments, cookies, and values nested inside encodings.
- **Deduplication.** Scan and crawl treat `/item/1` and `/item/2` as one endpoint.
- **Baselines.** Active checks learn which parts of a response vary on their own before judging a difference.
- **Pinned clients.** A host whose clients keep rejecting our certificate is switched to pass-through, with a notice.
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
            │                 │           Lua host (own thread)                                    │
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
- CLI commands connect to the socket. Read-only commands (`flows list`, `findings list`) fall back to opening the database directly when no engine is running, so recorded projects are always inspectable.
- Control protocol: newline-delimited JSON over a Unix socket in `$XDG_RUNTIME_DIR/teapot/<project>.sock`, mode 0600. Request is `{id, command, args}`. Reply is the same envelope the CLI prints. Streaming commands (`flows tail`) send one object per line.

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

The split keeps the two rider-licensed, fast-moving libraries in two crates, and keeps everything that parses hostile input free of async code so it can be fuzzed and property-tested directly.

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
| Engagement rules | `hallpass` 0.1.0, `default-features = false` | Git or path dependency until published (1.5). Brings `time`, `toml`, `sha2` |
| Misc | `serde`, `serde_json`, `url`, `regex`, `publicsuffix`, `blake3`, `toml` | |
| Later features | A QR encoder (M6); a YAML parser for Nuclei templates and OpenAPI (`serde_yaml` is unmaintained, so the choice is made when needed); RSA and ECDSA signing for the JWT workbench (`ring` is already in the tree through rustls) | Not yet chosen or compile-tested |
| Tests | `insta`, `proptest`, `cargo-fuzz` | |

Explicitly not used in the default build: `tokio`, `hyper`, `h2`, `reqwest`, `asupersync-tokio-compat`.

Optional `impersonate` feature (decision 1.4): `wreq 6` and `wreq-util 3` (both Apache-2.0), which bring tokio, a hyper fork and BoringSSL (needs `cmake` and `clang`). Confined to a `teapot-impersonate` crate with its own runtime thread.

### 5.4 Threads and the async boundary

- **asupersync runtime** (multi-thread): all network I/O. Structured concurrency suits a proxy: each connection is a region, and closing it cancels its upstream work.
- **Store writer thread**: owns the write connection. Receives batches from the event bus and commits every 50 ms or 500 events. Readers use their own WAL connections.
- **Lua host thread**: owns the Lua state (not `Send`). The engine sends a hook call and awaits a oneshot reply.
- **TUI thread**: frankentui's loop.

Bridging uses asupersync's `try_send` / unbounded senders from async code and std channels on the thread side. No lock is held across an await.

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

- **Read side** is lenient: bare LF, whitespace before the colon, obsolete line folding, duplicate or conflicting length headers, invalid characters. Each oddity is recorded as an anomaly on the flow rather than rejected. When a message cannot be framed at all, the connection switches to raw relay and the flow is marked `malformed`.
- **Write side** is exact: an unedited message is forwarded byte for byte. An edited message is re-serialised from the header list, with `Content-Length` fixed up unless the user turns that off (needed for smuggling tests).
- Handles `CONNECT`, `Upgrade` (hands the stream to the WebSocket relay or a raw tunnel), `100-continue`, chunked bodies with trailers, and pipelining.
- Fuzzed with `cargo-fuzz` from the first commit, since it parses attacker-controlled input.

### 6.3 Proxy and TLS

Connection handling:

1. Accept. Peek the first bytes: TLS ClientHello, HTTP request, or (later) SOCKS.
2. For `CONNECT host:port`: reply 200, then peek again. TLS goes to interception; anything else becomes a raw tunnel recorded as a TCP flow summary.
3. Hosts matching `ignore-hosts` are tunnelled untouched.
4. Interception: accept TLS with a rustls `ResolvesServerCert` that mints (or fetches from cache) a leaf certificate for the SNI name, ALPN `http/1.1`.
5. Run the HTTP/1 loop: read request, run the pipeline (6.5), send upstream, read response, run the pipeline, reply.

Certificates:

- CA generated on first run in `~/.local/share/teapot/ca/`, key mode 0600, ECDSA P-256. `teapot ca show|export|install|regenerate`.
- Leaf certificates are ECDSA P-256, minted in well under a millisecond, cached in memory by name.
- `http://teapot.invalid/` served through the proxy offers the CA for download with per-platform instructions (mitmproxy's `mitm.it` idea).

Upstream:

- Connection pool keyed by scheme, host, port, proxy and TLS settings.
- Certificate verification on by default with the system roots. `--insecure` or a per-host rule disables it. The verification result is recorded on the flow either way.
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
- The TUI offers completion for field names and for values seen in the project (hosts, tags, sessions).
- Errors point at the offending token and suggest the nearest field.

### 6.5 Flow pipeline

Each request and response passes through ordered stages. Lua hooks and built-in features are both just stages.

Request: scope tagging → session application (cookies, headers, token refresh) → rules (block, map, modify) → Lua `request` hooks → intercept (if a rule matches) → upstream.

Response: decode for inspection (forwarded bytes untouched unless edited) → rules → Lua `response` hooks → intercept → session learning (new cookies, logged-out detection) → client → passive checks (off the hot path) → store.

A stage may edit the message, answer it locally, drop it, or tag it. Every edit is recorded so the flow shows both what the client sent and what went upstream.

### 6.6 Storage

A project is a directory:

```
.teapot/
  project.db        SQLite, WAL
  blobs/ab/cdef…    bodies over 256 KB, named by BLAKE3 hash
  config.toml       project settings (scope, rules, sessions)
  scripts/          project Lua scripts and check overrides
```

- Project lookup: `--project <dir>`, else the nearest `.teapot/` walking up from the working directory, else a default scratch project under `~/.local/share/teapot/projects/default`. `teapot projects init` creates one here.
- Tables: `flows`, `messages`, `headers`, `blobs` (small bodies inline, deduplicated by hash), `ws_messages`, `findings`, `leads`, `sessions`, `macros`, `scope`, `rules`, `sitemap_nodes`, `params`, `api_specs`, `jobs` (crawl, scan, fuzz runs), `baselines`, `events` (audit log of commands run, each with the pass ID and digest in force).
- Macros are also written as TOML under `.teapot/macros/` so they can be read, edited and committed.
- FTS5 index over URLs, header text and decoded text bodies up to a size limit.
- Raw bodies are stored as received. Decoded views are computed on demand.
- Bodies above a configurable limit (default 20 MB) stream through the proxy and are stored truncated with the full length noted.
- Schema versioned with migrations from the start.

---

## 7. CLI

Follows the repository's CLI conventions (`.agents/edict/design/cli-conventions.md`): noun then verb, three output formats, object envelope with `advice`, exit codes 0 / 1 / 2, errors on stderr with a fix, `--dry-run` on mutations, `--yes` on destructive ones.

One deliberate difference: you asked for `--json` everywhere, so `--json` is a documented flag on every command (equal to `--format json`), not a hidden alias.

### 7.1 Command map

```
teapot                                   TUI (terminal) or quick-start text (pipe)
teapot guide [topic]                     task-oriented walkthroughs for agents and humans
teapot schema [command]                  JSON schema of any command's arguments and output

teapot demo                              vulnerable practice app plus a guided tour
teapot stop                              halt every job and all traffic teapot originates

teapot proxy start|stop|status           run the engine headless; --listen, --mode, --detach
teapot proxy qr                          QR code for phone setup
teapot pass attach <file>|show|detach    hallpass pass for this project
teapot pass check <url|host:port>        would the pass allow this, and why not
teapot hosts add|remove|list|suggest     pin what a name resolves to
teapot --enforce …                       run the engine under playpen with the attached pass
teapot browser [url]                     launch a pre-configured browser
teapot run -- <cmd…>                     run a command through the proxy
teapot ca show|export|install|regenerate

teapot flows list [filter]               history; --limit, --sort, --fields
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
teapot macros record|stop|list|show|run|check|remove
teapot token decode|edit|sign|crack|attack   JWT now; SAML in M7

teapot leads list|show|dismiss|promote   things worth a look, ranked
teapot jobs list|stop [--all]
teapot runs save <name>|list|diff <name> baselines for CI

teapot crawl start <url>|status|stop
teapot scan start [filter|url]           --passive, --active, --checks, --rate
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

teapot scripts list|new|check|run|reload
teapot lua eval '<code>'
teapot decode|encode <text>              auto-detects on decode; --as base64|url|hex|html|jwt

teapot projects init|list|show|remove
teapot config list|get|set|unset|path
teapot doctor [--fix]
teapot version
```

Global flags: `--project`, `--remote <user@host>` (10.4), `--format text|pretty|json`, `--json`, `--no-color`, `--quiet`, `--yes`, `--dry-run`.

### 7.2 Designed for agents

- **Self-teaching help.** Every command's `--help` has a one-line summary, usage, real examples and an "agent workflow" block showing the calls before and after it. `teapot guide` gives end-to-end recipes ("test a login form", "find IDORs").
- **Stable JSON.** Always an object, a named collection key, and an `advice` array. `teapot schema` publishes the shapes; they are snapshot-tested so changes are deliberate.
- **Token-efficient text.** ID first, two-space columns, no prose, a `Next:` line. `--fields` selects columns. Bodies are truncated by default with the exact command to get the rest.
- **No hidden state.** Nothing depends on a previous command's environment. The project is found from the working directory or `--project`.
- **Idempotent where possible.** `proxy start` when already running returns the running instance. `scope add` of an existing entry is a no-op.
- **Blocking and non-blocking jobs.** `scan start --wait` blocks and exits non-zero if findings at or above `--fail-on` exist; without `--wait` it returns a job ID for `scan status`.
- **Safe to hand to an agent.** Active commands refuse out-of-scope targets with exit 1 and name the `scope add` command. With a pass attached they also refuse anything the pass does not permit, and no teapot command can widen a pass: only a person editing the file can. Rate limits are on by default. Every state-changing command is written to the project's audit log.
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

`mlua` with vendored Lua 5.4. One Lua state on its own thread. Scripts are trusted code, as mitmproxy add-ons are; this is documented, not sandboxed. Runaway scripts are stopped by an instruction-count limit per hook call.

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

- **Hooks:** `request`, `response`, `websocket_message`, `flow_error`, `tls_connect`, `start`, `stop`. Each takes an optional filter so the host only crosses into Lua for matching flows.
- **Flow objects:** read and write access to method, URL parts, ordered headers, body (raw, text, JSON, form), plus `flow:tag`, `flow:note`, `flow:drop`, `flow:respond{…}`, `flow:intercept`.
- **Checks:** `t.check.passive{ id, title, severity, run = function(flow) … end }` and `t.check.active{ …, run = function(ctx) … end }`. An active check receives insertion points and helpers: `ctx:send(point:with(payload))`, `ctx:baseline()`, `ctx:differs(a, b)`, `ctx:timing(…)`, `ctx:report{…}`.
- **Leads:** `t.lead{ id, title, weight, run = function(flow) … end }` (9.6).
- **Engine access:** `t.http.send` (bound by scope and pass like everything else), `t.flows.list/get`, `t.sessions`, `t.scope`, `t.findings`, `t.store` (per-script key/value), `t.log`.
- **Commands:** `t.command` registers a command that then exists in the CLI, the TUI palette and the control socket. `t.cmd("flows.replay", {…})` calls any command.
- **Utilities:** encoders and decoders, hashing, JWT parsing, HTML query by CSS selector, regular expressions, JSON.

### 8.3 Loading

- Order: bundled scripts, then `~/.config/teapot/scripts/`, then `.teapot/scripts/`. A later script with the same check ID replaces an earlier one.
- Scripts reload on file change. `teapot scripts check` reports syntax and API errors without running.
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

- Launches headless Chromium with the same throwaway profile, proxy setting and CA pin as `teapot browser`.
- Because the browser's traffic goes through our proxy, the crawler does not have to extract requests from the page. Its only job is to make the app exercise itself; every API call it triggers is captured as a normal flow.
- Control is the Chrome DevTools Protocol over `--remote-debugging-pipe` (JSON messages on two file descriptors), handled on a plain thread. No WebSocket client and no browser-automation crate, so nothing pulls tokio in.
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
- **Findings** carry check ID, severity, confidence, the evidence flows, the insertion point, a description and remediation text. Duplicates across endpoints are grouped.
- **Fuzzer** is the user-driven version of the same machinery: pick positions (`--at query:id`, `--at json:user.role`, or `§markers§` in a raw request), pick payloads (file, range, bundled list, Lua generator), set match and extract rules. Results are a table with status, length, time and difference from the baseline, sortable in the TUI.
- Bundled payload lists are small and curated. Larger lists are a path away (`--payloads ~/SecLists/…`).

### 9.3 Sessions and authorization

A session is a named identity: a cookie jar, extra headers, and optionally a way to log in and a way to tell it has logged out.

- `sessions capture <name>` records the next login seen through the proxy (or takes `--from <flow-id>`) and stores the request as the login macro.
- Logged-out detection is inferred from the response difference between authenticated and unauthenticated requests (redirect to login, 401, marker text) and can be set explicitly.
- When a replay, crawl, scan or fuzz request comes back logged out, the macro runs once and the request is retried.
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
2. Ask `Pass::permits` for each resolved address with the port and `tcp`. IPv4-mapped IPv6 addresses are asked as IPv4, as hallpass requires.
3. Connect only to an address that was allowed, and to that exact address. The socket is opened to the checked address; the name is used only as the TLS server name and the `Host` header. No library is ever handed the name to resolve again, so a DNS answer that changes cannot move a request off the pass.
4. Every redirect, every new connection in the pool and every retry is a new check. A pooled connection is reused only for the address and name it was checked for.
5. If a name resolves to several addresses and some are allowed, teapot uses an allowed one and notes the others on the flow. If none is allowed, that is a refusal to report, never something to route around: the request fails, a job stops work on that host, and the message names the address and says the owner's DNS changed or the pass is incomplete. teapot does not try another name, another backend or a cached older address.

**Names on a shared address.** An allowed address is not enough on the web. If it belongs to a CDN or a shared host, a request with a different `Host` header or server name reaches a site whose owner approved nothing. teapot can send any `Host` it likes, and some checks do so on purpose (host header injection, virtual-host discovery, request smuggling), so this needs its own rule.

- The intended fix is in hallpass: an optional per-destination list of names that can only narrow ("this address, and only for these names"), which tools that do not speak names ignore. The hallpass agent has offered to add it; the plan assumes it (decision 1.5).
- When a destination carries that list, teapot checks every name it is about to put on the wire against it: the TLS server name, the `Host` header, the authority in an absolute request line, and `:authority` once HTTP/2 exists. All of them, because they can differ. A mismatch is refused like an unlisted address.
- Checks that work by sending a foreign `Host` are skipped on such a destination and listed as skipped with the reason. They still run where the pass leaves the address unrestricted, which is the owner saying the whole address is theirs.
- Relayed browser traffic is held to the same rule.
- Until hallpass has the field, and for passes that do not use it, the same wire names must match teapot's scope for any traffic teapot originates. That is weaker, because scope is set by the operator and not by the owner, and `pass show` says so.
- playpen sees packets and cannot enforce names; under enforcement this rule is still teapot's alone.

One gate covers every backend. Through an upstream proxy, teapot resolves the name itself and asks the proxy to `CONNECT` to the permitted address. The `impersonate` backend is handed the address the same way; whether `wreq` lets us pin the address per request is to be confirmed when that backend is built. If it does not, hosts under a pass use that backend only under playpen (below), where the kernel holds it to the pass, and otherwise stay on the native backend.

**What is bound.** Traffic teapot originates is always bound: replay, `requests send`, crawl (including what the crawl browser is steered to), scan, fuzz, race, macros, minimiser, parameter discovery and every M7 probe. Traffic it only relays for your browser follows `pass.relay` (decision 1.5): allowed and tagged `off-pass` by default, refused with a local 403 that names the address when set to `block`.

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

- A hallpass spend takes a file lock, re-reads the pass, verifies the whole ledger and syncs to disk. That is right for six phone calls and too slow per request for a fuzzer, so jobs spend in blocks (for example 100, shrinking as the ceiling nears) with the job ID as the note. Single replays spend 1.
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
| The runtime directory is replaced with a private one, and host Unix sockets are denied unless exposed | A CLI or agent in another terminal cannot see the control socket | The engine puts its socket in a directory the launcher created on the host and passed with `--expose`; `.teapot/engine.json` records the path for clients. To be confirmed by spike: that a host process can connect to a socket the sandboxed engine created there |
| Clients outside only send commands | `teapot run -- cmd` typed outside would run `cmd` outside the sandbox | Under enforcement, `teapot run` from outside is refused and says to start it from a shell inside. `teapot browser` is unaffected because the engine starts it |
| A headed browser needs the display socket | `teapot browser` shows nothing | The launcher adds `--display`. Headless crawling needs nothing |
| Loopback destinations in a pass are refused by playpen | A local practice target cannot be enforced | `--only` leaves the label out, or run without enforcement. `teapot demo` needs no pass and no playpen |
| Rules and end time are fixed at start | A widened pass does not apply to the running engine | Same rule in teapot (above), so the two always agree |
| Revocation ends in SIGTERM, then SIGKILL after 3 seconds | The engine may be killed mid-write | On SIGTERM: stop traffic, flush the store, exit, well inside 3 seconds. SQLite's WAL keeps the project consistent even if killed |
| An upstream proxy is one approved address | playpen sees only the proxy; where it forwards is invisible | teapot's gate still checks the real target. Stated in `pass show` when both are in use |

Requirements are playpen's: Linux, unprivileged user namespaces, `nft`, `pasta`, not root. `teapot doctor` runs `playpen doctor --format json` and reports the result. On macOS there is only teapot's own gate.

Not yet known, and added to M0: whether Chromium starts inside playpen's nested user namespace with its own sandbox on (if not, the choice is between `--no-sandbox` for the throwaway profile and no enforced browser), and the control-socket question in the table.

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

**Verification.** teapot then runs the macro twice. Every value that differed between the runs must be covered by a rule, and every step must get the same class of response as when recorded. `macros check` reports what it could not explain ("step 4 sends `nonce=9f3a…`, which appeared in no earlier response"), which is usually a value made by client-side script.

**Use.**

- `teapot macros run checkout --session user` replays the whole sequence.
- `teapot flows replay --macro checkout --step 3 --set json:qty=-1` runs steps 1 and 2 fresh, then the edited step 3.
- `fuzz start` and `scan start` take `--macro checkout --step 3` the same way, re-running the earlier steps as often as the application demands (once per request, or once per expiry).
- Sessions use a macro for login (9.3).
- Macros are TOML under `.teapot/macros/`, readable and editable, with the rules written out. A Lua hook can compute a value the rules cannot.

### 9.9 Race conditions and request smuggling

Both exist because teapot owns its HTTP stack down to the byte.

**Race conditions (v1).** `teapot flows race 412 --times 20` sends copies of a request so that the server processes them at the same moment.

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

### 9.11 API import and inference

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

**Hidden parameter discovery (v1).** `teapot params discover 412` looks for query parameters, body fields, headers and cookies the application reads but never advertises.

- Candidates come from a bundled word list, from every parameter name already seen in the project, and from names found in script bundles.
- Many candidates go in one request. When the response changes against the baseline, the set is halved until the name responsible is found. A few hundred requests cover tens of thousands of names.
- Results are added to the parameter inventory as `discovered`, and each is a lead.

**Cache poisoning (M7).** `teapot cache probe <url>` finds inputs that change the response but are not part of the cache key (headers such as `X-Forwarded-Host`, and unkeyed parameters), then checks whether the changed response is stored. Every probe carries a unique cache-buster parameter, so the poisoned entry is one only teapot will ever request.

### 9.14 Token workbench

`teapot token` works on a token given as text or taken from a flow (`--from 412`), and `--apply 412` replays that flow with the result.

- **JWT (v1).** `decode`; `edit` claims and header; `sign` with a supplied key; `crack` an HMAC secret against a word list; `attack` runs the known forgeries against an endpoint and reports which are accepted: `alg: none`, RSA public key used as an HMAC secret, `kid`, `jku` and `x5u` injection, expired token, signature removed.
- **SAML (M7).** Decode and re-encode (base64 and deflate), edit assertions, strip signatures, and the signature-wrapping variants.
- **OAuth and OpenID Connect (M7).** Flows are recognised passively and produce leads (no `state`, no PKCE on a public client, token in a URL). Active checks cover `redirect_uri` validation.

### 9.15 Baselines and run diffing

For running teapot in CI against a staging site.

- `teapot runs save main` stores the current endpoint set and findings as a named baseline. It can be exported as a file and committed.
- `teapot runs diff main` reports what is new and what is gone: endpoints, parameters, findings.
- `teapot scan start --wait --baseline main --fail-on new` exits non-zero only for findings that are not in the baseline.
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
- The bridge thread receives engine events, applies them to the store, and sends at most one coalesced `Dirty` message per frame interval. The queue cannot fill, and the engine never blocks on the UI.
- The TUI runs a 33 ms tick while anything is live, and drops to a slow tick when idle.
- Flow details and bodies are fetched on demand through `Cmd::task`.
- All engine logging goes to a file and an in-app log view. Nothing else may write to the terminal (frankentui's one-writer rule).
- Alt-screen mode only. Inline mode has known scrollback bugs upstream.

### 10.4 Attached mode

The TUI talks to the engine only through the command registry and event stream, the same interface the control socket exposes. That is what lets it attach to a headless engine, and what guarantees the CLI can do everything the TUI can.

**Remote attach.** `teapot --remote user@jumpbox` (TUI or any CLI command) runs `ssh user@jumpbox teapot api pipe` and speaks the control protocol over that process's standard input and output. `api pipe` is a small command that connects its two ends to the engine's Unix socket. Authentication and encryption are SSH's; teapot opens no network control port, which keeps the rule in section 13. The engine, the pass and the egress address all stay on the jump box, which is where an engagement usually requires them to be.

---

## 11. Milestones

Each milestone ends with something usable. Milestone 0 exists to retire the risks in section 12 before real code depends on them.

**M0. Spikes and skeleton**

- Workspace, `justfile` with `check` (fmt, clippy, test) and `install`, CI on stable.
- Spike 1: asupersync on stable. Accept a `CONNECT`, mint a certificate, terminate TLS, forward one request upstream over TLS, relay the response. Measure throughput against mitmproxy.
- Spike 2: frankentui `=0.7.0` on stable. Confirm the widget inventory and the `Subscription` bridge against the 0.7.0 API. A list fed by the bridge at 5,000 events per second; measure latency and CPU. If it falls short, repeat with the seal approach (own loop on the lower-layer crates).
- Spike 3: `mlua` on its own thread; a hook round trip from an asupersync task; measure per-call overhead.
- Spike 4: the same proxy path under asupersync's lab runtime with virtual TCP, to confirm deterministic tests are practical.
- Spike 5: playpen. Under `playpen run --pass`, with a local pass: the spike-1 proxy reaches a pinned name through the system resolver; a client on the host connects to a control socket the sandboxed process created in an `--expose`d directory; Chromium starts headless and headed (`--display`) through the proxy; playpen reports zero drops for a clean run and names the destination for a deliberate stray request.
- Exit: go or no-go on each library, recorded in `notes/`.

**M1. Capture.** Headless proxy and read-only CLI.

- HTTP/1 codec with fuzz target. Regular proxy mode, TLS interception, CA commands, pass-through, WebSocket relay.
- Store and writer. Command registry and control socket.
- The upstream connector with the hallpass gate (9.5) built in from the first commit: resolve, ask, connect to the permitted address. `pass attach|show|detach|check`, relay policy, `off-pass` tagging. Everything later that sends traffic inherits it.
- Pinned names (`hosts`). `--enforce` launcher for playpen, the exposed control socket, `egress-blocked` classification, clean exit on SIGTERM.
- `proxy`, `flows list|show|tail|export`, `browser`, `run`, `ca`, `doctor`, `config`, `guide`, `schema`.
- Filter language (parser, predicate, SQL compilation).
- Exit: browse a real site through `teapot browser`; an agent can list, read and export what happened.

**M2. Manipulate.** TUI and the mutating commands.

- TUI: flow table, message view, filter bar with completion, palette, help.
- `flows replay`, `requests send`, `flows diff`, `intercept`, `rules`, `decode`/`encode`.
- Pass window, revocation watch and `requests` spending for originated traffic. `teapot stop`. Pass line in the header.
- Request editor and intercept editor in the TUI. Attached mode.
- Exit: a manual test session (intercept, edit, replay, compare) can be done entirely in the TUI or entirely from the CLI.

**M3. Extend.** Lua.

- Lua host, hooks, flow objects, `t.command`, `t.http`, script loading and reload, `scripts` commands.
- Scope, with suggestion. Noise classification.
- Exit: the example script in 8.1 works; a Lua-defined command appears in the CLI and the palette.

**M4. Sessions and discovery.**

- Sessions: capture, logged-out detection, CSRF refresh. `authz compare` and `authz matrix`.
- Macros: recording, correlation, verification, `--macro … --step n` on replay. The login macro is built on this.
- HTTP crawler, then browser crawler. Site map and parameter inventory. Sitemap and Sessions views.
- API import, inference and diff.
- Reverse and upstream modes.
- Challenge detection and tagging (needed before any job can trust a response).
- Exit: crawl the testbed while authenticated, including its single-page section, whose API endpoints only the browser crawl can reach; `authz compare` finds its planted IDOR; the testbed's checkout macro replays with a rotating token and passes `macros check`.

**M5. Find.**

- Insertion points. Passive and active check APIs. The bundled checks in 3.3.
- Scan jobs, fuzzer, findings with stable fingerprints, exports (JSON, SARIF, Markdown). Findings and Jobs views.
- Leads: rule API, bundled rules, ranking, Leads view.
- Minimiser and `findings repro`. `flows race` (HTTP/1). `params discover`. JWT workbench.
- `--macro` on `fuzz` and `scan`.
- Exit: `teapot scan start --wait` against the testbed finds every planted issue with no false positives on its clean pages; each finding's reproduction passes `--verify`; `flows race` finds the testbed's one-time coupon race.

**M6. Harden and widen.**

- HTTP/2 on asupersync's sans-io connection, and the single-packet race on it. WebSocket intercept and edit. SOCKS5 mode.
- `impersonate` backend, automatic clearance capture through the browser driver, `doctor --target`.
- `teapot demo` and its tour. `--remote`. `proxy qr`. `runs` baselines and `--fail-on new`.
- Performance pass. Packaging (binaries, with the licence rider). Documentation.
- Exit: first release.

**M7. Advanced attacks and ecosystem.** After the first release, in this order unless you say otherwise.

- Out-of-band interaction server and the blind checks that depend on it.
- Request smuggling toolkit. Cache poisoning probes.
- Nuclei HTTP templates.
- SAML and OAuth workbench.

Later still: deeper browser-crawl state exploration, server-side replay, automatic certificates and SMTP for the interaction server.

The first release grew with this revision. If it needs trimming, the items that can move from M4 to M6 into M7 without anything else depending on them are: API import and inference, `params discover`, the JWT workbench, `runs`, `--remote` and `proxy qr`. Macros, leads, the minimiser and the hallpass gate should stay, because other features are built on them.

---

## 12. Risks

| Risk | Effect | Mitigation |
|---|---|---|
| Licence rider on both libraries (1.1) | Limits who teapot can be given to; may conflict with agent-driven development | Your decision. Libraries isolated in two crates. |
| frankentui 0.9+ needs nightly (1.2) | We stay on 0.7.0 and get no upstream fixes | `render_backend` facade; fallbacks are the seal approach, then ratatui; issue upstream |
| TUI research was done on 0.10.0, not 0.7.0 | Some API details in section 10 may differ | Spike 2 in M0 |
| Both libraries are single-author, pre-1.0, with breaking releases about monthly | Upgrade churn | Exact pins; upgrade deliberately, never automatically |
| asupersync's stable support is tested upstream on 1.95 and 1.99; it builds on 1.100 today | A compiler upgrade could break the build | Pin the toolchain in `rust-toolchain.toml`; CI builds on it |
| asupersync falls back silently to timer-paced polling if its reactor fails to start | Proxy runs but slowly | `doctor` and startup check assert the real reactor is active |
| asupersync pulls a large dependency tree (crypto, protobuf, actors, RaptorQ) | Long builds, large binary, wide audit surface | Minimal features; measure in M0; `sccache` |
| Writing our own HTTP/1 codec | Bugs in a security-critical parser | Sans-io, fuzzed from day one, property tests, corpus from real traffic |
| HTTP/2 deferred | A few HTTP/2-only targets (some gRPC) do not work in v1 | Stated limitation; pass-through for those hosts; M6 |
| rustls has no TLS 1.0/1.1 or legacy ciphers | Cannot intercept very old servers | Stated limitation; pass-through; revisit if it matters in practice |
| frankentui loop does not wake on external messages | UI latency up to one tick | 33 ms tick while live; measured in M0 |
| frankentui's documentation disagrees with its code in places | Wasted time | Work from source and examples; our own notes in `notes/` |
| Single Lua thread on the hot path | Throughput ceiling when many hooks match | Hook filters evaluated in Rust first; passive checks run off the hot path; measure in M0 |
| Active scanning hits the wrong target | Real-world harm | Scope required; hallpass gate on the connected address, window, ceilings and revocation (9.5); rate limits; audit log; `--dry-run` prints the requests |
| hallpass is 0.1.0, a day old, with open issues on ledger tampering and some IPv6 forms | Its API or format may change; its guarantees are advisory | Same author, so changes are coordinated; one module in `teapot-engine` wraps it; playpen for enforcement |
| playpen is also new, and its sandbox changes the ground under teapot (no DNS, no inbound, private runtime directory, Unix sockets denied) | Enforced mode may not support the browser or outside clients | Spike 5 in M0; enforcement opt-in until it passes; teapot's own gate works without it |
| playpen's documents lag its code (the Unix-socket default-deny of 2026-11-19 is in the code and commit message, not yet in `docs/spec.md`) | Details in 9.5 may be off | Spike 5 exercises the real binary; the launcher is one small module |
| hallpass spends are slow by design (lock, full ledger check, sync) | A fuzzer cannot spend per request | Block spending; unused units stay spent |
| A pass lists addresses but most web targets are named and many sit behind CDNs | Legitimate requests refused until the pass lists the right addresses | `pass check` names the refused address; advice to list the origin; relayed traffic not blocked by default |
| An allowed address is shared with other sites (CDN, shared hosting) | A request with another `Host` reaches someone who approved nothing | Name restriction per destination in hallpass (requested); every wire name checked; foreign-`Host` checks skipped there; scope match as the interim rule |
| The first release now carries many more features | Later delivery; shallow versions of everything | Milestone exits are testbed-checked; the trim list at the end of section 11 |
| Correlation guesses wrong, or a value is made by client-side script | A macro that silently sends stale values | Verification by running twice; `macros check` lists unexplained values; rules are visible and editable |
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
- Control socket: mode 0600 in the user's runtime directory. No TCP control port; remote use goes through SSH (10.4).
- The pass is read-only to teapot. No command, script or control-socket request can attach a wider pass to a running job, change `pass.relay` or `pass.required` mid-job, or continue after a refusal. A pass that cannot be read or validated permits nothing, as in hallpass itself.
- `teapot demo` binds its vulnerable app to loopback only. `proxy qr` needs the listener on a LAN address; it asks first, serves the setup page under a random path, and the existing non-loopback warning applies.
- The interaction server (M7) is the one component meant to face the internet. It parses hostile DNS and HTTP, so it gets its own crate, fuzz targets and no access to project data: it stores interactions and nothing else.
- CA private key: mode 0600, generated per install, never exported except by `ca export --with-key`.
- Upstream certificate verification is on by default; failures are visible on the flow.
- Captured data is treated as hostile: escaped on output, size-limited on decode, never interpreted as commands.
- Lua scripts are trusted code and are documented as such. Project scripts in a freshly cloned directory do not load until `teapot scripts trust` has been run for that project.
- Exports have `--redact` to mask cookies, authorization headers and matched secrets.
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
- **Pass gate:** lab-runtime tests with a virtual resolver: an unlisted address, a name that resolves to one listed and one unlisted address, a name whose answer changes between requests, an IPv4-mapped address, a name with no allowed address (must fail, not fall back), a `Host` header or server name not on a destination's name list, a server name and `Host` that differ, a pooled connection asked to carry a different name, a redirect off the pass, expiry and revocation mid-job, a ceiling reached mid-block, an unreadable pass. Each must send nothing. hallpass's injected clock makes the window cases deterministic.
- **Testbed additions:** a multi-step checkout with a rotating token (macros), a one-time coupon (race), a hidden debug parameter (`params discover`), a JWT endpoint with a weak secret, an undocumented endpoint beside an OpenAPI file (`api diff`).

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
| Nuclei template format, race techniques (last-byte sync, single-packet), smuggling variants, parameter-guessing by batching | From memory, not re-read for this plan; each is re-checked when its milestone starts |
| asupersync nightly gates limited to `simd-intrinsics` and `nightly-outcome-try` (probe-disabled on stable) | Source read by a research agent; consistent with the spike |
| asupersync TLS accepts raw rustls configs and arbitrary streams; HTTP/1 parser is strict; no public upgrade/`CONNECT` handoff; HTTP/2 exposed only as sans-io core or a listener | Source read by a research agent; not exercised |
| frankentui widget inventory, `Subscription` bridge, queue sizes, loop wake behaviour | Source read by a research agent; not exercised |

Not yet verified, and covered by M0: end-to-end TLS interception on asupersync, frankentui bridge latency under load, and lab-runtime testing of the proxy path.
