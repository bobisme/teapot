# M1 layout: modules, owners and dependencies

Written for bn-5j2 on 2026-11-19. M1 has 58 open task bones that workers build in separate maw workspaces. This note says which files each bone owns, so that workers add code inside files that already exist and almost never edit a module list, a `Cargo.toml` or `Cargo.lock`.

Every file named below exists and holds only a `//!` module doc that says what goes there and which bone fills it. Nothing is implemented. The only code is what the build needs: the two placeholder `main` functions that were already there, an empty `main` in the benchmark, empty fuzz target bodies, and the existing `use asupersync as _;` in teapot-engine.

Path shorthand in this note: `core/` is `crates/teapot-core/src/`, `store/` is `crates/teapot-store/src/`, `api/` is `crates/teapot-api/src/`, `engine/` is `crates/teapot-engine/src/`, `lab/` is `crates/teapot-lab/src/`, `testbed/` is `crates/teapot-testbed/src/`, `bin/` is `crates/teapot/src/`. Test paths are written in full.

## Rules for workers

1. Stay in the files your bone's row lists under "Owns". Read the files under "Reads"; do not change them, except to add something the row says you add.
2. Do not edit a `lib.rs`, `mod.rs`, `main.rs` module list or any `Cargo.toml` unless your row says so. Every module M1 needs is already declared. If you need a new private submodule, put it under a module you own (`engine/relay/http1/x.rs` declared from `http1.rs`), not in a shared module list.
3. A dependency that is missing: add it only to your own crate's `Cargo.toml` (as `name = "version"`, not in `[workspace.dependencies]`), and say so in your report so the lead can move it to the workspace table. Commit the `Cargo.lock` change with it.
4. Each module defines its own error type. There is no crate-wide error enum to extend.
5. Shared type: the bone that owns its file defines it; others read it. If you need a change to someone else's type, make the smallest addition (a new variant, a new field with a default) and name it in your report.
6. Lab-runtime tests of the engine go in `crates/teapot-engine/tests/lab/<your module>.rs`, never in `#[cfg(test)]` modules inside `engine/` (see "Trait homes").
7. Known small shared edit points, each one line per bone: `engine/engine.rs` (one start-up call per bone), `engine/commands/mod.rs` (one registration line per noun), `core/dirs.rs` (one function per directory). Put your line in its own place, not next to another bone's line, so merges do not touch the same hunk.
8. No wall-clock performance assertions in tests (CI runners are several times slower and it has already broken CI). Prove "fast" with a deterministic measure (step counts, virtual time, iterations, bytes). A wall-clock bound is allowed only as a hang guard of 30 s or more, with a comment. Throughput numbers go in `#[ignore]`d benches.

## Crates

| Crate | Depends on (workspace crates) | Notes |
|---|---|---|
| teapot-core | none | Sans-io. No asupersync, rusqlite or frankentui |
| teapot-store | core | Plain threads |
| teapot-api | core | asupersync for the socket server only |
| teapot-engine | core, store, api | dev: lab, testbed |
| teapot-lab (new) | core, engine | Test support only; dev-dependency of engine and testbed |
| teapot-testbed | none | dev: lab |
| teapot (bin) | core, store, api, engine | |
| teapot-lua, teapot-tui | none | Unchanged in M1 (M3 and M2) |
| teapot-test-support (bn-2sce) | none | Dev-only: the role watch of the test binaries. A dev-dependency only, never of a product crate |

Command argument and result types are in `api/commands/<noun>.rs`; the handlers are in `engine/commands/<noun>.rs`, because they need the engine and the store and the engine owns the registry instance (plan 5.1). The bin calls the same handlers with a read-only store when no engine runs.

## Trait homes

The engine's production code uses three traits. They live in teapot-engine, so production code never depends on the test crate:

| Trait | File | Owner | Production implementation | Lab implementation |
|---|---|---|---|---|
| `Clock` (`now_utc() -> OffsetDateTime`, plus a rustls `TimeProvider` adapter) | `engine/clock.rs` | bn-2fs | in the same file (wall clock) | `lab/clock.rs` (bn-2fs) |
| `Resolve` (name to candidate addresses) | `engine/upstream/resolve.rs` | bn-4nt | `engine/upstream/system_resolver.rs` (bn-3as) | `lab/resolver.rs` (bn-4nt) |
| `Dial` (connect to a checked `SocketAddr`) | `engine/upstream/dial.rs` | bn-1kw | `engine/upstream/tcp_dial.rs` (bn-3as) | `lab/vnet.rs` (bn-2sl) |

Why teapot-engine and not teapot-core: `Resolve` and `Dial` return futures and streams with asupersync bounds, and core must stay free of async code. `Clock` is used by the minter, the gate and the rustls configs, all in the engine. `Dial` is owned by bn-1kw because both bn-3as and bn-2sl depend on bn-1kw and need it.

teapot-lab depends on teapot-engine (it implements these traits and drives the engine's dispatch), and teapot-engine has teapot-lab as a dev-dependency. That is a dev-dependency cycle. Cargo allows it, but only integration tests see one copy of `teapot_engine`; a `#[cfg(test)]` module inside the engine would see two incompatible copies. Engine tests that use the lab live in `crates/teapot-engine/tests/lab/`. Each suite is declared in one integration test target, `lab_scripts` or `lab_transport`. Plain unit tests that do not need the lab stay next to the code as usual. The lab crate's own tests (bn-z4n, bn-4nt, bn-2sl, bn-23b, bn-1gh) are ordinary unit tests in `lab/`.

## Module tree

```
crates/teapot-core/src/
  dirs.rs
  flow/      mod id connection headers message body state anomaly annotations websocket
  codec/     mod event limits head scan framing body chunked reader serialize raw
  decode/    mod limits flate br zstd_coding chain
  sniff/     mod detect pretty
  filter/    mod ast lexer parser error fields glob eval
  names/     mod canonical extract
  redact.rs  (bn-37b2) the redaction rules moved from store/export/redact.rs: one list of sensitive names for the exports and the audit log (teapot-api's CommandInfo::redact); the Msg-level parts stay in the store
crates/teapot-core/tests/codec_props.rs
crates/teapot-core/fuzz/   Cargo.toml (own workspace)  fuzz_targets/ head framing chunked filter_parse

crates/teapot-store/src/
  project lock open schema header_blob record queue writer blob recovery budget
  index query filter_sql selector audit backup verify
  config/    mod proxy hosts pass ignore browser writer budget
  export/    mod redact har curl httpie raw
crates/teapot-store/sql/       v1_core.sql v1_fts.sql
crates/teapot-store/benches/   store_100k.rs
crates/teapot-store/tests/durability/   main crash disk_full backup_restore writer_stall

crates/teapot-api/src/
  registry/  mod command envelope error schema middleware audit
  commands/  mod proxy version pass hosts ca flows config projects browser run doctor guide schema
  socket/    mod protocol handshake server client discovery

crates/teapot-engine/src/
  engine runtime listener dispatch stream prefixed clock connect tunnel passthrough
  setup_page policy_lock child_env
  ca/        mod authority mint serial cache resolver
  tls/       mod intercept client_failures client_config verify
  upstream/  mod resolve dial system_resolver tcp_dial gate_hook connector pool egress
  gate/      mod load decide refusal relay
  pipeline/  mod stage headers_phase body_phase provenance
  relay/     mod http1 client_watch timeouts local_reply loop_guard streaming
  websocket/ mod handshake frames
  capture/   mod bus notify
  obs/       mod log log_file mask counters status
  enforce/   mod launcher report shutdown
  browser/   mod discover flags profile cdp
  commands/  mod proxy pass hosts ca flows config projects browser run
crates/teapot-engine/tests/lab/   main dispatch connector clock connect gate passthrough relay
                                  streaming websocket setup_page pass_gate proxy_behaviour

crates/teapot-lab/src/        driver seed_loop resolver clock vnet peer counting fault split early_hello pki

crates/teapot-testbed/src/    server tls routes  endpoints/ mod plain sse chunked websocket malformed bomb
crates/teapot-testbed/tests/endpoints.rs

crates/teapot/src/            main cli globals route errors quickstart doctor guide schema
                              format/ mod text json escape
crates/teapot/tests/cli/      main exit_codes snapshots kill leakage enforce
```

## Bones and files

"Owns" is what the bone writes. "Reads" lists other bones' files it builds on. "Deps" are the dependencies in its crate that are there for it (versions in the next section).

### teapot-core

| Bone | Title | Owns | Reads | Deps |
|---|---|---|---|---|
| bn-2at | Flow model types | `core/flow/*` | none | serde, schemars, time; dev proptest |
| bn-136 | HTTP/1 codec: head parsing with anomalies and limits | `core/codec/{mod,event,limits,head,scan}.rs`; corpus under `crates/teapot-core/tests/corpus/` | bn-2at `flow/headers.rs`, `flow/anomaly.rs` | httparse, memchr, thiserror |
| bn-3gj | HTTP/1 codec: framing decision and body reading | `core/codec/{framing,body,chunked,reader}.rs`; adds body events to `codec/event.rs` and the read-ahead limit to `codec/limits.rs` | bn-136, bn-2at | as bn-136; dev proptest |
| bn-2u3 | HTTP/1 codec: next-hop serializer and raw writer | `core/codec/{serialize,raw}.rs` | bn-136, bn-2at | none extra |
| bn-24k | Fuzz targets and property tests for the codec | `crates/teapot-core/fuzz/` (`fuzz_targets/{head,framing,chunked}.rs`), `crates/teapot-core/tests/codec_props.rs`; the fuzz step in `.github/workflows/ci.yml` | bn-136, bn-3gj, bn-2u3 | libfuzzer-sys (fuzz crate only); dev proptest |
| bn-3tf | Body decoders with limits, and content sniffing | `core/decode/*`, `core/sniff/*` | bn-2at `flow/body.rs` | flate2, brotli, zstd, base64, serde_json |
| bn-ely | Filter language: parser and error messages | `core/filter/{mod,ast,lexer,parser,error,fields}.rs`, `crates/teapot-core/fuzz/fuzz_targets/filter_parse.rs` | none | regex (validate `~/re/`), thiserror |
| bn-3nu | Filter language: predicate over a flow | `core/filter/{eval,glob}.rs` | bn-ely `ast.rs`, `fields.rs`; bn-2at; bn-3tf `decode` for body terms | regex |
| bn-2mk | Wire-name extraction and canonical form | `core/names/*` | bn-2at | idna (provisional: bn-2mk chooses and records it) |

### teapot-store

| Bone | Title | Owns | Reads | Deps |
|---|---|---|---|---|
| bn-2my | Project directory, schema, migrations and the engine lock | `store/{project,lock,open,schema,header_blob}.rs`, `store/config/mod.rs`, `crates/teapot-store/sql/v1_core.sql`, `core/dirs.rs` | bn-2at | rusqlite, getrandom (project ID), toml, serde, time; dev tempfile |
| bn-2qj | Blob store: write order, completeness and start-up recovery | `store/{blob,recovery}.rs` | bn-2my | blake3 |
| bn-2m6 | Writer thread with bounded queues and backpressure | `store/{writer,queue,record}.rs`, `store/config/writer.rs` | bn-2my, bn-2at | rusqlite, tracing |
| bn-2r0 | Indexer thread: full-text search off the commit path | `store/index.rs`, `crates/teapot-store/sql/v1_fts.sql` | bn-2m6, bn-3tf | rusqlite (FTS5 is on in the bundled build) |
| bn-ndu | Disk budget and the capture-failed state | `store/budget.rs`, `store/config/budget.rs` | bn-2m6, bn-2qj | none extra |
| bn-55p | Query API and filter-to-SQL compilation | `store/{query,filter_sql,selector}.rs` | bn-ely, bn-3nu, bn-2my, bn-2r0 | rusqlite |
| bn-148 | Export: HAR, curl, HTTPie and raw, with redaction rules | `store/export/*` | bn-55p, bn-2my `header_blob.rs` | serde_json, base64 (HAR bodies), regex (secret formats) |
| bn-287 | projects backup and projects verify | `store/{backup,verify}.rs` | bn-2qj, bn-2my | rusqlite `backup` feature, blake3 |
| bn-2js | Storage benchmark at 100,000 flows | `crates/teapot-store/benches/store_100k.rs`; results in a new file under `notes/` | bn-55p, bn-2r0, bn-2m6 | none extra |
| bn-3g8 | Storage crash, disk-full and leakage tests | `crates/teapot-store/tests/durability/*`, `crates/teapot/tests/cli/{kill,leakage}.rs` | bn-148, bn-1du, bn-287, bn-ndu | dev tempfile |

### teapot-api and the teapot binary

| Bone | Title | Owns | Reads | Deps |
|---|---|---|---|---|
| bn-3je | Command registry with typed arguments, schemas and the result envelope | `api/registry/*`, `store/audit.rs` | bn-2my schema (the `events` table) for `store/audit.rs` | serde, serde_json, schemars, thiserror, time; dev insta |
| bn-2rt | Control socket: protocol, handshake and engine discovery | `api/socket/*` | bn-3je, bn-2my `lock.rs`, `core/dirs.rs` | asupersync (server), serde_json; dev tempfile |
| bn-1qi | CLI front end: clap from the registry, formats, errors, terminal safety | `bin/{main,cli,globals,route,errors,quickstart}.rs`, `bin/format/*`, `engine/commands/mod.rs`, `crates/teapot/tests/cli/{main,exit_codes}.rs` | bn-3je, bn-2rt `client.rs` | clap, serde_json |
| bn-6vy | proxy start, stop, status and version | `api/commands/{proxy,version}.rs`, `engine/commands/proxy.rs` | bn-1du `obs/status.rs`, bn-2rt, bn-2g9, bn-1kw `engine.rs` | none extra |
| bn-2sh | pass and hosts commands | `api/commands/{pass,hosts}.rs`, `engine/commands/{pass,hosts}.rs`; adds editing to `store/config/hosts.rs` | bn-3e1, bn-3p1, bn-2mk | none extra |
| bn-p77 | ca show, export, install and regenerate | `api/commands/ca.rs`, `engine/commands/ca.rs` | bn-2t4 | sha2 (fingerprint) |
| bn-30v | flows list, show, tail and export commands | `api/commands/flows.rs`, `engine/commands/flows.rs` | bn-55p, bn-148, bn-32s `capture/notify.rs` | none extra |
| bn-lxs | config and projects commands | `api/commands/{config,projects}.rs`, `engine/commands/{config,projects}.rs` | bn-2my `config/mod.rs`, bn-287 | toml |
| bn-1a5 | teapot browser and teapot run | `engine/browser/*`, `engine/child_env.rs`, `engine/commands/{browser,run}.rs`, `api/commands/{browser,run}.rs`, `store/config/browser.rs` | bn-2t4 (CA SPKI), bn-6vy | sha2 and base64 (SPKI pin) |
| bn-2sw | teapot doctor | `bin/doctor.rs`, `api/commands/doctor.rs` | bn-1kw `runtime.rs` (reactor check), bn-2t4, bn-2my, bn-1a5 `browser/discover.rs` | none extra |
| bn-2nv | guide, schema and help snapshot tests | `bin/{guide,schema}.rs`, `api/commands/{guide,schema}.rs`, `crates/teapot/tests/cli/snapshots.rs` and its `snapshots/` directory | every CLI bone | dev insta |

### teapot-engine

| Bone | Title | Owns | Reads | Deps |
|---|---|---|---|---|
| bn-1kw | Runtime bootstrap, listener and connection dispatch | `engine/{engine,runtime,listener,dispatch,stream}.rs`, `engine/upstream/dial.rs`, `store/config/proxy.rs`, `crates/teapot-engine/tests/lab/dispatch.rs` | bn-3gj `reader.rs`; bn-z4n for tests | asupersync |
| bn-2t4 | Certificate authority and leaf minting | `engine/ca/*` | bn-2fs `clock.rs`, `core/dirs.rs` | rcgen, rustls, rustls-pki-types, lru, time |
| bn-3as | Upstream connector: pinned names, connect to the checked address, pool, TLS verification record | `engine/upstream/{mod,system_resolver,tcp_dial,gate_hook,connector,pool,egress}.rs`, `engine/tls/{client_config,verify}.rs`, `store/config/hosts.rs`, `crates/teapot-engine/tests/lab/connector.rs` | bn-1kw `dial.rs`, bn-4nt `resolve.rs`, bn-2mk, bn-2fs | rustls, rustls-native-certs, rustls-pki-types |
| bn-3cn | CONNECT handling and TLS interception | `engine/{connect,tunnel,prefixed}.rs`, `engine/tls/{mod,intercept,client_failures}.rs`, `crates/teapot-engine/tests/lab/connect.rs` | bn-136 (leftover bytes), bn-2t4 `ca/resolver.rs`, bn-3as, bn-23b `early_hello.rs` | rustls |
| bn-1v0 | Pass-through for ignored and pinned hosts | `engine/passthrough.rs`, `store/config/ignore.rs`, `crates/teapot-engine/tests/lab/passthrough.rs` | bn-3cn `tunnel.rs`, `prefixed.rs`, `tls/client_failures.rs`; bn-3e1 | none extra |
| bn-3e1 | hallpass gate: load, permit, relay policy, name checks, refusals | `engine/gate/*`, `store/config/pass.rs`, `crates/teapot-engine/tests/lab/gate.rs`; adds `hallpass.workspace = true` to `crates/teapot-engine/Cargo.toml` once bn-32n is done | bn-3as `gate_hook.rs`, bn-2mk, bn-2fs, bn-2g9 `relay/local_reply.rs` | hallpass (bn-32n), time |
| bn-3ad | Flow pipeline: headers phase, buffered body phase, provenance | `engine/pipeline/*` | bn-1kw, bn-2u3, bn-2at | none extra |
| bn-2g9 | HTTP/1 proxy loop | `engine/relay/{mod,http1,client_watch,timeouts,local_reply,loop_guard}.rs`, `crates/teapot-engine/tests/lab/relay.rs`; adds upstream timeouts to `store/config/proxy.rs` | bn-3ad, bn-3as, bn-3gj, bn-2u3; bn-23b for tests | none extra |
| bn-25s | Streaming path and mid-body cutover | `engine/relay/streaming.rs`, `crates/teapot-engine/tests/lab/streaming.rs`; adds the buffer limit to `store/config/proxy.rs` | bn-2g9 `client_watch.rs`, bn-3ad `headers_phase.rs`, bn-2m6 `record.rs` | none extra |
| bn-qap | WebSocket relay and capture | `engine/websocket/*`, `crates/teapot-engine/tests/lab/websocket.rs` | bn-2g9, bn-3cn `prefixed.rs`, bn-2m6 `record.rs` | asupersync (frame codec) |
| bn-ra2 | Setup page at http://teapot.invalid/ | `engine/setup_page.rs`, `crates/teapot-engine/tests/lab/setup_page.rs` | bn-2g9 `local_reply.rs`, `loop_guard.rs`; bn-2t4 | none extra |
| bn-32s | Event bus and flow capture | `engine/capture/*` | bn-2m6 `record.rs`, `queue.rs`; bn-3ad | none extra |
| bn-1du | Logging and health counters | `engine/obs/*` | bn-1kw `runtime.rs`; numbers from bn-2m6, bn-2r0, bn-ndu | tracing, tracing-subscriber |
| bn-3p1 | Policy lock | `engine/policy_lock.rs` | bn-3je `registry/middleware.rs`, bn-3e1 | none extra |
| bn-wzw | playpen launcher (--enforce), exposed control socket and clean exit | `engine/enforce/*`, `crates/teapot/tests/cli/enforce.rs`; lab-namespace scripts in a directory of its choosing (for example `scripts/enforce-lab/`) | bn-2rt `socket/*`, bn-3e1, bn-3as `config/hosts.rs` | serde_json (report) |

### teapot-lab, testbed and suites

| Bone | Title | Owns | Reads | Deps |
|---|---|---|---|---|
| bn-z4n | Lab harness: driver with seed guard and fast deadlock detection | `lab/{driver,seed_loop}.rs` | none | asupersync |
| bn-4nt | Lab harness: scripted resolver behind the Resolve trait | `engine/upstream/resolve.rs`, `lab/resolver.rs` | bn-z4n | none extra |
| bn-2fs | Lab harness: clock adapter for hallpass, the minter and rustls | `engine/clock.rs`, `lab/clock.rs`, `crates/teapot-engine/tests/lab/clock.rs` | bn-z4n | time, rustls |
| bn-2sl | Lab harness: virtual network with byte-counting peers and connection identity | `lab/{vnet,peer,counting}.rs` | bn-1kw `dial.rs`, `dispatch.rs`; bn-z4n | asupersync, rustls, rustls-pki-types |
| bn-23b | Lab harness: fault wrapper (reset, stall, short I/O, early ClientHello) | `lab/{fault,split,early_hello}.rs` | bn-2sl `counting.rs` | none extra |
| bn-1gh | Lab harness: Ed25519 test PKI with fixed-length serials | `lab/pki.rs` | bn-2t4 `ca/mint.rs`, `ca/serial.rs` | rcgen |
| bn-9tg | Testbed part 1: plain, TLS, streaming, WebSocket and malformed endpoints | `testbed/{server,tls,routes,main}.rs`, `testbed/endpoints/*`, `crates/teapot-testbed/tests/endpoints.rs` | bn-z4n `driver.rs` for its lab tests | asupersync, rustls, rustls-pki-types, rcgen, httparse, flate2 (bomb), time |
| bn-1fe | Pass-gate test suite | `crates/teapot-engine/tests/lab/pass_gate.rs` | every `lab/` module, bn-3e1 | none extra |
| bn-1jg | Proxy-behaviour test suite | `crates/teapot-engine/tests/lab/proxy_behaviour.rs` | every `lab/` module, testbed endpoints | none extra |
| bn-3mn | Interoperability runs: curl, Python, Node and headless Chromium | scripts outside the crates (for example `scripts/interop/`), and a CI step if it runs in CI | bn-1a5, bn-9tg | none |
| bn-bhi | M1 exit: demonstrate and record the exit criteria | a new note under `notes/` | everything | none |

### Build

| Bone | Title | Owns | Reads | Deps |
|---|---|---|---|---|
| bn-1xp | Confirm CI builds and tests the workspace on a hosted runner | `.github/workflows/ci.yml`; `[profile.*]` sections in the root `Cargo.toml` if needed | none | none |
| bn-32n | hallpass must be reachable as a dependency (git remote or crates.io) | root `Cargo.toml` `[workspace.dependencies]` (hallpass only), `deny.toml` `[sources]`, `notes/hallpass-api.md`, `Cargo.lock`, `THIRD-PARTY-NOTICES` | none | hallpass |

Every one of the 58 open M1 task bones has a row. Manifest edits allowed by a row: bn-3e1 (one line in the engine `Cargo.toml`), bn-32n (root `Cargo.toml`, `deny.toml`), bn-1xp (profiles). The fuzz manifest already lists all four targets, so bn-24k and bn-ely need not edit it.

## Dependencies

Added to `[workspace.dependencies]` and referenced per crate with `workspace = true`. Versions are the current crates.io releases on 2026-11-19 unless noted.

| Crate | Version | Crates | For | Notes |
|---|---|---|---|---|
| rustls | 0.23.49, `default-features = false`, `std`, `tls12`, `aws_lc_rs` (bn-3mmjy; until then `ring`) | engine, oob, lab, testbed, tls | bn-2t4, bn-3cn, bn-3as, bn-2fs, bn-2sl, bn-9tg | The same copy asupersync 0.6.2 uses. Every configuration takes its provider from `teapot_tls::provider` (aws-lc-rs, for X25519MLKEM768); a guard test checks it. asupersync's `tls` feature still turns `ring` on. Keep `fips` off: it needs cmake and Go. 0.24 is only a pre-release |
| rustls-pki-types | 1.14.1 (lock 1.16.0), `std` | engine, lab, testbed | certificate and key types | asupersync's own requirement |
| rustls-native-certs | 0.8.5 | engine | bn-3as (system roots) | already in the tree through asupersync |
| rcgen | 0.14.10, `default-features = false`, `crypto`, `pem`, `ring` | engine, lab, testbed | bn-2t4, bn-1gh, bn-9tg | Signs with ring, Ed25519 and P-256 both through it; a P-384 root signs leaves through teapot's aws-lc-rs provider (`ca/root_key.rs`, bn-1it7i). Spike 1 and 4 version |
| sha2 | 0.11.1 | engine | bn-1a5 (SPKI pin), bn-p77 (fingerprint) | already in the tree through asupersync; hallpass uses 0.11.1 too |
| httparse | 1.10.1 | core, testbed | bn-136, bn-9tg | spike version |
| memchr | 2.8.3 | core | bn-136, bn-3gj | already in the tree |
| flate2 | 1.1.11 | core, testbed | bn-3tf, bn-9tg (bomb) | miniz_oxide backend, pure Rust; already in the tree through asupersync |
| brotli | 9.1.3 | core | bn-3tf | pure Rust; already in the tree through asupersync |
| zstd | 0.14.4, `default-features = false` | core | bn-3tf | Builds zstd 1.5.7 from the C sources it ships (zstd-sys build script with `cc`); no system library, no pkg-config unless `ZSTD_SYS_USE_PKG_CONFIG` is set. Needs a C compiler, as ring and SQLite already do. zstd 0.14 also has a `rust-backend` feature; bn-3tf may prefer it, or `ruzstd`, for hostile input |
| idna | 1.1.0 | core | bn-2mk | UTS 46. Provisional: bn-2mk records the choice. Its ICU data crates are `Unicode-3.0`, already allowed |
| regex | 1.13.2 | core, store | bn-ely, bn-3nu, bn-148 | already in the tree through asupersync |
| base64 | 0.23.1 | core, store, engine | bn-3tf (sniffing), bn-148 (HAR), bn-1a5 (SPKI pin) | already in the tree |
| serde | 1.0.230, `derive` | core, store, api, engine, bin | everywhere | |
| serde_json | 1.0.154 | core, store, api, engine, bin | everywhere | |
| thiserror | 2.0.21 | core, store, api, engine, bin | error types | |
| time | 0.3.55, `serde`, `parsing`, `formatting`, `macros` | core, store, api, engine, lab, testbed | bn-2at timestamps, bn-2fs, bn-2t4, bn-3e1 | hallpass needs `time` as a direct dependency |
| toml | 1.2.1 | store | bn-2my, bn-lxs (`config.toml`) | hallpass uses 1.2.1 |
| schemars | 1.2.3 | core, api | bn-3je (schemas), bn-2at (flow types in results) | |
| rusqlite | 0.43.0, `default-features = false`, `bundled`, `backup`, `cache` | store | bn-2my and every store bone; `backup` for bn-287 | Bundled SQLite is built with `-DSQLITE_ENABLE_FTS5` (libsqlite3-sys 0.40 build script), so FTS5 needs no extra feature. Default features off to drop the wasm backend from the lock |
| blake3 | 1.8.7 | store | bn-2qj, bn-287 | |
| getrandom | 0.4.3 | store, engine | bn-2my (project ID), bn-2rt and bn-1kw (engine instance ID) | already in the tree |
| lru | 0.18.5 | engine | bn-2t4 (leaf cache) | 0.19.0 is current; 0.18.5 is already in the tree through ftui, so this adds no second copy |
| clap | 4.6.8, `derive` | bin | bn-1qi | |
| tracing | 0.1.44 | store, engine | bn-1du; store logs | |
| tracing-subscriber | 0.3.23, `default-features = false`, `std`, `fmt`, `json` | engine | bn-1du | no tokio |
| tempfile | 3.27.0 | dev: store, api, engine, bin | tests | |
| proptest | 1.12.0 | dev: core, store, engine | property tests | |
| insta | 1.49.0, `json` | dev: core, api, bin | bn-2nv, corpus snapshots | |
| libfuzzer-sys | 0.4.13 | fuzz crate only (own workspace) | bn-24k, bn-ely | not in the main workspace or its lock |

Not added:

- hallpass: no remote yet (bn-32n).
- A log file appender. `tracing-appender` 0.2.5 does not need tokio, but it rotates by time only, and bn-1du asks for a size-capped file. `engine/obs/log_file.rs` is for a small std-only size-capped writer. If bn-1du prefers a crate, it adds it to the engine `Cargo.toml` and reports it.
- `url`, `publicsuffix`, `scraper`: no M1 bone needs them (plan 5.3 lists them for later features).
- Anything that brings tokio, hyper, reqwest, ratatui or crossterm.

`cargo tree -i tokio --workspace` (and with `--target all`) prints nothing: tokio is in `Cargo.lock` only as an optional dependency of asupersync, as before.

## Unused dependencies

Cargo 1.100 has two cargo lints, `cargo::unused_dependencies` and `cargo::unused_workspace_dependencies`, both `warn` by default. They report every dependency added here until the bone that uses it lands (about 45 warnings now, across `cargo build`, `cargo clippy` and `cargo test`). They are cargo lints, not rustc lints, so `cargo clippy ... -- -D warnings` does not turn them into errors: `just check` exits 0 with them. They are accepted. No `use x as _;` lines were added for the new crates. A warning that disappears tells you a bone has started using its crate; one that stays at the end of M1 means a dependency to remove.

## Fuzzing

The fuzz crate is `crates/teapot-core/fuzz/`, the layout `cargo fuzz init` makes inside the crate whose code it fuzzes. It has its own `[workspace]` table and is also listed in the root `exclude`, so `cargo build --workspace`, `just check` and `cargo deny` never see it. Its `Cargo.lock` is not committed (it is in `fuzz/.gitignore`): it is a second lockfile that would go stale whenever teapot-core's dependencies change.

What works on stable 1.100.0, checked on this machine with cargo-fuzz 0.13.1:

- `cargo build --manifest-path crates/teapot-core/fuzz/Cargo.toml` builds the targets as ordinary binaries (libFuzzer is compiled by libfuzzer-sys's build script with `cc`). This is the cheapest check that the targets compile.
- `cargo fuzz build -s none` (run in `crates/teapot-core`) builds them with coverage instrumentation; `-Cpasses=sancov-module` and the `-Cllvm-args` it passes are stable flags.
- `cargo fuzz run -s none head -- -max_total_time=3` runs a target on stable (16 million runs of the empty target in 4 s).
- The default `cargo fuzz build` and `cargo fuzz run` use AddressSanitizer (`-Zsanitizer=address`) and fail on stable.

So "fuzz targets build in CI" (bn-24k) can mean `cargo fuzz build -s none`, and "run for a fixed short time" can mean `cargo fuzz run -s none <target> -- -max_total_time=N`, both on the pinned stable toolchain with no nightly anywhere. The cost is no ASan; all teapot code is `unsafe`-free, so ASan would mostly cover the C in zstd-sys and SQLite. CI also needs cargo-fuzz installed (`taiki-e/install-action` has it). bn-24k decides and edits `ci.yml`.

The four targets exist with empty bodies: `head`, `framing`, `chunked` (bn-24k) and `filter_parse` (bn-ely). Plan 14 also names fuzz targets for the body decoders; no M1 bone asks for one, so none was created.

## Licences and notices

`cargo deny check` (cargo-deny 0.20.2) passes: advisories, bans, licenses and sources ok. No licence was added to the allow-list: every new crate is under a licence already on it (MIT, Apache-2.0, BSD-2/3-Clause, ISC, Zlib, Unicode-3.0). Duplicate versions stay at `warn`; new ones from this change are `bit-vec` and `rand` (both through proptest, dev only) and `synstructure` (through idna's ICU crates and rcgen's x509 parser). `THIRD-PARTY-NOTICES` was regenerated; dev-dependencies are left out of it by `about.toml`.

## Merge order

Waves from the bones' own dependencies (a bone can start once every bone in earlier waves that it depends on has merged):

| Wave | Bones |
|---|---|
| 0 | bn-2at, bn-136, bn-3tf, bn-ely, bn-3je, bn-z4n, bn-9tg, bn-1xp, bn-32n |
| 1 | bn-1qi, bn-2fs, bn-2mk, bn-2my, bn-2u3, bn-3gj, bn-3nu, bn-4nt |
| 2 | bn-1kw, bn-24k, bn-2m6, bn-2qj, bn-2rt, bn-2t4 |
| 3 | bn-1du, bn-287, bn-2r0, bn-2sl, bn-2sw, bn-3ad, bn-3as, bn-ndu, bn-p77 |
| 4 | bn-23b, bn-25s, bn-32s, bn-3e1, bn-55p, bn-lxs |
| 5 | bn-148, bn-1gh, bn-2g9, bn-2js, bn-3cn, bn-3p1, bn-wzw |
| 6 | bn-1fe, bn-1jg, bn-1v0, bn-2sh, bn-30v, bn-3g8, bn-6vy, bn-qap, bn-ra2 |
| 7 | bn-1a5 |
| 8 | bn-2nv, bn-3mn |
| 9 | bn-bhi |

Bones in one wave own disjoint files and can run in parallel. The exceptions are the one-line shared points in rule 7 and the sequential pairs below.

File imports that the bone dependencies do not show (the lead may add these as bone dependencies, or the workers coordinate):

| Bone | Imports from | What | Suggestion |
|---|---|---|---|
| bn-136 | bn-2at | `flow/headers.rs`, `flow/anomaly.rs` (the codec builds the header list and records anomalies) | Both are wave 0. bn-2at lands these two files first as a small commit, or bn-136 depends on bn-2at |
| bn-3je | bn-2my | `events` table for `store/audit.rs` | bn-3je can define the middleware and record type first and write the store sink after bn-2my |
| bn-1kw, bn-3as | bn-2my | `store/config/mod.rs` (they own `config/proxy.rs`, `config/hosts.rs`) | Take settings as plain values; write the section parsers once bn-2my is in |
| bn-2t4 | bn-2my | `core/dirs.rs` | bn-2t4 adds its own data-directory function (rule 7) |
| bn-3e1 | bn-2g9 | `relay/local_reply.rs` for the relay-block 403 | bn-3e1 waits for bn-2g9 for that one case, or writes the 403 through the stage interface |
| bn-qap | bn-2m6 | `record.rs` to store WebSocket messages | Already ordered in practice (bn-qap is wave 6), but not a declared dependency |
| bn-1du | bn-2m6, bn-2r0, bn-ndu | queue depth, index backlog, disk use | Define the counter slots first; wire the numbers as those bones land |
| bn-2sw | bn-1kw, bn-1a5 | reactor check, browser discovery | bn-2sw is wave 3; bn-1a5 is wave 7. Do the browser check last or add the dependency |
| bn-9tg | bn-z4n | lab driver for the testbed's lab tests | Endpoints first, lab tests after bn-z4n |

Sequential edits of one file (the second bone depends on the first already): `codec/event.rs` and `codec/limits.rs` (bn-136 then bn-3gj); `store/config/proxy.rs` (bn-1kw, then bn-2g9, then bn-25s); `store/config/hosts.rs` (bn-3as then bn-2sh); `engine/upstream/dial.rs` (bn-1kw, implemented by bn-3as and bn-2sl).

## Build cost

Measured on the M0 machine (Threadripper 9970X, 64 threads), cold, each into an empty target directory, the tree before this change against the tree after it:

| Command | Before | After |
|---|---|---|
| `cargo build --workspace --locked` | 1:34.7, peak RSS 12.0 GB | 1:34.9, peak RSS 11.8 GB |
| `cargo test --workspace --locked --no-run` | 1:35.5, peak RSS 12.1 GB | 1:35.6, peak RSS 11.8 GB |

Peak RSS is the largest single process (`/usr/bin/time -v`), which is the asupersync rustc in both. The new dependencies build in parallel with asupersync and do not change the wall time or the peak. The test target directory grew from 2.5 GB to 3.0 GB. This says nothing yet about a 4-core hosted runner, where they would compete for cores (bn-1xp).
