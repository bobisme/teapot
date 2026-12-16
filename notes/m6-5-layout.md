# M6.5 layout (release 1.1)

bn-204y lays out release 1.1 (goal bn-2is). It names the next version,
the schema plan, the remote-attach contract, the supported platform, an
owner path and merge wave for each bone, and the shared hunks that need
an order. It also records where the plan and the bones disagree with the
code, and what the owner still has to decide.

In the paths below, `core/`, `store/`, `engine/`, `api/`, `tui/` and
`testbed/` mean the corresponding `crates/teapot-*/src/` directories.
`bin/` means `crates/teapot/src/`. `cli-tests/`, `lab-tests/` and
`sim-tests/` mean `crates/teapot/tests/cli/`,
`crates/teapot-engine/tests/lab/` and `crates/teapot-tui/tests/sim/`.
New lab modules register in `crates/teapot-engine/tests/lab_scripts.rs` or
`lab_transport.rs`, as in M6.

## Facts checked against the code

Checked on 2026-12-11 against main `cccf5f0f` and the installed binary.
Several bone descriptions predate them. The code wins.

- **Version.** The workspace version is `0.1.0`. The tag `v0.1.0` is on
  `949aff45` (2026-12-08). It is a published GitHub release, marked
  Latest, since 2026-12-09 (bn-2mxd). The owner rule for that tag was
  "below 1.0" (bn-2mxd, 2026-12-01).
- **Control protocol.** `PROTOCOL_VERSION` is `2`
  (`api/socket/protocol.rs`). `accept_hello` and `check_welcome`
  (`api/socket/handshake.rs`) require exact equality. There are no
  major or minor fields. `v0.1.0` also speaks 2.
- **Schema.** `store/schema.rs` has 12 migrations; `LATEST` is 12. Version
  12 is `v12_authz_identity_partial.sql` (bn-28z2, 2026-12-02), and it
  shipped in `v0.1.0`. The next migration is **v13**, not v12.
- **Installed binary.** `teapot version --json` on PATH reports 0.1.0,
  protocol 2, release profile, impersonate on and a commit. Since bn-20qx
  the install recipe embeds the commit; `commit=null` is history.
- **Command registry.** Declarations are `ALL` in `api/commands/mod.rs`.
  Handlers are `OFFLINE` and `ENGINE` in `engine/commands/mod.rs`. The
  policy lock classifies mutating commands in `engine/policy_lock.rs`.
  Guide topics are `TOPICS` in `api/commands/guide.rs`. Surfaces are
  `SURFACES` in `cli-tests/m6_surface.rs`, whose test reads the `ALL`
  text after the `// M6 (notes/m6-layout.md): register each command`
  line.
- **`params list`** (bn-9y70) returns `{"params": [ParamRow], "advice"}`
  with the fields `location`, `name`, `nodes`, `count`, `example`,
  `example_node`, `first_flow`, `samples`, `samples_shown`, `masked` and
  `sensitive`. Text columns are `location name nodes count example
  samples_shown`. Sensitive samples are masked unless `--values --yes`.
  It runs offline.
- **`runs show RUN`** (bn-u4h5) is the accounting snapshot of a caller
  grouping key given with `--run`. A run is not a stored object and has no
  close operation. Unknown names exit 1 with `unknown-run`.
- **`scan start --fail-on SEVERITY`** already exists as a severity gate.
- **`core::baseline`** already exists: the M5 response baseline that scans
  compare against.
- **The site-map follower folds every flow** that is not browser-own,
  malformed or passthrough, scan and fuzz flows included, into
  `sitemap_nodes` and `params` (`store/sitemap.rs`).
- **File arguments.** The CLI makes every `ArgHint::path` argument
  absolute against its own working directory (`bin/main.rs`,
  `absolute_paths`, bn-3mhv). `read_inputs` reads `-` and `@FILE` inputs
  on the caller's side for a few named commands.
- **No fake SSH harness exists.** bn-23n5 says to extend one.
- **Auto-impersonate is off by default** since bn-2s4b. bn-2fg4 (in
  progress) adds `upstream backend list|set|unset`.
- **Flow origins and job kinds** are free text in SQL (no `CHECK`). A new
  origin or job kind needs no migration.

## Version and release scope

- **Next tag: `v0.2.0`.** New features after `0.1.0` are a minor bump,
  and the owner kept tags below 1.0. "Release 1.1" stays the milestone
  label. bn-1844 changes the workspace version to `0.2.0` as its last
  source change before it builds the archive. The owner can still pick
  another tag (question 1).
- Three kinds of evidence stay apart:
  1. **Prior evidence.** The M6 local exit (`f3cef69a`) and the published
     `v0.1.0`. They qualify 0.1.0 only.
  2. **Local installed qualification of 0.2.0.** bn-1844 builds the
     archive, installs it into a clean prefix, runs the tour and records
     `notes/m6-5-exit.md`. The lead also runs `just install` on main.
  3. **Hosted release.** Pushing `v0.2.0` and publishing the GitHub
     release is a separate lead step after bn-1844, as bn-2mxd was for
     0.1.0. bn-1844 does not claim it (question 6).

## Schema

Version 12 is taken and shipped. Release 1.1 starts at **v13**.

- **Append only.** Each bone that needs schema adds its own version and
  file, and never edits a merged one. A dev project migrated to an
  intermediate version then still opens after the next merge. (Growing one
  shared v13 file, as M5 did with v8, would make such projects fail
  `schema::check`.)
- **Planned numbers**, in merge order:

  | Version | Bone | File | Tables |
  |---|---|---|---|
  | 13 | bn-3hnr | `store/sql/v13_api_docs.sql` | `api_documents`, `api_operations`, `api_parameters` |
  | 14 | bn-i3c1 | `store/sql/v14_run_baselines.sql` | `run_baselines`, `run_baseline_items` |
  | ~~15~~ 24 | bn-3mos | `store/sql/v24_body_text_full.sql` | body text index at FTS5 `detail=full` (15 to 23 went to the out-of-band work first) |
  | ~~16~~ | bn-1m2s | none | Discoveries are leads (`params.discovered`) and `store/param_discoveries.rs` reads them for the inventory: the lead tables hold the endpoint, point, evidence flows and detail, so no table or version is added. |

  If a bone merges out of this order, it takes the next free number before
  its merge and renames its file and test. Nobody renumbers a merged
  version. Each version comes with `store/tests/schema_vN.rs`: a populated
  v12 project migrates, a second run is a no-op, and a fresh schema
  equals the migrated one.
- **bn-3hnr** gives `api_documents` a source kind (`file`, `url`,
  `graphql`), the source text, a content digest and the import time, so
  bn-1r35 needs no version of its own.
- **bn-3mos** must keep the old body index usable until one atomic swap,
  fit the exact-object check in `schema::check`, count both indexes and the
  WAL under the disk guard, and say how far the rebuild has got while it
  runs. A rebuild from blobs needs Rust code under the engine lock, like
  the v4 noise backfill.
- No other 1.1 bone adds schema. A bone that finds it needs one asks the
  lead first.

### Compatibility policy

- 0.2.0 opens any teapot project from v1 to its `LATEST`. The first engine
  start migrates it under the engine lock, one transaction per version. A
  crash leaves the database at a whole version. Until that start, offline
  commands refuse with `NeedsMigration` and name `teapot proxy start`.
- Migration is forward only. 0.1.0 refuses a migrated project with
  `TooNew` ("upgrade teapot"). There is no downgrade. `projects backup`
  before the upgrade is the way back; bn-1844 documents this.
- A portable baseline file has its own format version (`teapot-baseline`,
  version 1). It does not follow the schema version. An unknown format
  version is refused with an actionable error (bn-i3c1).
- API descriptions are not migrated; they are imported again.
- New config keys are optional, kebab-case and have defaults. 0.1.0
  rejects unknown keys, so a config file edited by 0.2.0 may not load in
  0.1.0. That is part of "no downgrade".

## Control protocol and SSH attach

The rule: **both peers must speak exactly the same control protocol
integer.** Today that is 2. There is no major/minor scheme and no promise
about mixed builds beyond this rule.

- 0.2.0 keeps protocol 2. No 1.1 bone changes a frame. A bone that must
  change `ClientFrame`, `ServerFrame`, `Hello` or `Welcome` in a way an
  older peer would misread stops and asks the lead. The fix is protocol 3,
  and then 0.1.0 and 0.2.0 stop mixing. The release notes must say so.
- Builds may differ while the protocol matches. A command new in 0.2.0,
  sent to a 0.1.0 engine, fails with that engine's unknown-command error.
  The client names the engine build in that error (bn-1n7m).

### `engine pipe` (bn-3czy)

- `teapot engine pipe [--project DIR]` is a front-end command in `bin/`
  (`engine_pipe.rs`), not a registry command. `main` runs it before
  anything that may reach an engine. It finds the project's engine through
  the existing lock and socket discovery.
- It never starts an engine and never creates or migrates a project. With
  no engine it writes one error on stderr (`engine-not-running`) and exits
  2 before it reads stdin.
- It copies stdin to the socket and the socket to stdout, byte for byte.
  Diagnostics go to stderr only; `--json` writes them as the error
  envelope.
- It checks identity in the stream. The client's first frame must be its
  `hello` (else exit 1, `malformed-frame`). The hello goes to the engine
  unchanged (`RelayedHello`, `find_engine_relayed`), and discovery checks
  the welcome with `check_welcome(welcome, project, Some(instance))`, the
  instance from the lock file. On a mismatch the pipe writes one error on
  stderr (`wrong-project`, `wrong-engine` or `protocol-mismatch`), nothing
  on stdout, and exits 2. Otherwise it forwards the welcome and anything
  after it byte for byte. Stdin past the hello is not read before the
  welcome is checked. Frame size limits are the existing ones.
- The socket directory and socket checks are the existing ones: an unsafe
  directory is `socket-unsafe`, exit 2.
- Two directions, one 64 KiB buffer each, blocking writes: a slow reader
  slows the engine (which drops stream items with a `gap` frame), and
  nothing queues without bound.
- Ends. End of stdin shuts down the socket's write side; the engine then
  closes (it cancels the running request) and the pipe exits 0. The engine
  closing ends the pipe, exit 0. A reader that goes away (`EPIPE`) ends it,
  exit 0. A socket error is `connection-lost`, a stdin or stdout error
  `pipe-io`, exit 2. Stdin closed before any byte is exit 0.
- Nothing new listens on any port. The pipe starts no process.
- So for bn-1n7m: the client tells the pipe's failures apart by exit code
  and the stderr reason, not by a frame. A pipe that exits 0 before a
  welcome means the engine went away.
### `--remote` (bn-1n7m)

- `teapot --remote DEST [--project DIR] <command>`, and `teapot --remote
  DEST` for the TUI. With `--remote`, `--project` names the remote
  project directory.
- teapot runs `ssh -T -- DEST teapot engine pipe --project '<DIR>'`. DEST
  must not start with `-` and must hold no whitespace or control
  character. DIR is single-quoted for the remote shell. teapot never turns
  off host key checking and never handles an SSH password. SSH owns the
  terminal for prompts before the handshake.
- bn-1j78: a TUI attach logs in once. Its first connection starts an
  OpenSSH master (`-o ControlMaster=yes -o ControlPath=SOCKET -o
  ControlPersist=30`); every later one adds `-o ControlMaster=no -o
  ControlPath=SOCKET -o ControlPersist=no -o ProxyCommand=false`, so it
  goes through the master or fails, and never prompts or logs in. SOCKET is
  `<runtime>/ssh-<8 hex>/m`, in a new 0700 directory checked before every
  connection. `ssh -O exit` and the directory's removal end the attach.
  The runtime is `$XDG_RUNTIME_DIR/teapot`, with no fallback, and every
  directory above it, from `/`, passes OpenSSH's safe-path rule (real,
  owned by root or the user, not group- or other-writable unless sticky
  with the next component the user's). The master trusts processes that
  run as the user, as the rest of teapot does.
- The client checks the protocol integer exactly. The project and
  instance were checked by the pipe against the remote lock, the only
  place the instance is known. The SSH host was checked by SSH. The client
  shows DEST, project ID, engine instance and engine build in `proxy
  status` and in the TUI header.
- Fail closed. With `--remote` the CLI never opens a local store, never
  starts a local engine and never runs an offline handler locally. Every
  command goes to the remote engine. `proxy start` and `demo` are refused
  with the `ssh DEST teapot proxy start --detach` line as the fix.
- Messages:
  - A remote teapot without `engine pipe` (0.1.0, or not on the remote
    PATH): `remote-pipe-missing`, naming both causes.
  - Protocol mismatch: both builds and protocols, and "install matching
    versions". Not "restart the engine", which only fits a local engine.
  - No remote engine, SSH failure and identity mismatch each have their
    own reason.
- File arguments. Under `--remote`, an `ArgHint::path` argument names a
  file on the remote host. The CLI does not make it absolute and refuses
  a relative path (`remote-relative-path`). Inputs that `read_inputs`
  reads (`-`, `@FILE`) are read locally and travel in the request frame,
  up to the 1 MiB client frame limit.
- Disconnect. Quitting the client ends ssh; the pipe sees end of input and
  closes its socket. The engine ends that connection's commands as for a
  local client and keeps running.
- Tests. bn-1n7m builds the fake ssh harness under `cli-tests/`: a script
  that checks argv and runs the local `teapot engine pipe`. bn-23n5
  reuses it. The bone also needs one real local SSH fixture for `proxy
  status` and one TUI event.

## Platform

- **Linux x86_64 with glibc** (`x86_64-unknown-linux-gnu`) is the one
  qualified platform for 0.2.0, for the CLI, the TUI and the remote side
  of `--remote`.
- New dependencies (YAML reader, QR encoder, word list) must build and
  pass `cargo deny` there.
- "Every supported platform" in bn-23n5 means this one. What ran where,
  and the limits, are in `notes/m6-5-qualification.md`. Adding macOS,
  Linux arm64, musl or Windows needs its own bone with a native `just
  check`, `teapot doctor`, capture through `teapot run`, a browser smoke
  and a CI job, as `docs/limits.md` says.
- The phone in bn-2id7 is a client, not a platform. Its per-OS setup text
  is documentation.

## Existing command contracts

1.1 adds arguments and fields. It changes the meaning of none.

- **`params list`** keeps its arguments, text columns, masking, offline
  run and the meaning of `nodes` and `count` (observed flows). bn-1m2s may
  add optional JSON fields (for example `discovered` and a link to the
  evidence). Discovered names that no flow carried appear only as marked
  rows, never as observed counts.
- **`runs show RUN`** and `--run` keep their bn-u4h5 meaning. CI
  baselines use a separate noun (below).
- **`scan start --fail-on SEVERITY`** keeps its values and exits. `new`
  becomes one more value, valid only with `--baseline NAME` (bn-3ba1).
- **`crawl start`** gains `--from-api` (bn-35go). Other flags keep their
  meaning.
- **`decode --as jwt`** stays as it is. `token decode` is new.
- **`upstream backend list|set|unset`** (bn-2fg4) keeps persistent
  per-host config. Runtime overrides get their own commands (bn-2zg9).
- **`proxy status`** gains fields (setup listener, engine log path, remote
  identity). Existing fields stay.

## Layout decisions

- **Baselines noun.** CI baselines are `teapot baselines
  save|list|show|export|import|diff` and `scan start --wait --baseline NAME
  --fail-on new`. The plan's `runs save|list|diff` would put two kinds of
  object under `runs` (question 2). In code the names are `run_baseline`
  and `run_baselines`, never bare `baseline`, which is `core::baseline`.
- **`params discover FLOW`** takes a flow ID in 1.1. The plan's URL form
  waits.
- **Discovery probes are not observations.** bn-2bvs adds the origin
  `params-discover` to `Origin` and `Origin::ACTIVE`. The site-map
  follower does not fold flows of that origin at all, so candidate names
  never reach `params` as seen (and, as the shape key holds the query's
  names, no batch makes a node of its own). bn-1hvi adds `token-attack` the
  same way.
- **`api infer` and `api diff`** describe the application. They read flows
  whose origin is not in `Origin::ACTIVE`, so probe payloads never become
  schema or samples.
- **Imported operations** live in the `api_*` tables. `sitemap show`
  joins them as `unseen` at read time. The follower and its "a rebuild
  gives identical rows" rule stay untouched.
- **Token input.** bn-1645 defines one input type for every `token`
  command: text, `-`, or `--from FLOW` with `--occurrence N` when a flow
  holds more than one token. Later token bones reuse it.
- **`token --apply FLOW`** (bn-2r2w) sends exactly the previewed request.
  CSRF history refresh (bn-1vrq, bn-3nsj) is off for it, and the preview
  says so.
- **Recovery from a runtime impersonate override (bn-2zg9)** is
  engine-lifetime state, not one request. `teapot upstream override list`
  shows each exact-host override with its cause. `teapot upstream override
  clear HOST` clears it for all ports of that host and turns auto-switch
  off for that host for the rest of the engine's life, so the switch cannot
  oscillate. The refusal names the active backend and this command. If the
  host is set to impersonate in config, `clear` refuses and points to
  `upstream backend unset`. Each clear is audited.
- **Phone setup.** bn-1wcr adds `teapot proxy setup` (start on an
  explicit `--address`, stop, state in `proxy status`) and the setup
  listener. bn-2id7 adds `teapot proxy qr`, which reads the URL from the
  running setup listener and refuses with `proxy setup` as the fix when
  none runs. Both refuse under enforcement.
- **QR rendering** is front-end output in `bin/`. The engine only reports
  the URL.

## Slots added by this bone

bn-204y added comment-only `M6.5 (notes/m6-5-layout.md)` groups, with
one `// bn-xxxx:` line per owner, in:

- `ALL` in `api/commands/mod.rs`;
- `OFFLINE` and `ENGINE` in `engine/commands/mod.rs`;
- `NOT_LOCKED` and `LOCKED` in `engine/policy_lock.rs`;
- `TOPICS` in `api/commands/guide.rs`;
- `SURFACES` in `cli-tests/m6_surface.rs`.

Without them about ten wave-1 and wave-2 bones would all append to the
same array tails. A `git merge-file` of two copies, each inserting under a
different adjacent slot of `ALL`, exited 0 with both lines in slot order
(copies under the workspace's ignored `target/m6-5-slotcheck/`). Each
group sits before the M6 group, so the M6 surface test, which reads `ALL`
after the M6 line, does not see M6.5 commands. bn-23n5 adds the matching
M6.5 check. No module stubs were added.

## Rules for workers

1. Edit the files in your row's **Owns** column and its **Edit points**.
   Ask the lead before you change another bone's file or a shared hunk not
   named here.
2. Insert directly under your `// bn-xxxx:` line in an M6.5 group. Leave
   the slot comments. Give each test its own module.
3. One command group per file, as the table names. Do not add a command
   to another bone's file.
4. Schema is append-only (above). Never edit a merged migration.
5. Every originated request goes through the existing gate: scope, pass,
   the allocator, `JobRef::admit` in a job, stop and audit. Refused sends
   cost nothing. Never send to a target taken from a response, an imported
   document's remote reference or a token header.
6. Redact at the writer. Tokens, keys, cracked secrets, imported examples
   and remote paths never appear in logs, audit arguments, reports,
   baselines or exports unless an existing explicit opt-in says so.
7. Keep the existing command contracts above. Additions are optional.
8. Regenerate help, schema, guide and command-list snapshots with the
   generator. In a conflict on a `.snap` file, `Cargo.lock` or
   `THIRD-PARTY-NOTICES`, take one side and regenerate.
9. A new dependency records its reason and licence, passes `cargo deny`,
   regenerates the notices and builds on Linux x86_64 glibc.
10. Tests use loopback fixtures, the lab clock and commit barriers. No
    assertion depends on wall-clock speed.
11. A bone that touches upstream, relay, replay, challenge, clearance or
    `teapot-impersonate` code also runs `just check-impersonate`.
12. Do not change a control frame. If you must, stop and ask (protocol 3).

## Bones and files

Waves are merge order. A bone starts when its dependencies are on main.
Goals bn-2is, bn-373d, bn-3ub3, bn-e9dl, bn-3dik, bn-2epd, bn-1nt9 and
bn-15m8 own no files.

### API coverage (bn-3ub3)

| Bone | Wave | Owns | Edit points | Depends on |
|---|---|---|---|---|
| bn-3hnr | 1 | `core/api_doc/` (OpenAPI 3, Swagger 2, Postman, GraphQL JSON readers), `store/api_docs.rs`, v13 file and `schema_v13.rs`, `{api,engine}/commands/api_import.rs`, `cli-tests/m6_5_api_import.rs` | Slots; `MIGRATIONS` tail; YAML row in root `Cargo.toml` and licence files; `sitemap show` read path | bn-204y |
| bn-2u1k | 1 | `core/api_infer/`, `{api,engine}/commands/api_infer.rs`, `cli-tests/m6_5_api_infer.rs` | Slots | bn-204y |
| bn-3907 | 2 | `{api,engine}/commands/api_diff.rs`, `cli-tests/m6_5_api_diff.rs`, `api` topic | Slots; API lead kinds in `core/leads.rs` | bn-2u1k, bn-3hnr |
| bn-1r35 | 2 | URL fetch in `engine/api_fetch.rs`, `lab-tests/m6_5_api_url.rs` with its own fixtures | URL form in `api_import.rs` after bn-3hnr; `api` topic step if bn-3907 is in | bn-3hnr |
| bn-35go | 2 | `engine/crawl/from_api.rs`, `lab-tests/m6_5_api_crawl.rs` | `--from-api` in `api/commands/crawl.rs`; `crawl` topic step | bn-3hnr, bn-cr34 |

### Hidden inputs (bn-e9dl)

| Bone | Wave | Owns | Edit points | Depends on |
|---|---|---|---|---|
| bn-39uj | 1 | `core/param_candidates.rs`, the bundled word list and its licence file under `crates/teapot-core/` | `version --json` field for the word list; notices | bn-204y |
| bn-2bvs | 2 | `engine/params_discover/`, `{api,engine}/commands/params_discover.rs`, `lab-tests/m6_5_params_discover.rs`, `cli-tests/m6_5_params_discover.rs` | Slots; `Origin` and `ACTIVE` in `core/flow/state.rs`; follower skip in `store/sitemap.rs` | bn-39uj, bn-cr34 |
| bn-1m2s | 3 | `store/param_discoveries.rs`, `engine/commands/params_discover_leads.rs`, `cli-tests/m6_5_params_discovered.rs`, `discover` topic | Optional `ParamRow` fields in `api/commands/params.rs` and its handler; lead kind in `core/leads.rs`; `MIGRATIONS` tail | bn-2bvs |

### Tokens (bn-3dik)

| Bone | Wave | Owns | Edit points | Depends on |
|---|---|---|---|---|
| bn-1645 | 1 | `core/token/{mod,select}.rs` (declares empty `sign`, `crack`, `attack` for later bones), `{api,engine}/commands/token.rs`, `cli-tests/m6_5_token.rs`, `tokens` topic with one step slot per later token bone | Slots; `read_inputs` in `bin/main.rs` | bn-204y |
| bn-2znx | 2 | `core/token/sign.rs`, `{api,engine}/commands/token_edit.rs`, `cli-tests/m6_5_token_edit.rs` | Slots; `ring` row in root and `teapot-core` manifests; `read_inputs` after bn-1645 | bn-1645 |
| bn-1r3d | 3 | `core/token/crack.rs`, `{api,engine}/commands/token_crack.rs`, `cli-tests/m6_5_token_crack.rs` | Slots; reuses bn-2znx's HMAC verify | bn-1645, bn-2znx (new) |
| bn-1hvi | 3 | `core/token/attack.rs`, `engine/token_attack.rs`, `{api,engine}/commands/token_attack.rs`, `lab-tests/m6_5_token_attack.rs` | Slots; `token-attack` origin after bn-2bvs | bn-1645, bn-2znx, bn-cr34 |
| bn-2r2w | 3 | `engine/token_apply.rs`, `lab-tests/m6_5_token_apply.rs` | `--apply` on `token_edit.rs` types after bn-2znx | bn-2znx, bn-cr34, bn-3nsj (new) |

### CI baselines (bn-2epd)

| Bone | Wave | Owns | Edit points | Depends on |
|---|---|---|---|---|
| bn-i3c1 | 1 | `core/run_baseline/` (portable file format), `store/run_baselines.rs`, v14 file and `schema_v14.rs`, `{api,engine}/commands/baselines.rs`, `cli-tests/m6_5_baselines.rs` | Slots; `MIGRATIONS` tail after bn-3hnr | bn-204y |
| bn-3rkk | 2 | `core/run_baseline/diff.rs`, `{api,engine}/commands/baselines_diff.rs`, `cli-tests/m6_5_baselines_diff.rs` | Slots | bn-i3c1, bn-dmw5 (new) |
| bn-3ba1 | 3 | `cli-tests/m6_5_ci_exit.rs`, `baselines` topic | `--baseline` and `--fail-on new` in `api/commands/scan.rs` and the scan wait path, after bn-dmw5 | bn-3rkk |

### SSH attach (bn-1nt9)

| Bone | Wave | Owns | Edit points | Depends on |
|---|---|---|---|---|
| bn-3czy | 1 | `bin/engine_pipe.rs`, `cli-tests/m6_5_engine_pipe.rs` | Front-end dispatch in `bin/cli.rs` and `bin/main.rs` | bn-204y |
| bn-1n7m | 2 | `bin/remote.rs`, the fake ssh harness, `cli-tests/m6_5_remote.rs`, `remote` topic | `--remote` in `bin/globals.rs` and `GLOBALS` in `api/registry/argv.rs`; stream type in `api/socket/client.rs`; `bin/route.rs`; `absolute_paths`; `bin/tui.rs` and `tui/app/attach.rs`; TUI header | bn-3czy |

### Phone setup (bn-15m8)

| Bone | Wave | Owns | Edit points | Depends on |
|---|---|---|---|---|
| bn-1wcr | 1 | `engine/setup_listener.rs`, `{api,engine}/commands/proxy_setup.rs`, `lab-tests/m6_5_setup.rs`, `cli-tests/m6_5_proxy_setup.rs` | `engine/setup_page.rs` direct path; `ProxyStatus` field; `engine/engine.rs` start-up and shutdown | bn-204y |
| bn-2id7 | 2 | `bin/qr.rs`, `{api,engine}/commands/proxy_qr.rs`, `cli-tests/m6_5_proxy_qr.rs`, `phone` topic | Slots; QR crate row and notices | bn-1wcr |

### Release qualification (bn-373d)

| Bone | Wave | Owns | Edit points | Depends on |
|---|---|---|---|---|
| bn-204y | 0 | This note and the slot comments | The slot groups above | done prerequisites |
| bn-cr34 | 1 | `testbed/endpoints/app/{api_docs,hidden_params,jwt}.rs` and their fixture files | App router and module lists, after the existing groups | bn-204y |
| bn-3mos | 2 | v24 file and `schema_v24.rs` (planned as v15), body index rebuild, results added to `notes/m6-5-fts-design.md` | `store/index.rs` and `store/index/`; body phrase path in `store/filter_sql.rs`; start-up rebuild hook; `MIGRATIONS` tail after bn-i3c1 | bn-1u2z, bn-204y |
| bn-2zg9 | 2 | `{api,engine}/commands/upstream_override.rs`, `lab-tests/m6_5_override.rs` | Override state in `engine/challenge/mod.rs` and `engine/upstream/mod.rs`; refusal text in `engine/upstream/impersonate.rs`; TUI notice action; `bot-protection` topic step | bn-204y, bn-2s4b, bn-2fg4 (new), bn-3nsj (new) |
| bn-23n5 | 4 | `cli-tests/m6_5_release.rs` (containment, canary sweep, control ports, help-alone trial; planned as `lab-tests/m6_5_containment.rs`, `cli-tests/leakage_m6_5.rs`, `cli-tests/m6_5_help.rs`), the M6.5 surface check in `cli-tests/m6_surface.rs`, `notes/m6-5-qualification.md` | Reuses the fake ssh harness and setup lab | Every feature leaf (tracker list) |
| bn-1844 | Exit | `notes/m6-5-exit.md`, `cli-tests/m6_5_exit.rs`, workspace version `0.2.0` | README, `docs/limits.md`, install text, plan section 11 | bn-1u2z, bn-23n5, bn-3mos |

### Other open m6-5 bones

These are children of bn-2is outside the plan's six features. They do
not block bn-1844 unless the owner says so (question 7).

| Bone | Wave | Owns | Edit points | Depends on |
|---|---|---|---|---|
| bn-2fg4 | in progress | `{api,engine}/commands/upstream.rs`, `store/config/upstream.rs` | M6 tail of the registry lists | — |
| bn-dmw5 | 1 | Failed-solve memory in `engine/clearance/jobs.rs`, its lab test | Scan summary field in `api/commands/scan.rs` before bn-3ba1 | — |
| bn-3nsj | 1 | `engine/sessions/history_refresh.rs` and its call sites | Replay, `requests send` and macro replay entry points; CSRF fixture field in the testbed | — |
| bn-mnt4 | 2 | Engine log writer and its rotation, `docs/troubleshooting.md` | Detached launch; `ProxyStatus` field after bn-1wcr | bn-1wcr (new) |
| bn-3bhm | 2 | Second-order check design (plan 9.2) and `testbed/endpoints/app/stored.rs` | App router after bn-cr34; `engine/checks/` | bn-cr34 (new) |
| bn-3v5y | 3 | `crates/teapot-impersonate/`, plan 9.4, `docs/bot-protection.md` | `engine/upstream/impersonate.rs` after bn-2zg9 | bn-2s4b, bn-2zg9 (new) |

## Sequential edits of one file

Slot groups let bones edit in parallel. These hunks need an order.

| File or hunk | Order |
|---|---|
| `store/schema.rs` `MIGRATIONS` tail | bn-3hnr (1) → bn-i3c1 (1) → bn-3mos (2) → bn-1m2s (3) |
| `Origin` and `ACTIVE` in `core/flow/state.rs` | bn-2bvs (2) → bn-1hvi (3) |
| Follower in `store/sitemap.rs` | bn-2bvs (2) → bn-1m2s (3) |
| Lead kinds in `core/leads.rs` | bn-3907 (2) → bn-1m2s (3) |
| `api/commands/scan.rs` report and wait path | bn-dmw5 (1) → bn-3ba1 (3) |
| `ProxyStatus`, `engine/commands/proxy.rs` status, `engine/engine.rs` lifecycle | bn-1wcr (1) → bn-mnt4 (2) |
| `read_inputs` in `bin/main.rs` | bn-1645 (1) → bn-2znx (2) |
| Front-end dispatch, `api/socket/client.rs`, TUI launch and attach | bn-3czy (1) → bn-1n7m (2) |
| Replay, `requests send` and macro replay entry points | bn-3nsj (1) → bn-2zg9 (2) → bn-2r2w (3) |
| `engine/upstream/`, `engine/challenge/mod.rs`, `store/config/upstream.rs` | bn-2fg4 → bn-2zg9 (2) → bn-3v5y (3) |
| `core/token/` and token command files | bn-1645 (1) → bn-2znx (2) → bn-1r3d, bn-1hvi, bn-2r2w (3) |
| `api_import.rs` | bn-3hnr (1) → bn-1r35 (2) |
| Testbed app router and module list | bn-cr34 (1) → bn-3bhm (2) |
| Root `Cargo.toml` rows, `Cargo.lock`, `deny.toml`, `about.toml`, `THIRD-PARTY-NOTICES` | bn-3hnr, bn-39uj (1) → bn-2znx, bn-2id7 (2); regenerate on conflict |
| `api` guide topic | bn-3907 (2) → bn-1r35 step |
| `tokens` guide topic | bn-1645 (1) → later token bones under its step slots |
| README, `docs/limits.md`, plan section 11 | each bone its own rows → bn-1844 last |

## Merge waves

| Wave | Bones in merge order |
|---|---|
| 0 | bn-204y; bn-2fg4 whenever ready, before bn-2zg9 |
| 1 | bn-3hnr, bn-i3c1, bn-cr34, bn-2u1k, bn-1645, bn-39uj, bn-3czy, bn-1wcr, bn-dmw5, bn-3nsj |
| 2 | bn-3907, bn-1r35, bn-35go, bn-2znx, bn-2bvs, bn-3rkk, bn-1n7m, bn-2id7, bn-2zg9, bn-3mos, bn-mnt4, bn-3bhm |
| 3 | bn-1m2s, bn-1r3d, bn-1hvi, bn-2r2w, bn-3ba1, bn-3v5y |
| 4 | bn-23n5 |
| Exit | bn-1844, then the hosted `v0.2.0` publication |

A bone that is late leaves its place empty. Later bones whose
dependencies are on main go ahead.

## Recommended tracker edges

The layout depends on these. bn-204y does not change the tracker.

- `bn dep add bn-2fg4 --blocks bn-2zg9`: the override commands sit beside
  the `upstream` noun and its config.
- `bn dep add bn-2zg9 --blocks bn-3v5y`: same impersonate refusal path;
  recovery first, then the wider backend.
- `bn dep add bn-2znx --blocks bn-1r3d`: crack reuses the HMAC verify.
- `bn dep add bn-3nsj --blocks bn-2zg9` and `bn dep add bn-3nsj --blocks
  bn-2r2w`: same replay entry points; `--apply` must see the final
  refresh behaviour to turn it off.
- `bn dep add bn-dmw5 --blocks bn-3rkk`: "challenged, not cleared" is an
  unevaluated outcome the diff must use.
- `bn dep add bn-1wcr --blocks bn-mnt4`: same `ProxyStatus` and engine
  lifecycle hunks.
- `bn dep add bn-cr34 --blocks bn-3bhm`: same testbed router.

## Plan contradictions

1. bn-2is, bn-2oo and bn-204y say the store is v11 and the next migration
   v12. Main and `v0.1.0` are at v12 (bn-28z2). Release 1.1 starts at
   v13. bn-3mos's title ("v12 migration") is wrong; it planned v15 and
   landed as v24, after the out-of-band versions 15 to 23.
2. They say no final hosted release exists. `v0.1.0` was published on
   2026-12-09 (bn-2mxd).
3. They say the installed binary reports `commit=null` by recipe. bn-20qx
   fixed that.
4. The 2026-11-23 bn-2is comment proposes SSH peers with the same major
   and the current or previous minor. The protocol is one exact integer.
   The exact rule above replaces it.
5. Plan 7.1 and 9.15 put baselines under `runs save|list|diff`. `runs
   show RUN` already means a caller grouping (bn-u4h5). This layout uses
   `baselines`.
6. Plan 9.15 `--fail-on new` meets the existing `--fail-on SEVERITY`.
   `new` becomes an extra value that needs `--baseline`.
7. Plan 7.1 has `params discover <id|url>`; bn-2bvs has a flow only. 1.1
   ships the flow form.
8. Plan 10.4 runs `ssh user@jumpbox teapot engine pipe` with no project.
   1.1 passes `--project`.
9. Plan 9.11 marks imported operations "not yet seen" in the site map. The
   site map is built from flows by a follower that must rebuild to
   identical rows. Imported operations stay in their own tables and are
   joined at read time.
10. Plan 9.13 adds discoveries to the inventory as `discovered`, but the
    follower would fold every probe's candidate names into `params` as
    seen. Discovery probes are excluded from that fold.
11. bn-2r2w changes only the selected token's bytes; history refresh on
    replay (bn-1vrq) can change CSRF fields too. `--apply` turns refresh
    off.
12. bn-23n5 extends "the existing fake SSH harness". None exists; bn-1n7m
    builds it.
13. bn-2zg9 describes auto-impersonate as on by default. It is off since
    bn-2s4b; the override still happens when an operator turns it on.
    bn-3v5y would remove the body refusal itself; bn-2zg9 lands first.

## Owner questions

Each has a layout default that holds until the owner answers.

1. **Tag.** `v0.2.0`? (Default: yes.)
2. **Baselines noun.** `baselines` instead of the plan's `runs`?
   (Default: `baselines`.)
3. **Token attack oracle.** Require an explicit acceptance oracle unless
   the operator selects a valid-reference response class? (Default: yes.)
4. **CI coverage.** Any planned insertion point not evaluated makes the
   run `incomplete`, unless the operator gives an explicit allowed
   threshold? (Default: yes.)
5. **Word list.** bn-39uj proposes the bundled parameter word list and its
   licence; the owner approves it. The YAML and QR crates need no owner
   call if their licences are on the `deny.toml` allow list.
6. **Hosted release.** Is publishing `v0.2.0` part of bn-1844 or a
   separate bone? (Default: separate lead step after bn-1844.)
7. **Extra m6-5 bones.** Do bn-3v5y, bn-3bhm, bn-dmw5, bn-mnt4, bn-3nsj
   and bn-2fg4 gate the tag? (Default: no; they ship if merged first.)
8. **Remote program.** Is a fixed `teapot` on the remote PATH enough?
   (Default: yes; an override flag comes later if asked.)
9. **Setup under the policy lock.** May `proxy setup` open a LAN listener
   while the policy is locked? (Default: yes, since it changes no pass or
   scope; always refused under enforcement. bn-1wcr records the choice.)
