# Out-of-band interaction server: layout

Plan section 9.12, brought forward from M7 on 2026-12-15 because Scourge
needs a collector for its `web.ssrf-callback.v1` oracle
(`scourge/docs/adr/out-of-band-observer.md`, section 6). This note fixes the
shape so the bones can be built in order. Lead decisions are marked
**Decision**.

## Bones

| Bone | Scope | After |
| --- | --- | --- |
| bn-gwy8 | `teapot-oob` crate and `teapot oob serve`: the HTTP interaction listener, the store, clients and labels, the API listener, health | |
| bn-a4rr | Engine binding: `[oob]` config, `teapot oob status`, `mint`, `poll`, `export` through the engine socket, project-isolated interactions | bn-gwy8 |
| bn-bze7 | DNS listener, label host names under `--domain`, an HTTPS interaction listener with a supplied certificate, the delegation check | bn-gwy8 |
| bn-283t | Blind check variants (SSRF, XXE, command and template injection) | bn-a4rr |

Scourge's binding bone (scourge M3.4f, bn-3pt6) can start once bn-a4rr is
merged. It needs HTTP only.

## 1. The process

**Decision.** `teapot oob serve` is its own process. It has no engine, no
project and no proxy. It runs on a host the operator controls, outside any
worker's network namespace, and it is never run under playpen (plan 9.5:
the interaction server receives connections and is not a destination).

- `--data DIR` holds its state (default: the state directory's `oob/`).
  The directory is created mode 0700, and its files are 0600.
- `--http ADDR:PORT` is the interaction listener. It is required, and there
  is no default address. A wildcard is accepted only when written out
  (`0.0.0.0:80`, `[::]:80`), because a public collector usually needs one.
  The same canonical address classifier that bn-1wcr added is used to name
  the address class (loopback, private or public) in `status`.
- `--api ADDR:PORT` is the API listener, a separate socket. It serves TLS
  only (section 4).
- `teapot oob client add NAME`, `client list` and `client remove NAME`
  manage clients offline, against `--data`. `add` prints the client secret
  once. Only its hash is stored.
- One `serve` per data directory. It holds an exclusive lock on the
  directory, and a second `serve` refuses.

## 2. Labels

**Decision.** The server mints labels (Scourge accepts either way). Minting
on the server binds each label to the client that asked for it, and that
binding is what isolates projects.

- A label is 128 random bits, written as 26 lowercase base32 characters
  (RFC 4648 alphabet, no padding). It is safe in a URL path segment and in
  a DNS label, and it is matched case-insensitively.
- `mint` takes an optional `purpose` (at most 128 bytes, stored and shown
  as data) and returns the label and its callback URLs:
  `http://<public-http-address>/<label>/`, and from bn-bze7
  `http://<label>.<domain>/` and the DNS name `<label>.<domain>`. The public
  address is `--public-http URL`, because a listener behind NAT cannot know
  it. Without it, the bound address is used and `status` warns.
- A label is never reused and never transferred to another client.

## 3. Interactions

The interaction listener accepts any request.

- **Matching.** The label is the first path segment (bn-gwy8). From bn-bze7
  it can also be the leftmost Host label under `--domain`, or the DNS
  query name. A request carrying no known label is counted per source
  address, and the server keeps only its first 4 KiB, for the operator.
  Clients never see it.
- **Response.** A fixed body: `200`, `text/plain`, `ok`. The response never
  reflects any part of the request, so it can be neither a reflection nor
  an open redirect.
- **Record.** Each interaction is one row:
  - an `id` (ULID) and the `label`;
  - `received_at` in UTC with microseconds;
  - the source address and port, and the local address and port;
  - the `protocol` (`http` for now);
  - the method, the request target and the `Host`;
  - the head as received (at most 32 KiB) and the body (at most 64 KiB),
    each with a truncated flag;
  - `raw`: the exact bytes read for this request (head plus the bounded
    body), with their SHA-256.
- **Bounds.**
  - Per-connection read and idle timeouts.
  - At most 256 connections at once.
  - At most 1000 interactions per label (later ones are counted, not
    stored).
  - A store byte cap, set with `--max-store`, default 1 GiB. When it is
    reached, new interactions are counted and refused, never evicted, so
    evidence is not lost silently.
  - Every limit that is reached shows in `status`.

## 4. The API

**Decision.** The API is HTTPS with a self-signed certificate the server
makes at first start. Clients pin it by SHA-256 fingerprint. `serve` prints
the fingerprint and `client add` prints it again. There is no public CA and
no trust-on-first-use: the operator copies the fingerprint into the
project's config.

- **Authentication.** Every request carries `Authorization: Bearer <client
  secret>`. The server compares the hash in constant time. A wrong or
  removed secret gets `401`, and nothing tells the caller whether a label
  exists.
- **Endpoints** (JSON, versioned under `/v1`):
  - `POST /v1/labels {purpose?}` returns the label and its URLs;
  - `GET /v1/interactions?label=L&since=T&until=T&after=ID&limit=N` returns
    the caller's interactions only, oldest first, paged by `after`;
  - `GET /v1/interactions/ID/raw` returns the raw bytes exactly as stored;
  - `GET /v1/health` returns the bound listeners, their address classes, the
    store use, the limits reached, and the server's clock.
- **Isolation.** A client reads only the interactions of labels it minted.
  One client is used per project. Scourge's verifier project and a
  worker's exploration project use different clients, which keeps isolated
  custody intact (Scourge ADR, section 5).
- The wire types live in `teapot-oob` (`wire` module), so the engine
  binding and the server share one definition.

## 5. The engine binding (bn-a4rr)

- `[oob]` in the project config holds `server = "https://host:port"`,
  `pin = "sha256:…"`, and the client secret through the project's existing
  secret mechanism. The secret is registered with the masker
  (redact::literal) before use, and it never appears in logs, audit rows or
  exports.
- `teapot oob status` checks, in this order: the address resolves, the TLS
  pin matches, the credential is accepted, the listener is bound. It names
  the first check that fails.
- `teapot oob mint [--purpose TEXT] [--for job|flow|point]` records the
  label in the project with what it is for.
- `teapot oob poll [--label L] [--since T] [--until T]` copies the
  project's interactions into the project store. It is idempotent by
  interaction id, and the raw bytes are kept byte for byte.
  `teapot oob show ID` and `teapot oob export ID --raw` read them back.
- Outbound connections to the API go through the normal client path. Under
  enforcement, the engine reaches the server only where playpen's policy
  allows it. teapot never widens the sandbox for it, and `status` says when
  it is blocked.

## 6. Scourge's list (ADR section 6) and the answers

| Scourge needs | Answer |
| --- | --- |
| Own process, outside the worker's namespace, on an address the operator provisions | Section 1 |
| HTTP first, DNS later; token in the path or a subdomain | Path in bn-gwy8; subdomain and DNS in bn-bze7 |
| Who mints | teapot mints, and returns the label and the callback URL (section 2) |
| Token, UTC sub-second time, source address and port, protocol, head, bounded body, raw bytes with SHA-256 | Section 3 |
| Poll by token and by time window, through the engine socket | `teapot oob poll` (bn-a4rr), on top of `/v1/interactions` |
| Isolation by project | One client per project; labels are bound to the client (section 4) |
| Raw bytes exportable, byte-exact and digest-stable | `teapot oob export ID --output FILE` (section 9) and `/v1/interactions/ID/raw` |
| A health probe that says whether the listener is bound and where | `/v1/health` and `teapot oob status` |

## 7. As built (bn-gwy8)

Where the build adds to or departs from sections 1 to 4:

- **Address classes.** The classifier is `teapot_core::listen_addr`, moved
  out of bn-1wcr's `setup_listener::one_address`, which now calls it. It
  names four classes, not three: `wildcard` is added for `0.0.0.0` and `::`.
  The class shows in `serve`'s output and in `/v1/health` (`teapot oob
  status` is bn-a4rr). An IPv6 listener is `IPV6_V6ONLY`, so one `--http`
  is one family.
- **The lock.** `serve` holds an exclusive `flock` on `DIR/serve.lock`. The
  `client` commands do not take it: SQLite serialises their writes, and the
  server reads the clients on every API request, so `client remove` takes
  effect at once while `serve` runs.
- **Removed clients.** Labels are bound to a client id that is never reused.
  A removed client's labels stay known: their interactions are still
  recorded, and no client can read them. A client added again under the
  same name gets a new id and sees none of them.
- **Recording.** `received_at` is when the request's first byte was read.
  The body is stored with chunk framing removed; the raw bytes keep it. The
  64 KiB body bound counts bytes on the wire. A request cut by the read
  timeout or by the peer closing is still recorded with what arrived
  (`head_truncated` or `body_truncated`) and is not answered. A body whose
  framing is ambiguous is not read and is marked truncated.
- **Unmatched requests.** The first 4 KiB of the first one per source
  address is kept for at most 4096 addresses; later new addresses are only
  counted. They count against the store cap.
- **One store-cap gate** (review cr-1hjuov). Every row a remote client can
  make (an interaction, a minted label with its purpose, a kept unmatched
  source) is charged against `--max-store` by `store::Ledger`, inside the
  write's IMMEDIATE transaction and before the INSERT. Past the cap nothing
  is written and `store-bytes` in health counts the refusal, for all three
  kinds. A mint at the cap gets `507` with the `store-full` error. Local
  operator writes (`client add`, `client remove`, the API certificate) are
  not charged.
- **Limits not named above.** 10 s per request from its first byte, 30 s
  idle, 100 requests per connection, 256 header lines; the API takes 32
  connections, a 16 KiB head, a 4 KiB body and 10 s for the TLS handshake.
  Health counts per-label and store refusals since the data directory was
  made, the others since `serve` started.
- **`--public-http`** must be `http://HOST[:PORT]` with no path: the label
  must be the first path segment the listener sees.
- **API details.** `/v1/health` needs a secret like every endpoint. Every
  `401` has one body, every `404` another: a label that is another client's,
  never minted, or not a label at all, and the same for ids. `label` is
  optional on `/v1/interactions`; `since` is inclusive and `until`
  exclusive; `limit` is 1 to 1000 (default 100) and `next_after` pages. The
  raw export carries its SHA-256 in `teapot-raw-sha256`.
- **The client side of the pin** is `teapot_oob::cert::PinnedVerifier`
  (`pinned_client_config`): it accepts only the pinned certificate and still
  checks the handshake signature. bn-a4rr can use it.

## 8. As built (bn-bze7)

DNS, label host names, the HTTPS interaction listener and the delegation
check. Everything here is active only with `--domain`; without it the
server is section 7's.

- **Flags.** `--domain NAME` (at most 226 characters, so `<label>.NAME`
  fits a host name), `--dns ADDR` (UDP and TCP on one address; needs `--ns`
  and `--public-ip`), `--ns NAME` and `--public-ip IP` (repeatable; only with
  `--dns`; at least one each), `--https ADDR` with `--https-cert` and
  `--https-key`. The listen addresses follow `--http`'s rules
  (`teapot_core::listen_addr`, a wildcard only when written out,
  `IPV6_V6ONLY`), and every TCP listener needs its own address. A
  `--public-ip` may not be a wildcard. The DNS UDP socket has no
  `SO_REUSEADDR`. With port 0, the TCP side takes the UDP side's port.
- **The API.** `server::start` is unchanged; `server::start_with(config,
  domain, resolver)` adds `DomainConfig` and the delegation check's
  resolver, so the `Config` struct of bn-gwy8 is unchanged too. `wire` only
  gains fields and types: `CallbackUrls.host`, `.https`, `.dns`;
  `Interaction.sni`, `.dns` (`DnsQuestion`), `.note`; `Health.dns`
  (`DnsHealth`, `DnsQueries`, `Delegation`, `NsCheck`); the listener roles
  `https` and `dns`, and new limits in the existing list.
- **Matching.** The leftmost label of a `Host` under the domain (any case,
  a port and a trailing dot allowed) is the label. If the path carries
  another one, the `Host` wins and `note` says what the path carried. A
  `Host` label never minted is unmatched even when the path's is known; a
  `Host` under the domain whose leftmost label is no label's spelling
  leaves the path to decide. In DNS, only the leftmost label of the query
  name counts: `x.<label>.<domain>` is unmatched (a resolver with QNAME
  minimisation asks `<label>.<domain>` first, which matches).
- **DNS answers.** Authoritative only, no EDNS. A and AAAA at or under
  the domain with `--public-ip` (TTL 0, so each lookup reaches the server),
  NS and SOA at the apex (TTL 300; SOA `hostmaster.<domain>`, serial the
  start time), an empty `NOERROR` for other types and classes, never
  `NXDOMAIN`; `REFUSED` outside the domain; `FORMERR` for anything but one
  question, `NOTIMP` for another opcode; responses, messages under 12 bytes
  and over 512 are dropped. The question is copied as received. Records
  are at most 256 bytes (`dns::ANSWER_EXTRA`), checked when `serve` starts:
  that bounds the TCP answer.
- **UDP replies are at most twice the query** (and at most 512 bytes), the
  review round 1 call (th-31x6wp). The first build bounded an answer at the
  query plus 256 bytes, which let a 28-byte spoofed query reflect 280
  bytes. `dns::udp_reply` is now the one place the bound is kept: every
  UDP reply passes it as `serve_udp` sends it, whatever its kind (A, AAAA,
  NS, SOA, empty `NOERROR`, `REFUSED`, `FORMERR`, `NOTIMP`). A longer one
  goes out with `TC` and the question alone, which is never longer than the
  query, and the resolver asks again over TCP, where the whole answer is
  sent. Why twice: a single A or AAAA answer to a short query fits (the
  record adds 16 or 28 bytes, and a query naming any name under a domain
  such as `oob.test` is at least 28 bytes), so the common lookup of a label
  takes one UDP exchange; larger sets (several addresses, the apex NS and SOA) go to TCP.
  The query is recorded when it arrives either way, so the TCP retry
  costs no evidence. The rate bounds stay as they were.
- **The parser.** `teapot_oob::dns`, written here: no crate in Cargo.lock
  reads queries server-side or asks for NS records (asupersync's resolver
  has A, AAAA, MX, SRV and TXT only). Pointers must point strictly back and
  past the header, 16 at most; a name is at most 255 octets. Tests: every
  cut of a query, loops, forward and header pointers, long chains, too-long
  names, and 20 000 seeded random and mutated messages.
- **Rate bounds.** Fixed one-second windows: 50 a second per IPv4 address
  or IPv6 /64, 500 in all (`DnsLimits`). Counted before parsing. Past either
  a query is dropped (TCP: closed) and counted (`dns-per-source`,
  `dns-global`). The source table holds only admitted sources, so at most
  500. TCP: 64 connections, 16 queries each, 10 s idle and 10 s per message.
  The UDP side answers one query at a time, each recorded one written
  before it is answered, as on HTTP.
- **Recording.** A DNS interaction has protocol `dns`, empty method, target,
  head and body, and the `dns` question; `raw` is the DNS message (over TCP
  without its length). Unknown labels, the apex and names whose leftmost
  label is no label go the unmatched path (counted per source, first 4 KiB
  kept; since bn-1at0 only for a TCP source, section 12). Out-of-zone queries are only counted (`queries.refused`). Every
  record is charged by the Ledger; a full store refuses and counts under
  `store-bytes`.
- **The store** is schema version 2 (version 3 since bn-qmt1, section 11; 4 since bn-1at0, section 12): six nullable columns on
  `interactions` (`sni`, `dns_name`, `dns_type`, `dns_class`,
  `dns_transport`, `note`). A version-1 store is migrated in place when it
  is opened, inside an IMMEDIATE transaction.
- **HTTPS.** The supplied chain and key are PEM (rustls-pki-types). The key
  file is checked on the opened file: owned by the server's user, no group
  or other bits, at most 1 MiB; otherwise `serve` exits 2 with the fix
  (`chmod 600 FILE`, or the `chown`). rustls refuses a key that does not
  match the certificate. aws-lc-rs (bn-3mmjy), TLS 1.2 and 1.3, `http/1.1`. The connection
  cap is `--http`'s value, counted apart (`https-connections`); a handshake
  that does not end in 10 s is counted (`https-handshake-ms`). A handshake
  with an SNI label and no request was not recorded; since bn-qmt1 it is
  (section 11).
- **The delegation check** (`teapot_oob::delegation`) runs only with
  `--dns`, once after the listeners run (so a working delegation can reach
  this server) and then from `/v1/health` when the result is a minute old,
  one at a time. A check has one absolute deadline, 5 s from its start
  (`DnsLimits::delegation_budget`); every I/O step (the UDP receive, the TCP
  connect, each partial write, the length read and each partial body read)
  waits only for the time left until it, and stops when it passes (review
  th-9u0fde: a per-read timeout let a resolver that sends a byte a second
  hold the check, and `serve` starting, without end). A TCP answer is at
  most 8 KiB (`delegation::MAX_TCP_ANSWER`), refused before its body is
  read. `SystemResolver` reads the `nameserver`
  lines of `/etc/resolv.conf` (at most three; a file with none is an error,
  not a guess), asks over UDP from a connected socket with a random id, and
  over TCP when the answer is truncated. The resolver is a trait, so tests
  inject one (the server's own loopback listener, or fakes). The result is
  in `/v1/health` (`dns.delegation`), in `serve`'s start output and, since
  bn-a4rr, in `teapot oob status` (the `delegation` check, section 9).
- **URLs.** `urls.host` uses the port of `--public-http` (else `--http`),
  omitted when 80; `urls.https` the bound `--https` port, omitted when 443.
  There is no `--public-https`.

## 9. As built (bn-a4rr)

Where the build adds to or departs from section 5:

- **The secret's place.** `[oob]` holds `server`, `pin` and `client`.
  `client` is `SESSION.NAME`: the session secret that holds the client
  secret (`teapot sessions create oob --origin https://HOST:PORT --secret
  client=@FILE`). The key is not `secret`: `config set` refuses any key
  named like a credential. The session's origins must admit the API, as for
  every session secret (`oob-secret-origin`). The value is read from
  `project.db` per command and registered with `redact::literal` before it
  is used; a value the masker cannot hold is never sent
  (`oob-secret-unmaskable`). All three keys apply at engine start.
- **One client.** `teapot_engine::oob::Api` is the only one. It resolves
  through the pin table and the system resolver as upstream does, checks
  each address with `Gate::check_address` (the upstream path's address
  check) immediately before every dial, in `Api::dial`, so no admission is
  kept between calls and a window that ends mid-poll refuses the next
  request (review cr-2jrq9s), dials with `TcpDialer`, and runs TLS with `PinnedVerifier` and no
  resumption. A pin mismatch is `oob-pin-mismatch`, a `401` is
  `oob-credential-refused`; there is no other trust and no plain HTTP. It
  does not go through `[upstream]` and spends no pass unit.
- **`status`** reports seven checks in order: `config`, `resolve`, `connect`,
  `pin`, `credential`, `listener`, and (since bn-bze7 merged) `delegation`:
  the server's `Health.dns.delegation`, `ok` when delegated, `warn` with the
  NS names found and the server's fix when not delegated or unresolvable,
  `not-applicable` with no DNS listener. The first failure ends the run with exit 3
  and marks the later ones `skipped`. A pass refusal is not a check: like
  `mint` and `poll`, `status` refuses with exit 4 and the pass's reason.
- **`mint`** takes `--purpose`, `--job`, `--check`, `--flow` (a flow
  selector, resolved before the server is asked) and `--point`, in place of
  section 5's `--for`.
- **Store.** Schema v15 adds `oob_labels` (the label, the server origin and
  pin it was minted on, what it is for, the callback URL) and
  `oob_interactions` (the server's ULID, the label, times, addresses, request
  line, head, body, raw bytes and their SHA-256). An interaction row names
  its label by foreign key.
- **Isolation.** A poll asks only for this project's labels on this server
  and pin. A listed interaction of another label (a client shared by two
  projects) is counted as `foreign`, warned about (`oob-shared-client`) and
  never copied; `store::oob::insert_interaction` refuses one whose label is
  not the project's, and the foreign key refuses it again. `show` and
  `export` read only the project's store.
- **Byte-exact.** Each new interaction's raw bytes are fetched from
  `/v1/interactions/ID/raw`; their SHA-256 must match the header and the
  listing, and their length the listing, before the row is written
  (`oob-digest-mismatch`). `export` checks the digest again. A listed id
  the project holds is held only when `store::oob::Held::matches` (label,
  SHA-256, length) says so; otherwise it is `changed` (exit 3,
  `oob-interaction-changed`) and never fetched or overwritten.
  `insert_interaction` uses the same comparison for a race. `--raw` is a
  global teapot flag (no escaping), so `export` writes the bytes with
  `--output FILE` (0600) or carries them in base64 as `raw`.
- **Bounds (review cr-2jrq9s).** Every size the server controls is bounded
  before it is used: a page past `limit=100` (`oob-page-too-long`); a
  listed `raw_len`, head or body past `teapot_oob::wire::MAX_RAW`,
  `MAX_HEAD`, `MAX_BODY`, the limits the capture listener itself enforces
  (`oob-interaction-too-large`); every answer read with a cap and refused
  past it (`oob-answer-too-large`). The cap follows the status, in
  `read_answer`: a success is capped by its caller (the list at
  `MAX_ANSWER`, a `200` from `/raw` at the listed length), any other
  status at `MAX_ERROR_ANSWER` (64 KiB) and mapped as every call's error
  is, so a `401` after a short listed length is still
  `oob-credential-refused` (review th-3fzykk). Fetched rows are written in
  batches of `POLL_BATCH_BYTES` (4 MiB), so a poll never holds more than
  one batch.
- **Engine.** `status`, `mint` and `poll` need a running engine. `show` and
  `export` run offline too. None of them is under the policy lock: they
  change no pass, scope or config.
- **The noun.** `oob serve` and `oob client` stay front-end commands
  (`teapot/src/oob.rs`); `teapot oob --help` is the registry's noun with
  both added (`oob::merged`).
- **Not done.** No poll cursor: each poll pages from the start of the window
  (at most 1000 pages of 100) and skips held ids without fetching them. The
  client does not go through an upstream proxy. Command replies are not
  masked: the masker covers logs, audit rows and stored flows, and no reply
  of these commands formats the secret.

## 10. As built (bn-283t)

The blind checks, on top of the binding (section 9):

- **Wire.** `wire::Minted` gains `client_address`: the IP the API saw the
  mint request come from (canonical, no port). It is additive, with serde
  default. A blind label from a server that does not send it is refused
  (`oob-no-egress`), because teapot's own callbacks could not be told from
  the target's.
- **Store (project.db v16, `sql/v16_oob_blind.sql`).** `oob_labels` gains
  `egress`, `asked_ns` (the engine's time just before the mint request was
  written, after the TLS handshake: `oob::Answer::written_ns`), `server_ns`
  (the mint's `created_at`) and `blind` (the check, endpoint, point and
  session of the finding, JSON, at most 64 KiB). `oob_sends` keeps each
  send that carried a label (flow, admission time). `oob_verdicts` keeps
  one verdict per interaction (`finding`, `own-egress`, `before-send`,
  `no-send`, `unknown-source`), the finding it recorded and `late`.
- **Checks.** `t.check.active{ oob = true }` is the only way to get
  `ctx:oob()`; a check without it is refused (`oob-not-declared`). The
  bundled four are in `active-oob.lua`; their payload lists are fixed and
  short (module header). `scan start` drops them from the plan when
  `[oob]` is not whole (`blind_checks`, the result's `oob`).
- **Engine (`teapot_engine::oob_blind`).** `label_for` mints through
  `commands::oob::mint_label`, the path of `oob mint`, keyed by job, check,
  flow and point, and keeps the job's first refusal so later runs refuse at
  once. `send_message` takes the time right after admission; a payload send
  that carried the label is recorded (`record_carried`); one with no flow,
  or one the store refused, makes the run unevaluated (`refused` in its
  `endpoint_tests` row). `verdict` is a pure function of the label, its
  sends and the interaction. `settle` judges in batches of 200, records a
  finding through the recorder (fingerprint check, shape, point, so many
  callbacks of one label merge), then writes the verdict; a verdict already
  written is skipped. `end_stage` runs after the checks and before the
  reproductions: the wait (in 200 ms steps, so a stop ends it), then
  `collect_ours` (every new interaction of the project's labels on the
  server) and `settle(Jobs::Only(job))`. `oob poll` runs
  `settle(Jobs::Ended)` with `late`.
- **Clock.** `skew = server_ns - asked_ns + 1 µs` bounds how far the
  server's clock runs ahead of the engine's (the server read the request
  after it was written; its times are to the microsecond). An interaction
  is after the send only when `received_ns > first_send + skew`.
- **Tests.** Unit: `oob_blind::tests` (the verdict rules in order),
  `teapot-store` (`schema_v16.rs`, the store helpers), `teapot-oob`
  (`serve.rs`: the mint names the caller's address), the bundled checks'
  payloads (`check/bundled_oob_tests.rs`). End to end:
  `crates/teapot/tests/cli/oob_blind.rs` against the testbed's
  `/app/blind/` fixtures and an in-process server with a DNS listener.
- **Not done.** The scourge ADR's path-fetch control and a window after
  the send were not built here; bn-76hd added both (section 13). Template
  engines without a fetching construct are left out of `ssti.oob`.

## 11. As built (bn-qmt1)

A handshake with a label in its SNI and no request is an interaction.

- **Seeing the SNI** (`teapot_oob::client_hello`; review th-3izu3c, round
  1). The server name is read from the raw `ClientHello`, before rustls sees
  it, so it is known whatever rustls makes of the hello. The first build
  noted it in the certificate resolver, which rustls calls only after its
  own checks: a TLS 1.2 hello without `signature_algorithms`, a TLS 1.0
  hello or one with a compression method other than null was refused
  before it and left no row. Now `client_hello::read` reads the handshake
  records that carry the `ClientHello` (it may span records) into a buffer
  of at most `MAX_HELLO`, within the handshake timeout, and never reads
  past the hello. `MAX_HELLO` is `0xffff` bytes on the wire, record headers
  included: the largest hello rustls 0.23.49 accepts (it buffers at most
  `0xffff` bytes while it joins a handshake message, `MAX_HANDSHAKE_SIZE`
  in `DeframerVecBuffer::prepare_read`, and refuses more with "message
  buffer full"; its body bound of `0xffff` is never reached first). The
  constant is private, so `client_hello::tests::max_hello_is_the_rustls_limit`
  feeds rustls's `Acceptor` a hello of exactly the limit and one byte over,
  in 16 KiB and in 1000-byte records, and pins that both readers agree. The
  first round's 32 KiB dropped the SNI of hellos rustls reads (review
  th-3izu3c, round 2). `client_hello::Replay`
  gives those bytes to the TLS acceptor first, so rustls reads exactly the
  stream the client sent. The hello and the handshake share one deadline.
  The parser checks every length against what remains and does not look at
  the versions, the cipher suites or the other extensions. A first record
  that is no handshake (an SSLv2-compatible hello among them), a fragment
  of 0 or over 16 KiB, a record of another type inside the hello, a first
  message that is no `ClientHello`, lengths that do not add up, two
  `server_name` extensions, a hello over the cap, or a name that is no host
  name (`dns::Name::host`: letters, digits and `-`, at most 253 bytes) all
  give no name; the connection still goes to rustls as before. The name is
  kept lowercase. A request row's `sni` is still rustls's.
- **One row per handshake.** `interactions` returns how many requests it
  read. When the handshake fails, times out, or is followed by no request
  (closed, or idle past 30 s), the connection writes one row: protocol
  `https`, the label of the SNI (matched as a `Host` is,
  `label::in_host`), the SNI, source, local address, the time the
  `ClientHello` was read, everything else empty, `raw` empty. A connection that read any
  request, complete or cut, records it as before and no handshake row, even
  when that request carried no known label (then it is unmatched, as
  before). Since bn-gg3q (section 16) that last case also writes the
  handshake row, flagged `request_unmatched`. An SNI that is no minted label under the domain writes nothing
  and is not counted as unmatched: it is no request.
- **Bounds.** Reading the hello and the handshake stay under one deadline,
  `Limits::handshake_timeout` (10 s), and the connection under the
  connection cap; a stall before or after the `ClientHello` is cut there and
  counted (`https-handshake-ms`). Memory: the read-ahead is at most 64 KiB
  plus a 4 KiB read buffer per connection, and rustls then buffers its own
  copy of the hello, up to 64 KiB, while it reads it; at the 256-connection
  cap that is about 33 MiB at most. The row
  goes through `Store::record`, so the Ledger charges it and the per-label
  and store bounds refuse and count it like any other.
- **The flag.** Schema version 3 adds `interactions.no_request` (`INTEGER
  NOT NULL DEFAULT 0`); a version 1 or 2 store is migrated in place, its rows
  0. The listing sends it as `no_request: true`, omitted when false, from
  `wire::Listed` (an `Interaction`, flattened, plus the flag) in
  `wire::ListedPage`. `wire::Interaction` and `wire::Page` are unchanged, so
  the engine binding reads the same JSON and skips the flag. Ids are
  written in write order, so a handshake row, written when its connection
  ends, can sort after rows that arrived later; paging by `after` loses
  none.
- **Not done.** The engine binding (`teapot oob poll`) copies a handshake
  row as an `https` interaction with an empty request and raw export; it
  keeps neither the SNI nor the flag. Folding `no_request` into
  `wire::Interaction` and showing it in the project is a follow-up. Done
  in bn-gg3q (section 16), which also removed `wire::Listed`.

## 12. As built (bn-1at0)

The four medium follow-ups of review cr-anhhk8 (bn-bze7).

- **TC before the records** (th-1e96xo). `dns::parse_response` checks the
  header (id, QR, opcode, one question) and the question, then returns at
  once when `TC` is set: `truncated` and no records. The answer section of
  a truncated response is never read, so a response cut inside it still
  sends the delegation lookup to TCP, for NS, A and AAAA alike. Before, the
  walk over the announced records failed first, the datagram was skipped
  as unreadable, and the lookup timed out. A TCP answer with `TC` is an
  error ("truncated too"), not an empty answer.
- **Owners** (th-spdaa5). `dns::answer_records` is the one reader of answer
  records in the crate (the others read only the question: `parse_query`
  and `udp_reply`). A record counts only when its class is IN, its type is
  the one asked and its owner is the name asked (`Name::same`: label by
  label, without case). Any other owner is skipped. The code followed no
  CNAME before and follows none now: an NS name must not be an alias (RFC
  2181 section 10.3) and an apex holds NS and SOA, so it cannot be one; the
  target's records are owned by another name and skipped.
- **Verified sources** (th-3ducdw, part a). `store::Record::source_verified`
  is true when the source came over TCP: HTTP, HTTPS (a handshake row too)
  and DNS over TCP; false for DNS over UDP. It is derived from the record's
  protocol and DNS transport, not stored on it, so it cannot disagree with
  them; the one rule is `dns::Transport::verifies_source`, which the DNS
  listener's unmatched path uses too.
  Schema version 4 adds `interactions.source_verified` (`INTEGER NOT NULL
  DEFAULT 0`); a version 1 to 3 store is migrated in place in the same
  IMMEDIATE transaction, its rows set by the same rule from what they hold
  (`protocol` http or https, or dns with `dns_transport` tcp). The listing
  sends it from `wire::Listed`, always, `serde(default)` so an older
  server's listing reads false. `wire::Interaction` and `wire::Page` are
  unchanged, so the engine binding reads the same JSON.
- **The unmatched table** (th-3ducdw, part b). An unverified source writes
  no row: `Store::unmatched` takes the verification and answers
  `Tallied::Unverified` without touching the table; the server counts it
  (`unmatched.unverified` in health, beside `requests`). The choice over a
  separate small quota for UDP sources: a row keyed by a forged address
  holds nothing the operator can trust (its count and first bytes may not
  be that address's), and under a flood a UDP quota would hold forged rows
  only, so it would cost a second cap and a key change (a source can come
  over both) to keep noise. Counting keeps one table and one cap, and every
  one of its 4096 rows for genuine TCP sources. `server::save` takes
  `Result<Record, Unmatched>`; `Unmatched` carries the bytes, the source and
  its verification, so the HTTP, HTTPS and DNS paths pass the same thing.
  Rows a version 3 store kept before stay (their transport is unknown).
- **Bounded reflection** (th-1xhtwd). The policy of section 8 stays (the
  lead's call): a UDP reply is at most `min(2 x query, 512)` bytes, else
  `TC` with the question alone, under the 500/s global and 50/s per-source
  bounds. A DNS answer repeats its question and adds records, so it always
  passes its query; one times the query would send every answer to TCP.
  `DnsCounters.udp_bytes_in` (every datagram received, dropped ones
  included, counted before the rate check) and `udp_bytes_out` (every
  reply sent) are new and in health as `dns.queries.udp_bytes_in` and
  `udp_bytes_out` (`serde(default)`), so the ratio is visible.
- **Not done.** The engine binding (`teapot oob poll`) reads `wire::Page`,
  so it neither keeps nor shows `source_verified`; a project's finding from
  a UDP callback does not say its source is a claim. That is a follow-up
  for bn-gg3q (crates/teapot-engine and teapot-store were out of scope
  here). Done in section 16.

## 13. As built (bn-76hd)

The scourge ADR's controls for the blind checks, and two fixes from review
cr-3n6czs (bn-3bo7). Numbered after bn-qmt1's section 11.

- **The path-fetch control (ADR flow B, SSRF-02).** `label_for` mints two
  labels per point: the control first, then the point's label, whose
  `blind` JSON names it (`control`); the control is marked `is_control`.
  Before the run's first payload that carries the label, the engine sends
  the control (`lua::ops::check::control_first`): the endpoint's request
  as captured, with the control's callback names added as the query
  parameters `teapot_oob_http`, `_host`, `_https`, `_dns`
  (`oob_blind::CONTROL_PARAMS`, `Edit::Query`), through the macro link
  when there is one. Its send is recorded under the control label
  (`record_send(.., control = true)`). A control not answered, refused or
  not recorded refuses every payload of the run that carries the label
  (`oob-control-unsent`): fail closed. `CheckSpec::controls` (1 for an
  `oob = true` check) adds the send to the plan's payload stage.
  **Decision:** all four checks get it. Each writes the label's URL or name
  into the request as text, which is what a fetching path acts on: SSRF as
  the value, XXE as a system id in the body, cmdi after `curl`/`nslookup`
  (a path that looks up names it sees is covered by `teapot_oob_dns`), SSTI
  inside `{fetch}` or an ESI include (an ESI processor that evaluates the
  include is the flaw; the plain parameter is not an include).
- **Verdicts (store v17, `sql/v17_oob_controls.sql`).** `oob_verdicts` is
  made again with the words `control`, `no-control`, `path-fetch`,
  `after-window`, and `own-egress` renamed `source-excluded` (rows
  copied). Order: `control` (an interaction of a control label), `no-send`,
  `no-control` (no control, or its send not recorded), `path-fetch` (the
  control was called, any source, any time), `unknown-source`,
  `source-excluded`, `before-send`, `after-window`, `finding`. (Round 1
  left a finding in place when its control was called later and listed it
  as untrustworthy; round 2 below replaced that with `pending`.)
- **Same egress (review th-2zbwp4).** A callback from the mint's address is
  `source-excluded`: never a finding, but counted, listed in
  `OobBlind::inconclusive` (the first 50, once per label and verdict) and
  flagged `same_egress`, with the advice `oob-same-egress` on `scan
  start --wait`, `scan status` and `oob poll`. `oob-path-fetch` and
  `oob-no-control` are advised the same way.
- **Finding counts (review th-1y5eqv).** `settle` counts through
  `oob_blind::Tally`: a set of every finding id counted, separate from the
  50 listed, so a callback merged into the 51st finding is not counted
  again.
- **The window (SSRF-05).** `scan start --oob-window SECS` (round 1:
  default 900, at least `--oob-wait`; round 2: default 60, 1 to 86400;
  `bad-oob-window`). The scan
  passes it to `oob_blind::begin`; each label keeps it (`Blind::window_ns`),
  so `oob poll` applies the scan's bound to late callbacks. A label with no
  window counts nothing.
- **The clock (the cmdi flake).** bn-283t judged `before-send` with the most
  the server's clock can run ahead (`server_ns - asked_ns`), which holds the
  mint's one-way time: a callback that came sooner after the send than that
  was lost. It flaked under load (`a_callback_from_the_target_after_the_send
  ...`: DNS callbacks 0.4 to 0.6 ms after the send against a mint of about
  0.2 ms, more under load), and a 2 ms mint latency made it fail every time:
  a target next to the collector loses every real callback. v17 adds
  `oob_labels.answered_ns` (the engine's time just after the mint's answer
  was read, `oob::Answer::read_ns`). `before-send` now needs the
  interaction before the send even with the least the server runs ahead
  (`server_ns - answered_ns`); the window's end uses the most. The cost, in
  `oob_blind`'s module docs: an interaction within one mint round trip
  before the first recorded send counts as after it. The testbed's
  `fetchhex` holds its answer 300 ms after its callback, so the
  before-send test does not depend on that round trip.
- **Tests.** `oob_blind::tests` (the order, the clock both ways, the control,
  the 51-finding count, the inconclusive list, the control's parameters),
  `teapot-store` (`schema_v17.rs`, `called`),
  `teapot-core` (the control in the estimate), and end to end in
  `crates/teapot/tests/cli/oob_blind.rs`: `/app/blind/unfurl` (fetches
  every URL of the query) gives `path-fetch` and no finding; a deferred
  callback after `--oob-window 1` is `after-window` at the poll; a callback
  from teapot's own address is `source-excluded`, listed, with
  `same_egress` and the advice; the control is sent before the payload.

### Round 2 (review cr-34sc1y)

- **The control in the payload's carrier (th-366m2l).** Round 1 put the
  control only in the query of its own request, so a proxy that reads XML
  bodies (or JSON bodies, or headers) and never the query called the XXE
  payload's label and not the control's: a false finding on a safe app.
  Now `lua::ops::check::with_control` is the one place with one rule per
  carrier (`oob_blind` module docs, "Sends"): every payload that carries
  the label gets the control in its point's carrier (query parameter, form
  field, JSON key in the object that holds the point, an XML comment after
  the root element, a multipart part, a cookie, a header
  `teapot-oob-http`, ...; a nested value uses its outermost carrier) and in
  the query, and the control's own request (still sent first, for a path
  that fetches only the first URL it sees) is built the same way. A
  payload send is recorded under both labels (`record_send` takes a list),
  and `no-control` now also covers a label send that was not a send of its
  control (`oob_blind::controlled`). A carrier with no place (a JSON value
  in no object, a non-strict multipart body, `Content-Encoding`, a name an
  XML comment cannot hold) refuses the payloads: the point is not tested
  and the scan counts it (`ScanOob::uncontrolled`, `oob-uncontrolled`).
  **Decision:** a path segment gets only the query copy; a path-only URL
  scanner is a documented gap (docs/oob.md, docs/limits.md).
- **No finding before the control is decided (th-3jbqc1).** Round 1 judged
  at the first collection, so with `--oob-wait 0` an unfurler that queued
  the control and fetched the payload at once left a finding that a later
  control call only flagged. Now an interaction that would be a finding is
  `pending` (no verdict written; `store::unjudged` takes a cursor so the
  settle reads past it) until a collection that listed every interaction
  (no `--label`/`--since`/`--until`, not cut) started after
  `oob_blind::decide_after`: first send + (most - least) + window + the
  server's storage delay. The delay (`storage_delay`, from `/v1/health`:
  `read-timeout-ms`, and with an HTTPS listener `https-handshake-ms` +
  `idle-timeout-ms`, plus 2 s) bounds how long after an interaction's time
  the server stores it (a request's time is its first byte; a handshake
  with no request is stored when its connection ends). A health without
  those limits fails a collection that has a blind point to decide
  (`oob-no-delay`): no fallback. `oob poll` reads the health only then
  (`store::undecided` after the listing), so a project with no blind
  point waiting polls a server whose health lists no timeouts. The late
  control listing (`store::controlled_by`, `OobInconclusive::finding`) is
  gone; a pending entry carries `decide_after` instead, the advice
  `oob-pending` says when to poll, and `oob status` counts what no
  collection judged (`undecided`, `store::undecided`).
- **The window's default.** 60 s (was 900), and `--oob-window` no longer
  has to be at least `--oob-wait`: a longer wait lets the scan's own end
  decide. The reasons are in docs/oob.md, "The window".
- **Tests.** Testbed routes `xmlscan`, `jsonscan`, `hdrscan` (fetch every
  URL of an XML body, a JSON body, the headers; never the query) and
  `unfurlfirst` (fetches the first query field's URL, queues the rest).
  End to end: each scanning intermediary gives `path-fetch` and no finding;
  `unfurlfirst` with `--oob-wait 0` leaves the point pending at the scan's
  end and `path-fetch` after the flush, never a finding; `/app/blind/fetch`
  is pending at the scan's end and at a poll before `decide_after`, and the
  finding at the first poll after it; a scan with `--oob-wait 6
  --oob-window 1` decides at its end; every payload send is also a send of
  its control. The test server runs with 1 s timeouts (a 3 s delay).
  `oob_blind::tests`: `decide_after`, the delay from the limits, the
  controlled-sends rule, pending in the tally and the advice.

### Round 3 (review cr-34sc1y, round 2)

The review found that a pending point let a gate pass: a scan with
`--oob-wait 0 --wait --fail-on high` ended before the window closed, its
callback stayed pending, and the command exited 0.

- **A pending point makes the scan incomplete** (`oob-pending`,
  `scan::run::conclude`, right after `oob-unpolled`). No new gate: every
  reader of the scan's completeness already treats an incomplete scan
  one way. The readers of the incomplete reasons:
  - `scan start --wait` (`commands::scan::gated`): fails the `incomplete`
    gate (exit 3) when no finding failed `--fail-on` first. This holds with
    or without `--fail-on`, as for every other reason.
  - `scan start --baseline` (`scan_baseline::judge`): `run-incomplete`.
  - `baselines save` refuses an incomplete scan without
    `--allow-incomplete`; the saved baseline keeps the reason, which
    `run_baseline::INCOMPLETE` must hold. That list did not hold
    `oob-unpolled` either, so a baseline of an unpolled scan was
    `baseline-invalid`; both are in it now.
  - `scan status` and `baselines` run `conclude` again on the stored
    result, so the stored pending count keeps the scan incomplete.
  - The findings exports (`incomplete_scans`) list only
    `target-unreachable` scans, as for every other reason; no change.
  - `ScanReport.incomplete`'s doc lists the reasons (the scan schemas).
- **A later poll does not rewrite the scan.** Its reply counts the points
  it decided and their findings (late); the scan's result keeps its
  pending count and stays incomplete.
- **Advice.** At the scan's end the `oob-pending` advice warns, says the
  scan is incomplete, gives the latest `decide_after` and carries
  `teapot oob poll` as its command. `OobBlind.decide_after` is the latest
  time over every pending point, not only the 50 listed ones.
- **Tests** (`oob_blind.rs`): the reviewer's reproducer exits 3 on the
  `incomplete` gate, and its baseline needs `--allow-incomplete` and keeps
  `oob-pending`; with `--oob-window 1 --oob-wait 6` the same scan exits 3
  on the `findings` gate and is complete; a blind scan with no callback is
  complete and exits 0; `scan status` after the poll that decides still
  says `oob-pending`. `World::scan_reply` checks the rule on every blind
  scan of the file: a pending point gives exit 3, the `incomplete` gate and
  `oob-pending`; anything else exits 0.

### Round 4 (review cr-34sc1y, round 3; bn-1g3sa folded in)

The review found that round 3 inferred completeness from what came: a
target that queued its callback past a `--oob-wait 0` scan's collection
left nothing pending, so the scan was complete, the gate passed, and a
later poll recorded a high finding.

- **Completeness from window state.** A point is decided once a whole
  collection started after its decide time (`decide_after`: first send,
  the clock spread, the window, the storage delay); one with no decide
  time can never give a finding. One comparison, `oob_blind::decided`,
  serves `settle` and the scan's end. The end counts its points (controls
  not counted, `store::job_labels`) that its collection did not decide
  (`open_points`): `ScanOob::undecided`, and `ScanOob::decide_after` the
  latest of their decide times. `conclude` has one rule,
  `undecided > 0` gives `oob-pending`; the round-3 `matched.pending > 0`
  test is gone (a pending callback is always of an undecided point: the
  same decide time and listing time decide both). The readers of the
  reason are those of round 3, unchanged.
- **The end's wait** (bn-1g3sa). The end reads the storage delay, takes
  the latest decide time of the job's points, and waits until the
  engine's clock is past it, `--oob-wait` runs out or the job is ending,
  then collects once (`wait_for`). A collection before then would decide
  nothing, so there are no intermediate polls. With no `--oob-wait` the
  bound is the window, the delay and `OOB_WAIT_MARGIN` (5 s), at most
  `OOB_WAIT_MAX` (`default_wait`): 77 s with the defaults, 107 s with
  `--https`. The window's default stays 60 s (docs/oob.md, "The window");
  a window past about 280 s does not fit and such a scan ends incomplete.
  `--oob-wait 0` collects at once, so the scan is incomplete while any
  window is open. The health is now read before the wait, so a server
  that does not give its timeouts fails the end at once (`oob-no-delay`,
  the scan unpolled).
- **Advice.** `scan_advice` drops the poll-side `oob-pending` advice and
  gives its own from `undecided`: a warning with the latest decide time
  and `teapot oob poll` as its command.
- **Tests** (`oob_blind.rs`): the reviewer's reproducer (queued callback,
  `--oob-wait 0 --oob-window 5 --fail-on high`) exits 3 on the
  `incomplete` gate with `undecided` 1 and nothing pending, its baseline
  keeps `oob-pending`, the callback then flushed is the finding at the
  first poll after `decide_after`, and `scan status` still says
  `oob-pending`; a default-wait scan whose target queues its callback and
  sends it 0.5 s after the payload (2 s window) ends complete with the
  finding, fails on `findings`, and waits at most window + delay; a
  default-wait scan with no callback (1 s window) ends complete and
  passes; `--oob-wait 30` with a 1 s window stops once the point is
  decided. `World::scan_reply` checks the new rule: `undecided > 0` gives
  exit 3, the `incomplete` gate, `oob-pending` and a `decide_after`;
  otherwise nothing is pending and the exit is 0. Unit: `open_of`,
  `default_wait`. The testbed gains `blind::queued`.

### The ADR's controls (SSRF-01..08) and teapot's blind checks

| Control | Teapot |
| --- | --- |
| SSRF-01: the probe interaction must arrive (a dead collector) | Not as a round. Teapot only reports positives, so a dead collector loses findings and never makes one. `oob status` checks the listener, and a scan that could not collect is incomplete (`oob-unpolled`). |
| SSRF-02: no control interaction (a path that fetches every URL) | Yes: the path-fetch control rides in every payload's carrier and in the query, and has its own request; `path-fetch` (this section). A path that fetches URLs only from the path segments is not covered. |
| SSRF-03: the interaction carries this round's token | Yes: a fresh label per point, check and scan, matched by the server; another project's labels are refused (section 9). |
| SSRF-04: the source is outside the excluded set | Partly: the mint's address (teapot's egress) is excluded and shown as `source-excluded`. No operator list of other excluded sources. (bn-9ys7f: `oob.excluded-sources`, section 17.) |
| SSRF-05: after the send and within the window | Yes: `before-send` (certainly before, by the clock bounds) and `after-window` (`--oob-window`, default 60 s); a point is decided only after its window and the server's storage delay, `pending` until then; the scan's end waits for that (at most `--oob-wait`), and a scan that ends with a point not decided yet is incomplete (`oob-pending`). An interaction within one mint round trip before the send counts as after it. |
| SSRF-06: the session did not drift | No: a blind finding does not claim an authenticated route, and the scan's session handling (logged-out answers) applies to its sends as to any check's. (Built since by bn-3gsw1: section 17.) |
| SSRF-07: an echoed URL is never a finding | Yes: the answer to a payload is never read; only interactions count. |
| SSRF-08: every interaction's original bytes are kept and named | Yes: raw bytes with their SHA-256 (section 9), named in the finding's detail. A truncated head or body is kept as truncated, not refused. |

## 14. As built (bn-3fzd)

Review cr-1hjuov thread th-3uwrjw (health omitted several enforced
limits), and bn-2gse item 3 (store errors in health).

- **One table.** `crates/teapot-oob/src/limits.rs` holds `Bound`: every
  bound the server enforces, with its health name and its scope (always,
  `--https`, `--dns`), made by one macro so the list, the names and the
  scopes cannot drift. `Reached` is one counter per bound, in
  `Shared::reached`. A bound is counted only through `Shared::reach` (or
  `Reached::add`) with its `Bound`, and `/v1/health` renders `Bound::ALL`
  filtered by the listeners that run, so a counted bound always has its
  entry. `per-label` and `store-bytes` keep their persistent store counters
  (`Bound::persistent`). `Counters` and `DnsCounters` now hold only what is
  no bound (unmatched counts, store errors, DNS query and byte counts).
- **No bound left out.** `Bound::value` destructures `Limits`, both
  `ReadLimits` and `DnsLimits` field by field, without `..`: a new field
  fails the build until it is bound, and a field taken but not used is an
  unused variable, which the lints refuse. Constants are checked by the
  unit test `every_constant_is_a_bound_or_says_why_not`: it reads every
  numeric and `Duration` constant in `src/` and fails on one that is neither
  mapped to a `Bound` (with its value checked) nor listed with why it is
  none. The inline 5 s SQLite busy timeout became `store::BUSY_TIMEOUT` so
  the test sees it.
- **Each cause apart.** `http::Request::cut` (`http::Cut`) says which
  bound ended a request: the head's bytes, lines or start line (from the
  codec's `LimitExceeded`), the body's bytes, a chunk extension, the
  trailers (the codec does not say bytes or lines: one entry), or the read
  timeout. A head that never ended because the read timeout passed counts
  only under `read-timeout-ms`; one the peer stopped sending reaches no
  bound. Before, `head-bytes` counted every cut head, by line count and by
  timeout too, and `body-bytes` every cut body. `ReadLimits` gained
  `header_lines`, `start_line_bytes` and `chunk_extension_bytes` (the
  codec's defaults: 256, 16 KiB, 4 KiB), and the body reader now takes the
  listener's limits, so trailers are bounded by its own head limits rather
  than the codec's 64 KiB default. DNS TCP's one timeout counter is now
  `dns-tcp-idle-ms` and `dns-tcp-read-ms`; the UDP reply cut is
  `dns-udp-reply-bytes` or `dns-udp-reply-ratio`, whichever bound was the
  smaller.
- **Newly counted.** The API's head, line, start-line, body, chunk and
  trailer limits, its read and idle timeouts and its TLS handshake (counted
  before authentication, so an unauthenticated request past a limit counts
  too); `api-purpose-bytes` and `api-page-size`; `write-timeout-ms`,
  `linger-ms` and `linger-bytes` on every TCP listener (`Conn::send` returns
  `Unsent`, `Conn::close` the bound that ended it); `https-hello-bytes`
  (`client_hello::Hello::over_limit`); `unmatched-keep-bytes`
  (`Tallied::KeptCut`); `dns-delegation-budget-ms` (a check that used its
  whole budget; `Delegations` takes the `Reached`).
- **Store errors.** `Shared::store_error` counts and logs every failed store
  operation: interaction and handshake writes, unmatched counts, and every
  API request the store fails (`api::failed`, answered `500`). Health shows
  it as `store.errors` (`wire::StoreUse::errors`, `serde(default)`).
- **Not bounds.** Listed in the test with why: wire-format sizes and codes;
  DNS name, label and pointer bounds (malformed, counted as such); the
  delegation check's own lookup bounds (`QUERY_TIMEOUT`, `MAX_TCP_ANSWER`,
  `MAX_SERVERS`: the failure is the check's reason in health);
  start-time checks (`MAX_PEM`, `MAX_DOMAIN`, `ANSWER_EXTRA`,
  `MAX_CLIENT_NAME`); the kernel's listen backlog; the socket read size.
  The API's one request per connection is its design (`Connection: close`),
  not a counted bound.

## 15. As built (bn-2gse)

The follow-ups of bn-gwy8's worker (items 1, 2, 4, 5; item 3 is section 14)
and review cr-1u6ubd thread th-zsr20x (bn-20gbn).

- **`teapot oob unmatched`** (item 1). A front-end command like `client
  list`: `Store::open(dir, false)` and `Store::unmatched_rows`, no API, no
  secret, no engine, nothing written (the test
  `only_the_ledger_and_operator_paths_write` lists it as read only). It
  works while `serve` runs: SQLite is in WAL mode, a reader is not blocked
  by the server's writes, and a lock wait is the 5 s busy timeout. Newest
  first, `--limit` (default 20, 1 to 4096) and `--bytes` (default 256, 1 to
  4096). The first bytes are `slice::escape_ascii`, then bounded: the
  request is the attacker's, and a terminal must never see its control
  bytes. Schema version 5 adds `unmatched.protocol` and
  `unmatched.source_verified`, set by `Store::unmatched` (which now takes the
  `Protocol`; `server::Unmatched` carries it). The table only ever holds
  verified (TCP) sources since version 4, so a new row says `verified`;
  rows kept earlier have both `NULL`, shown as `unknown`, because a version 3
  store kept unverified sources too and nothing says which these were.
- **`--http` and IPv6** (item 2). The lead's call: one address per family.
  Not done: two listeners per role. `Config::http`, the health `listeners`
  entry, the callback URL default, `Shared::http` (the local address of a
  record), the connection cap and the same-address checks all assume one
  address; several would change the pinned health shape. `--http` given
  twice is a usage error (clap refuses a repeated single-value flag), and
  `docs/oob.md` says so. A dual-stack server is a follow-up if a target needs
  it.
- **`teapot oob --help`** (item 4). The noun's summary is now `Catch the
  callbacks of blind payloads`: one short line, as the other nouns have, with
  the verbs on the next line; the rest is in the verbs' own helps.
- **Lint alone** (item 5). `cargo clippy -p teapot-oob` failed in
  `teapot-core`, not in this crate: `Reader::step` calls `count_steps`, a
  no-op without the `count-steps` feature, so `missing_const_for_fn` fired
  when no other crate in the build turned the feature on (a workspace build
  does). The method has an `allow` with the reason. `cargo clippy -p
  teapot-oob --all-targets -- -D warnings` is clean on its own now; the
  `teapot-engine/test-hooks` feature was not needed. Other crates (`teapot`,
  `teapot-engine`) still do not lint clean with `-p` alone; the workspace
  run does.
- **Nested limits** (bn-20gbn, th-zsr20x). The API's body limit (4 KiB on the
  wire) stopped a request before its chunk extension (4 KiB) or its trailers
  (the head's 16 KiB) could pass theirs, so `api-chunk-extension-bytes` and
  `api-trailer-bytes` could never count. Chosen: set the defaults so each cap
  is reachable, not reorder the checks. Reordering would count a cut as the
  inner cause when the body limit ended it, and the entry would not mean
  "this limit was reached". `ReadLimits` has its own `trailer_bytes` (before,
  trailers were bounded by `head_bytes`, through the codec's head limits);
  the body reader gets it as its trailer bound, the head parser keeps
  `head_bytes`. API defaults: extension 1 KiB, trailers 2 KiB, body 4 KiB.
  The interaction listener keeps 4 KiB, 32 KiB and 64 KiB. `ReadLimits::
  unreachable` names a limit that a body limit stops first, and a unit test
  checks both listeners' defaults; the integration tests send one request per
  cause under the defaults and assert that only its own entry counts.
  Checked the same pattern in the other nested pairs: a start line (16 KiB)
  inside the API head (16 KiB) is reached first (tested, 17 KiB start line),
  header lines (256, at least 4 bytes each) are far under both heads,
  `api-purpose-bytes` (128) is far under the body's 4 KiB, `api-page-size`
  is a query value inside the 16 KiB head, and the handshake, read and idle
  timeouts follow one another, not nested.
- **Read-only means read-only** (lead's call, after review). `Store::open`
  migrates, tightens modes and sets WAL, which is right for `serve` and the
  writing client commands but not for a command that only reads. `Store::
  open_read_only` opens with `SQLITE_OPEN_READ_ONLY` and `query_only`,
  runs the same private-store guard as `open` (`private_store`, review th-3on0yf: ownership, links, tightening to 0700 and 0600, the `-wal` and `-shm` files, all before SQLite opens the file; a chmod is no store write), and has no migration path: a
  schema of version 1 to 4 is read as it is (`unmatched_rows` selects NULL for
  the two version 5 columns), a newer one is `StoreError::Newer` (exit 2,
  names the version), version 0 or not ours is `StoreError::Version`. `teapot
  oob unmatched` and `client list` use it; `client add`, `client remove` and
  `serve` keep `open`. The CLI test `read_only_commands_do_not_migrate_an_older_store`
  runs both on a version 4 store that another connection holds open and
  compares the file's bytes, its directory listing and `user_version` before
  and after; it fails with `Store::open`.
  The one guard is `private_store`; `open` and `open_read_only` are the only
  places that call `Connection::open*`, and both call it first. Tests:
  `read_only_commands_tighten_a_loose_store` (CLI),
  `a_read_only_open_runs_the_same_private_store_guard` and
  `a_store_of_another_user_is_refused_by_every_open`.

## 16. As built (bn-gg3q)

The engine binding keeps every field the server gives (the "Not done" of
bn-qmt1 and bn-1at0), `oob mint` returns every callback name, secrets in
replies are typed, and engine-only commands say so in their help.

- **The wire.** `wire::Interaction` carries `no_request`, the new
  `request_unmatched` (both sent only when true) and `source_verified`
  (always sent; `serde(default)`, so an older server's listing reads
  false). `wire::Listed` and `wire::ListedPage` are gone: the store's
  `page()` builds `wire::Page` directly.
- **The SNI proof** (bn-qmt1's open question; **Decision**: keep it). A
  connection whose SNI carries a minted label and whose request carries no
  minted label (`Host` and path) used to leave only an unmatched count, so
  the proof in the SNI was lost. Now the request is still counted
  unmatched, and when the connection ends `handshake_only` writes one row
  under the SNI's label with `request_unmatched`, the request's `Host` in
  `host`, a `note` that says what happened, and every request field and
  the raw export empty. `server::save` returns whether it went the
  unmatched path; `interactions` keeps the first such request's `Host`.
  Server store schema version 6 adds `interactions.request_unmatched`
  (`INTEGER NOT NULL DEFAULT 0`); versions 1 to 5 are migrated in place.
  Test: `a_request_with_no_known_label_after_a_labelled_sni_keeps_the_sni`
  (teapot-oob `tests/domain.rs`).
- **The project store.** Project schema version 18
  (`sql/v18_oob_fields.sql`) adds `oob_labels.callback_host`,
  `callback_https`, `callback_dns` (nullable: absent when the server gives
  none) and `oob_interactions.sni`, `dns_name`, `dns_type`,
  `dns_type_name`, `dns_class`, `dns_transport`, `note`, `no_request`,
  `request_unmatched`, `source_verified`, each with a CHECK on its bounds.
  A version 17 store is migrated: `source_verified` is 1 for `http` and
  `https` rows and 0 for `dns` (the transport was not kept), and
  `no_request` is 1 for an `https` row with no method and no raw bytes.
  `teapot_store::oob::interaction_at` is the one reader of an interaction
  row; the unjudged-labels join used to repeat it. Test: teapot-store
  `tests/schema_v18.rs`.
- **The copy.** `commands/oob.rs::fetched` is the one place that builds an
  `InteractionRow` from a `wire::Interaction`; `collect` (poll) and
  `collect_ours` (the blind checks) both use it. `check_listed` bounds the
  new fields as the store does, so a server that sends more is refused
  (`oob-api-error`, or `oob-interaction-too-large` for a long note) before
  any fetch. Test: teapot CLI `oob_fields.rs`, server row to poll to
  store to show, JSON and text, for each field.
- **The finding.** A blind check's finding carries the interaction's
  fields in `detail.interaction` (`oob_blind::interaction_detail`), and
  when `source_verified` is false, `source_claim`: the source address is a
  claim, not proof.
- **Mint.** `OobLabel` has `callback_host`, `callback_https` and
  `callback_dns`, with no key when the server gives none, stored with the
  label and shown again by `oob show`.
- **Secrets in replies** (**Decision**: structural, not the masker). The
  secret type is `teapot_core::session::Secret` (already there: no
  `Serialize`, no `Display`, a `Debug` that prints a marker, zeroed on
  drop). A reply that issues a secret on purpose holds an `Issued`, made
  only by `Secret::issue_to_reply`. `Issued` serializes as the string, has
  no `Display` (text reads it with `shown()`), and its schema carries
  `x-teapot-issued-secret` and `readOnly`. The setup URL is a `Secret` from
  `setup_listener` to the reply; the oob client secret is one from
  `Store::add_client` to `oob client add`. Guards: compile_fail doctests
  (a `Secret` in a `Serialize` struct, `format!("{s}")`), and teapot-api
  `tests/issued_secrets.rs`: only the `proxy.setup` and `proxy.qr` results
  carry the mark, and `issue_to_reply(` is called only in their handlers
  and in the front end's `oob client add`, once each.
- **Engine-only commands.** `CommandSpec::needs_engine(why)` marks a read
  that only a running engine can answer, or (bn-152oa) a change that only a
  running engine can make. `runs_offline()` is then false,
  so the help says "Read-only; needs a running engine." (or "Changes state;
  needs a running engine.") and `route::select`
  refuses it with `CommandSpec::engine_refusal()`. The offline registry
  registers it with `register_engine_only` (no handler; the same refusal),
  and `offline_registry` fails if one has a handler. Marked: `oob status`,
  `clients attach`, `clients select`, `flows tail`, `intercept queue show`,
  `intercept ws queue show`. `flows tail` with a bad filter and no engine
  is now exit 2 (engine-not-running), not exit 1.
- **Mutating engine commands (bn-152oa).** `flows ws send`, `intercept
  queue resume|drop` and `intercept ws forward|drop|edit` are marked too;
  their offline handlers are gone. The test
  `route::tests::an_offline_handler_is_one_the_front_end_reaches` sorts the
  offline registry against `select` for every command, so a handler the
  front end never reaches (or a command registered to be refused that it
  runs) fails it.
- **Every engine-only command is marked (bn-18t3t).** 28 more commands
  (`flows replay`, `requests send`, `scripts reload|run`, `lua eval`,
  `sessions check`, `authz compare`, `macros record|stop|run|verify`,
  `crawl start|stop`, `leads promote`, `scan start|stop`, `fuzz start|stop`,
  `flows race`, `flows minimise`, `params discover`, `token attack`,
  `proxy setup|qr|capture resume`, `upstream override clear`, `oob mint|poll`)
  carry `needs_engine` and are registered engine-only offline. The same
  test now fails on any command that does not run offline, is not marked,
  and is not one of the three that start an engine (`proxy start`,
  `browser`, `run`). `engine_refusal()` is `None` for an unmarked command,
  so there is no default refusal text; `select` refuses one it cannot run
  with an `internal` error. A command that refuses only some arguments
  (`intercept queue list --wait`, `sessions capture --wait`,
  `token edit --apply`, `api import <URL>`, `doctor --target`) runs offline
  and is not marked.

### Round 2 (review cr-1vg7pc)

- **Bounded by construction** (th-3hyrce, risk high). The server listed
  `method`, `target` and `host` with `String::from_utf8_lossy`, so each
  invalid byte became U+FFFD, three bytes. An unmatched `Host` of 11,000
  bytes of 0xFF after a labelled SNI fits the 32 KiB head, but listed as
  33,000 bytes, past the client's bound on `method + target + host`: every
  `oob poll` stopped at that row with `oob-interaction-too-large` and never
  moved on. **Decision** (lead): the server bounds what it writes; the
  client check stays and fails closed, with no skip-and-advance.
  `wire::escaped` is the one conversion of a target's bytes to listed
  text: `slice::escape_ascii`, as bn-2gse's `oob unmatched` view used
  (that view now calls it), bounded on its output and cut at a whole
  escape. `store::page` passes `method`, `target`, `host`, `sni` and
  `note` through it, each with its own bound, and names each field it cut
  in the new wire field `cut`. The bounds are constants in `wire.rs`
  (`MAX_METHOD_TEXT` 256, `MAX_HOST_TEXT` 8 KiB, `MAX_TARGET_TEXT` the
  rest of `MAX_REQUEST_TEXT` = `MAX_HEAD`, `MAX_SNI_TEXT` 253,
  `MAX_DNS_NAME_TEXT` 1024, `MAX_NOTE_TEXT` 1024, `MAX_SHORT_TEXT` 256),
  and `check_listed` reads the same ones. `MAX_INTERACTION_JSON` is their
  sum as JSON plus the base64 head and body and 4 KiB; a test pins that a
  page of 100 such rows fits `MAX_ANSWER`. The client keeps text that is
  printable ASCII as the server wrote it (`listed_text`), and makes any
  other text safe with `display_safe`, so the server's escapes are not
  escaped twice. Project schema v18 keeps `cut`.
- **Every field built from a target's bytes, and its bound:**
  `method`, `target`, `host` (from the request's bytes; `wire::escaped`
  within their bounds, at every row, old ones too); `sni` (from the
  `ClientHello` through `dns::Name::host`, or rustls's validated name: at
  most 253 host-name bytes, and `wire::escaped` again at listing); the DNS
  name (`dns::Name::presentation`, already escaped, at most 4 x 255 = 1020
  bytes, a constant assertion); `note` (the server's own text with
  labels, `wire::escaped` at listing); `head` and `body` (base64 of at
  most `MAX_HEAD` and `MAX_BODY` bytes); `source` and `local` (socket
  addresses); `received_at`, `id`, `label`, `protocol`, `raw_sha256`,
  `type_name`, `transport` (the server's own fixed forms). The note text
  lost its apostrophe, so its escape is itself.
- **Unknown source** (th-1nz0xr, medium). `wire::Interaction::
  source_verified` is `Option<bool>`, sent always by this server and
  omitted by an older one, which reads as `None`. The project keeps NULL
  (unknown); the v17 backfill is unchanged (http and https 1, dns 0).
  `oob poll` and `oob show` print `unknown` in text, through the new
  `CommandSpec::null_words`; JSON keeps `null`. A blind finding says
  `oob_blind::SOURCE_UNREPORTED` ("source not reported by the server") in
  `source_claim` instead of the UDP text.
- **Tests.** `wire::tests` (the bounds and `escaped`);
  `an_unmatched_host_of_invalid_bytes_is_listed_cut_within_its_bound`
  (teapot-oob); in teapot-engine `commands::oob::tests`,
  `an_unmatched_host_of_0xff_is_listed_cut_within_the_client_bounds`, the
  property test `any_head_within_the_raw_limit_lists_within_the_client_bounds`
  (a real store's `page` against `check_listed` and the JSON bound) and
  `a_page_of_rows_at_every_bound_fits_the_answer_bound`; in the CLI,
  `a_hostile_host_is_collected_cut_and_later_callbacks_still_arrive` and
  `a_listing_without_source_verified_reads_as_unknown`.

## 17. As built (bn-9ys7f)

The follow-ups of bn-76hd's worker: the scourge ADR's remaining controls
for the blind checks.

- **Excluded sources (SSRF-04).** `[oob] excluded-sources` (kebab-case, as
  every key; the ADR writes `excluded_sources`): addresses or
  `ADDRESS/PREFIX` networks, at most `MAX_EXCLUDED_SOURCES` (64). The type
  is `teapot_store::config::oob::SourceNet`: no host bits set, no
  IPv4-mapped IPv6 network (the source is compared in canonical form, so
  the IPv4 form is the one to write). `check_range` reads the list, so a
  bad entry or a longer list fails the config load (`config set` refuses
  it); nothing is skipped. `oob::binding` parses it into
  `Binding::excluded`, and each label's `Blind::excluded` keeps it when it
  is minted, as the label keeps its egress: a verdict depends only on the
  label's row, and a later change of the list judges no old label again.
  **Decision:** kept with the label, not read at the verdict.
- **One exclusion rule.** `oob_blind::exclusion` is the only place the
  verdict reads a source address. It returns `Unread` (the source or the
  egress does not read: `unknown-source`), `Outside`, `Excluded(by)` or
  `Claimed(by)`, `by` being `Egress` or `Listed`. `verdict` gives
  `Verdict::SourceExcluded(by)` for `Excluded` (store word
  `source-excluded` for both); the tally sets `same_egress` and counts
  `excluded_egress` for `Egress`, and counts `excluded_listed` for
  `Listed`; each warning names its own count (review th-lhkt6i: the
  same-egress warning said `source_excluded`, which counted both); advice
  `oob-excluded-source`.
- **Verified sources only (bn-1at0's `source_verified` in the verdict).**
  `exclusion` excludes only when `source_verified` is `Some(true)`. An
  unverified (UDP) or unreported (`None`) source that names an excluded
  address is `Claimed`: judged as from elsewhere, so a datagram that
  forges teapot's egress as its source cannot hide a callback. A finding
  from it says `source_claim` (bn-gg3q) and `excluded_claim` (`egress` or
  `excluded-sources`). Every read of a source, and how it is covered:
  - `oob_blind::exclusion` (the verdict, rule 6): verified only, as above.
  - `oob_blind::record` (the finding's detail) and `doubt_late` (the
    doubt's `source`): display only.
  - `commands::oob::fetched`, `oob poll` and `oob show`: copy and display.
  - The control: `store::called` reads no source. Any interaction of a
    control label, from any source, verified or not, makes the point
    `path-fetch`. That direction never makes a finding, so there is no
    exclusion to fail open; there was no own-egress match on the control
    to cover.
  - The egress itself is the TCP peer of the mint request (verified by
    the connection).
  - Server side (`teapot-oob`): the unmatched table keeps verified sources
    only (bn-1at0), and the DNS per-source rate limit is not a verdict.
- **Late control.** Store v19 (`sql/v19_oob_doubt.sql`) adds
  `findings.doubt`, a JSON object (`reason`, `at`, `interaction`, `label`,
  `source`, `source_verified`) whose CHECK allows only `control-late`.
  At the end of each batch (200 rows), `settle` calls `doubt_late` once
  for each control the batch judged called (`control` verdicts written in
  it). The batch keeps, per control, only the doubt its first call gives
  (`LateControls`: the label, the interaction's id, time and source; at
  most 603 bytes of text, never a head or body), so a pass holds at most
  one batch of them, 120,600 bytes, however many controls are called.
  Review th-2581tl: round 2 kept each control's whole first interaction
  until the pass ended (3,000 controls with 96 KiB callbacks: over 281
  MiB); test `a_batch_keeps_a_small_record_per_called_control`.
  `doubt_late` runs
  `store::doubt_controlled` in one write transaction. Its first call for
  a control claims it (`oob_labels.late_checked_ns`), reads the findings
  of the control's points through the `oob_labels_control` index (on
  `json_extract(blind, '$.control')`) and `oob_verdicts_label`, and marks
  each with `teapot_store::findings::mark_doubt`, which keeps a first
  doubt. Every later call finds the claim and does no search: once a
  control is called, its points make no new finding (path-fetch), so one
  search finds them all. Review th-1u58og: 1,000 callbacks to one
  control in a project with 10,000 earlier labels did 1,000 full scans;
  now one indexed search (test
  `a_controls_late_check_searches_once_and_only_its_own_points`). A
  finding is recorded only after a whole listing found its control
  uncalled (bn-76hd), so a control judged later was called after the
  finding. Nothing else changes: the verdict, the state, the severity and
  every gate. `OobBlind` counts `doubted` and lists `doubted_ids`, with
  the advice `oob-control-late`; `ScanFindings::doubtful` lists the
  scan's findings that carry a doubt; `findings show` (JSON `doubt`, a
  `doubt` line in text) and the exports (JSON, SARIF properties, a
  Markdown line) show it. **Decision** (lead): doubt is information, not
  a pass; a doubtful finding still fails `--fail-on`.
- **Mint time.** One server time cannot narrow the bounds: with `s` taken
  anywhere between the request's arrival and the answer, the bounds are
  `s - asked` and `s - answered`, which always differ by the round trip.
  So the mint answer gives two more (`wire::Minted::received_at`, the
  request's first byte, `http::Request::started`, and `answered_at`, taken
  after the store write), and the label keeps them (`arrived_ns`,
  `replied_ns`, store v19). `most_ahead` is `arrived - asked + 1 µs`,
  `least_ahead` is `replied - answered`: the spread is the round trip
  less the server's work (`replied - arrived`). The rest of bn-76hd's
  clock rule stands: `before-send` reads the least, the window's end the
  most, `decide_after` adds the spread. A blind label needs both times
  (`oob-no-egress` names them now), and `oob_blind::mint_times_fit`
  refuses times that do not fit (arrival after the mint or the answer, or
  more server time than round trip, past the rounding): such times would
  narrow the bounds past what holds. A v18 label takes its one server time
  as both, which gives the bounds it had.
- **Session drift (SSRF-06): not done here; built by bn-3gsw1.** The
  ADR asks for an identity probe before (I1) and after (I2) the stimulus,
  by the acting principal, and calls a round invalid when they differ
  (`SESSION_DRIFT`). bn-9ys7f found no identity probe in teapot and left
  it for a bone. As built (bn-3gsw1):
  - **Where it is declared.** On the session, beside the page `sessions
    check` asks: `[sessions.<name>] probe` (bn-oy72) and `principal = {
    from, expr }`, a macro step's extract rule without its variable
    (`teapot_core::session::PrincipalRule`: `ExtractFrom`, checked by
    `macros::check_expr`, read where `correlate::extract_value` reads by
    its exact form `correlate::extract_exact`). No second extraction
    language. **Decision** (worker): the session config, not `[oob]`: the
    probe belongs to the identity, and every scan that sends as the
    session gets it. `principal` without `probe` fails the config load.
    `config set` refuses every session key (secret-in-config), so it is
    written in `config.toml`.
  - **When: a bracket per send** (review cr-38xho4 round 1, th-2gopp4;
    **decision**, lead). Round 1 probed once at the scan's start and once
    at its end, so a switch to bob and back between them (alice, bob,
    alice) left a finding sent as bob clean. Now every send that carries
    a label (a payload, and the run's path-fetch control) is bracketed in
    `lua::ops::check::send_message`: `oob_identity::before` before its
    admission and `oob_identity::after` right after it was sent, both
    through `job_send::send` (now with an optional parent): admitted in
    the job, `follow = 0`, tag `identity-probe`. The probe before uses
    the default options (a logged-out session logs in, as the send would);
    the probe after uses `probe()` (never logs in, so a logout the send
    made shows). The job's lane (`oob_identity::Lane`, held with its label
    cache, `oob_blind::set_lane`/`with_lane`) keeps the reading after the
    last send with the job's admission count then (`JobRef::admissions`,
    a new `Account::admitted`): the next send shares it as its reading
    before when it read a name, nothing of the job was in flight when it
    was taken and nothing was admitted since; so N sends in a row cost
    N+1 probes, and a send beside others gets its own. **The limit**
    (docs/oob.md): a switch and back inside one bracket: the send's own
    round trip with one send at a time, and with sends at once whatever
    other sends of the scan do inside it.
  - **What is judged** (`oob_identity::judge`): a challenge, a
    logged-out answer (the session's rule; `job_send::Answer::logged_out`
    is new), a status that is not 2xx, or no answer is `failed`; a rule
    that finds nothing, an empty value or a JSON `null` is `unread`; else
    `read`. **Exact and typed** (th-2rs0i0, decision, lead): the reading
    is `correlate::Exact`, the bytes the rule reads and a type tag (text,
    or the JSON string, number, bool, array, object). Nothing is trimmed;
    a JSON pointer walks the document's raw values (`serde_json`
    `RawValue`, as `Value::pointer` walks it: the last of a repeated key,
    no `+` or leading zero in an index), so a number is its own text and
    never a float; a string is decoded; a header and a cookie value are
    the bytes as sent; a `regex` reads nothing from a body that is not
    UTF-8. **No truncation** (th-2jskwk, decision, lead): it is kept as
    `session::principal_digest`, the full SHA-256 of a fixed prefix, the
    scan job (8 bytes), the tag (1 byte), the length (8 bytes) and the
    bytes, compared whole; the job keeps two scans' digests apart. No
    finding, export, reply or log holds a name or a digest.
  - **Store v22** (`sql/v22_oob_identity.sql`): `oob_sends.identity`, the
    send's bracket as JSON (`oob::Bracket`: session, `before`, `after`,
    each an `IdentityProbe`: outcome, digest, why, status, flow, at),
    written by `oob_blind::record_send` in the write that records the
    send (`oob::bracket_send`, once), so a send of a job with a probe is
    never recorded without one. `findings.doubt`'s CHECK takes
    `session-drift`, `identity-probe-failed`, `identity-unread`; the
    column is made again by add, copy, `DROP COLUMN`, rename (nothing
    refers to it; the table and its foreign keys stay). `Doubt` gains
    `identity` (`IdentityDoubt`: session, probe `before` or `after`, why,
    the send's flow, the probe's flow); its control fields are empty for
    an identity doubt. (Round 1's per-job `oob_identity` table is gone;
    it was never released.) Numbered v22, after bn-25qzi's v21.
  - **The doubt** (`Bracket::doubt`): the probe before failed or read no
    name, then the probe after, then two digests that differ.
    `oob::label_doubt` gives a label's finding the first doubt of its
    sends' brackets, in the order they were written. **One judge path**
    (decision, lead, after bn-25qzi): `oob::judge`, the one place a
    verdict and its doubts are written, marks a verdict's finding with
    that doubt first, then with its control's (`doubt_finding`), in the
    caller's transaction: for a finding, the `record_linked` write that
    records the finding (`oob_blind::record`), so the finding, its verdict
    and every doubt it gets are one write. It returns `oob::Judged`
    (`doubted`: the late-control marks; `identity`: the identity mark),
    which the poll's tally counts apart. A finding keeps its first doubt:
    an identity doubt is known when the finding is decided, so a late
    control's doubt does not replace it. A send recorded before v22 has no bracket and gives none.
  - **Said.** `ScanOob::identity` (`ScanOobIdentity`: session, `state`
    `unchecked`, `pending`, `unsent`, `same` or the first doubt, `why`,
    and `brackets`, `doubted`, `probes`). Advice `oob-drift-unchecked`
    (a named session with no probe, once; nothing for no session) and
    `oob-identity-doubt` (the doubt, once per scan; a poll counts
    `identity_doubted`/`identity_doubted_ids`). `findings show`, the JSON,
    SARIF and Markdown exports show the identity doubt; the exports scrub
    its `why`.
  - **Tests.** Core `session::principal::tests` (`"alice"` and `" alice
    "`, `1` and `"1"`, a number past 2^53, the reviewer's two names whose
    8-digit fingerprints are equal, the job salt, untrimmed header and
    cookie); store `schema_v22.rs` (the upgrade keeps a doubt and its
    finding's evidence and gives an old send no bracket, the reasons, one
    bracket per send, a label's first doubt, each case); engine
    `oob_identity::tests` (`judge`, the three pairs as a drift, the
    advice); CLI (`oob_blind.rs`, testbed `/app/me/identity` and the new
    `/app/blind/fetchflip`, which gives the caller's session to bob after
    a fetch and back to alice on the next request): alice, bob, alice
    gives the fetching send `session-drift` though the first and last
    readings are equal, still fails `--fail-on`, and no view or log holds
    a name or a digest; no switch gives `same`, no doubt and N+1 probes
    for N sends, each shared; a 404 probe page gives
    `identity-probe-failed` from the probe before, two probes a send; a
    session with no `principal` gives `unchecked` and one advice, and no
    session gives no part.
  - **bn-9ys7f's two e2e tests** (bn-76hd round 2):
    `a_point_whose_control_has_no_place_sends_no_payload_and_the_scan_says_so`
    (a JSON array body: the label is minted, no payload is sent or
    recorded, `uncontrolled` and `oob-uncontrolled`, no finding) and
    `only_an_unfiltered_poll_decides_a_pending_point` (after the decide
    time, polls with `--label` and with `--since` record nothing; the next
    plain poll records the finding).
- **Tests.** Unit (`oob_blind::tests`): a listed network excluded like
  the egress; an unverified or unreported source never excludes, the
  clock still applies; the two server times narrow the spread, the decide
  time, `before-send` and the window's end; `mint_times_fit`.
  `teapot-store`: `config::oob` (`SourceNet`, the bound, the load error),
  `schema_v19.rs` (the backfill, the doubt's first value and CHECK).
  `teapot-oob` `serve.rs`: the mint answer's two times in order. CLI
  (`oob_blind.rs`, 1 s windows): an excluded network gives
  `source-excluded` and no finding, a bad list is refused, the list is
  kept with the label, and without it the same callback is the finding;
  a UDP query from teapot's own address is the finding with
  `excluded_claim` `egress` while its TCP fetch is `source-excluded`; a
  control flushed after the finding marks it doubtful, shown by `findings
  show`, the three exports and the poll's tally, and a later scan with
  `--fail-on high` still fails on it and lists it doubtful; the scan's
  `decide_after` is the first send plus the narrowed spread, the window
  and the delay, sooner than the one-time rule by the server's work.

### The ADR's controls after bn-9ys7f

| Control | Teapot |
| --- | --- |
| SSRF-04 | Yes: teapot's egress and `oob.excluded-sources`, verified sources only. |
| SSRF-05 | Yes, with bounds narrowed by the server's work on the mint. |
| SSRF-06 | Yes since bn-3gsw1: the session's identity probe, a bracket per send (above). |
| SSRF-02 | Yes; a control called after the finding now marks it doubtful. |

## 18. As built (bn-bpe4)

Scourge's follow-ups for the blind checks, with the lead's design calls.

- **Send time.** The lower bound of a label's send window is when the
  sender finished writing the request that carried it, not when the send
  was admitted (admission came before a login, a connect and the write).
  One mechanism: `replay::Send::written` holds a `WriteClock` (a shared
  cell). The sender reports each attempt to it in `replay::send`
  (`Attempt`, armed before the exchange, so a dropped or failed attempt
  reports a part write): `Written::Whole(at)` when the whole request went
  out, `Part` when some of it did or the transport does not count bytes,
  `Nothing` when none did. The first report other than `Nothing` sticks,
  so a retry (relogin, unknown outcome, challenge, clearance: each clones
  the `Send` and so shares the cell) never moves it. HTTP/1.1: `Whole` at
  `sent_at` when no write failed and every prepared byte was written.
  HTTP/2: `Whole` at the time the stream's body was done
  (`h2::upstream::Sent::body_done_at`, stamped by `WireRecorder` with the
  engine clock), only when the stream's opening was counted. The
  impersonating transport counts no bytes (`wire_unknown`), so its sends
  are `Part`: unknown. The redirect leg of a `follow` reports nothing (it
  carries no new payload).
  `check::send_message` gives a clock to every send of `Kind::Payload` or
  `Kind::Control` and records the send with `whole_at` after the hop
  (`record_carried`). The paths that carry a blind label, all through
  `send_message`: a payload sent direct; a payload through a macro's link
  (`via_link`, `Kind::Payload`); the control's own request direct
  (`control_first`, `Kind::Control`); the control through a link. Not
  recorded, as before: a link's control-phase resend (`Kind::Baseline`)
  and timing probes; neither carries the label as a payload.
  Store v20 (`sql/v20_oob_write_time.sql`): `oob_sends.written_ns`
  (NULL when unknown; a v19 row takes its `sent_ns`, the bound it had),
  and `sent_ns` is the write time when known, else the record time.
  **Decision** (lead): an unknown write time fails closed. `verdict` gives
  `write-unknown` (rule 3, after `no-send`, before `no-control`):
  inconclusive, never a finding; `OobBlind::write_unknown` counts it.
  `oob_blind::first_write` is the one reader (`NoSend`, `Unknown`,
  `At(ns)`); `decide_after` needs `At`. Lab test
  `a_send_reports_when_it_wrote_its_request_whole_whatever_ran_first`
  (relogin retry, expiry, a peer that drops after the write); CLI test
  `many_callbacks_...` checks the finding's `sent.at` is not before its
  evidence flow's request began. With admission time it failed: the send
  was recorded 0.76 ms before its request started.
- **Name callbacks end to end.** The testbed's `/app/blind/resolve` looks
  up the host name of `url` (a URL or a bare name) as a recursive resolver
  asks an authoritative server: a varying id, RD clear, an EDNS0 OPT
  record (1232 bytes), the name in 0x20 mixed case; it fetches nothing.
  CLI test `a_resolvers_query_for_the_labels_name_is_the_finding_and_its_source_is_a_claim`:
  `ssrf.oob` there gives one finding from two DNS queries over UDP
  (`A`), the name as asked (mixed case), `source_verified` false and a
  `source_claim` (bn-9ys7f).
- **The label cache of a scan job.** `oob_blind::begin(job, window)`
  makes the job's cache entry and returns `JobLabels`, which removes it on
  drop. `scan::run` holds it for the job, so the entry goes however the
  run ends: done, failed, cancelled (the future dropped) or panicked.
  `label_for` never makes an entry: a job with none gets the refusal
  `oob-no-scan` (also when the entry goes during a mint).
  `forget` is gone. Unit test
  `a_scan_jobs_label_cache_goes_however_the_run_ends` covers the four
  exits. The class: process-wide maps keyed by job.
  `lua::payload::PAYLOAD_JOBS` already has its drop guard (`Marked`);
  `lua::ops::check::CALLS` holds active calls. `scan::run::LIVE` and the
  crawl's `LIVE` are removed only on the normal end (`Live::unregister`):
  the same class, left as a follow-up.
- **The oob part.** `commands::scan::blind_checks`: the part is there only
  when the scan selects a blind check. With `[oob]`, a planned one gives
  `ready`. Without `[oob]`, a `--checks` that selects one keeps
  `not-configured` with the `oob-not-planned` advice, and the meaning is
  unchanged: the blind checks did not run, which does not make the scan
  incomplete. Without `[oob]` and with no `--checks`, the profile's blind
  checks leave the plan with no part and no advice: the scan never asked
  for them. **Decision** (worker): "selects" means `--checks` names one;
  a profile default does not. Snapshots `m5_guide` (`scan.*-json`) lost
  the not-configured part.
- **Many callbacks for one label.** They merge into one finding, as
  before; now the detail says so. `interactions` keeps the first
  `KEPT_INTERACTIONS` (8) judged and `interaction_count` counts all.
  `interaction_detail` cuts each text field to its own bound in bytes as
  written in JSON (`json_cut`): target, host, SNI, note and DNS name 256,
  the rest smaller, each named in `shortened`. One entry is at most
  `MAX_KEPT_BYTES` (4096), so the list is at most 32 KiB, half of
  `findings::MAX_JSON` (a compile-time assertion). `settle` adds each later
  finding interaction in the same write as its verdict
  (`store::keep_interaction`), cleaned by the recorder's cleaner
  (`Recorder::clean_detail`), so an interaction counts once (the verdict's
  primary key) and is scrubbed like the rest. A v19 detail's single
  `interaction` becomes a list of it. `findings show` (a `Callbacks`
  section), JSON and SARIF (`properties.callbacks`) and Markdown (a
  `Callbacks:` line and one line per kept one) show it.
- **Fixed on the way.** CLI test
  `kill::a_full_disk_stops_capture_and_the_proxy_keeps_relaying` ran its
  engine under `ulimit -f 2048` (1 MiB). A fresh project's write-ahead log
  already reached 1,042,392 bytes at v19 (6 KB of room); v20's table
  rebuild adds 41 KB and the engine could not start. It now runs under
  4096 blocks (2 MiB), which leaves room for later migrations.

### Round 2 (review cr-2vs52l)

- **Scrub, then cut (th-zpzef8, risk:high).** Round 1 cut each kept field
  to its bound before the recorder's cleaner saw it. A target padded so
  its URL password ends at the 256th byte lost the `@` to the cut, and
  the redactor, which needs the `@`, left the password in the detail and
  every export; the first callback and the later ones alike.
  **Decision** (lead): redact first, then cut, in one function.
  `oob_blind::kept_text` makes every kept field: a value over
  `SCRUB_WHOLE` (16 KiB, four times the cleaner's string bound) is
  withheld whole (`WITHHELD`); otherwise it is scrubbed whole with the
  recorder's redactor (`Recorder::scrub_text`, `Cleaner::scrub`, the
  rules `clean_detail` uses), and only the scrubbed text is cut
  (`json_cut`). A result that scrubbing again would change is withheld
  too, so the later `clean_detail` leaves each kept field as it is and
  the entry bound holds. `interaction_detail` takes the scrubber; `record`
  (the first callback) and `settle` (the later ones) pass the recorder's.
- **Every cut before a scrub in the oob code, and what it does now:**
  - `interaction_detail`: all 14 text fields (id, protocol, source,
    received_at, method, target, host, raw_sha256, SNI, DNS name, type and
    transport, note, the server's `cut` names) go through `kept_text`.
  - `commands::oob::fetched` clipped the listed time, protocol, source and
    local address to their column bounds (64, 16, 64, 64 characters)
    before anything read them. `check_listed` now refuses a longer one
    (`oob-interaction-too-large`), before anything is fetched, and
    `fetched` keeps each whole. The server writes an address as
    `ip:port` (at most 47 characters) and the time is RFC 3339, so a
    real row is never refused.
  - `oob_blind::cut` (a check's title, description, remediation; the
    inconclusive list's endpoint and point), the label's point and the
    mint's purpose use `cut_for_message`, which withholds a text with
    anything a credential hides in whole: no cut before a scrub.
  - `shortened` holds field names only. `Callbacks::line` (Markdown,
    `findings show`) shows the id, protocol, DNS question, source and
    time, as kept; `code` and `wrap` cut nothing. The doubt's `source`
    is copied whole. `store::keep_interaction` stores the entry as given.
  - bn-s7kt3: the rule is now the cleaner's one rule,
    `findings::clean::kept`, and `kept_text` calls it. Every finding
    and lead text goes through it (`Cleaner::text`): a text over four
    times its bound is withheld whole, never cut roughly first.
- **Tests.** Unit: the reviewer's padding (`@` and `%40`) masks the
  password, and the entry is final under a second cleaning; a field over
  `SCRUB_WHOLE` is withheld; a proptest puts a URL password or an AWS key
  after 0 to 399 filler characters (`x`, `"`, a control character, `é`,
  space) in the target, host, note, SNI, method or DNS name, and no
  4-byte piece of the secret is in the kept field. `check_listed` refuses
  a time, protocol or address past its column. CLI:
  `a_callback_credential_at_the_cut_bound_is_in_no_view_of_the_finding`
  with the testbed's `/app/blind/fetchcred`, which calls back twice with
  a password of its own at the 256th byte (`@`, then `%40`): neither is in
  the stored detail, `findings show` (JSON and text) or the three
  exports. With round 1's order (cut, then scrub) the three unit tests
  and the CLI test fail (proptest's smallest case: 236 spaces before the
  URL in the target).

## 19. As built (bn-25qzi)

A late control's doubt is derived from the store, so neither a crash nor
a settle in another process can leave a finding undoubted. bn-9ys7f
claimed a control and searched its findings in a write after the
control's verdict, and wrote a finding and its verdict in two writes.
Two gaps: a process that stopped after the control's verdict never
searched (a later poll found nothing left to judge), and a finding whose
verdict another settle wrote after the search was never found.

- **One rule, one place.** `teapot_store::oob::judge` writes every
  verdict, in the caller's transaction, with the doubt it implies. A
  `control` verdict decides the control's doubt source when it has none
  (`oob_labels.doubt_source`, store v21: this, the first, `control`
  interaction) and marks the findings of the control's points
  (`doubt_controlled`, claimed once by `late_checked_ns`). A verdict that
  names a finding marks it when its point's control has a source
  (`doubt_finding`). The doubt is built from the source's interaction
  (`control_doubt`), not carried by the settle. SQLite runs one write at
  a time, so the later of the two writes sees the earlier, in any order
  and from any process. `insert_verdict` is `judge` without the marked
  list.
- **Bounded by construction** (review th-2qfx3s). Round 1 read the
  control's first `control` interaction from its verdicts on every later
  verdict: a scan and sort of the control's whole history, so 100,000
  callbacks to one control made a poll quadratic. Now the doubt is
  decided once, and every statement of a verdict's doubt besides the one
  search per control reads or writes one row by its key (`KEYED`). Tests:
  `the_doubts_statements_read_by_key_and_the_unsearched_by_their_index`
  (query plans) and
  `a_controls_later_verdicts_cost_the_same_however_many_callbacks_came`
  (the keyed statements' VM steps for a later control verdict and a
  finding verdict are the same after 10,000 callbacks as after one).
- **The finding and its verdict are one write.**
  `teapot_store::findings::record_then` runs a step in the finding's
  transaction; `Recorder::record_linked` takes it, and the blind check's
  `record` writes the verdict (`judge`) and keeps the interaction there.
  A verdict another settle wrote first undoes the finding's write: before,
  the finding was merged (its `seen_count` grew) and left with no verdict.
- **The settle's own check.** `settle` first runs `doubt_unclaimed`: the
  controls of its jobs on its server with a source and no claim
  (`store::unclaimed_controls`, through the partial index
  `oob_labels_unpropagated`, which holds only them). Review th-3ap2ir: it
  reads first and asks for the writer only when there is one, so a poll
  with capture stopped and nothing to recover answers as before (CLI test
  `a_poll_with_capture_stopped_and_nothing_to_recover_answers_empty`).
  Review th-1omtp1: one settle searches at most `BATCH` (200) controls;
  the rest stay in the store and the next settle goes on (test
  `the_search_of_unsearched_controls_goes_on_past_its_cap`). With the
  writes above, only a store an older build left has such controls. A
  poll reports the tally when it marked a finding, even with nothing
  judged.
- **Store v21** (`sql/v21_oob_doubt_source.sql`): `doubt_source`, filled
  in the migration from each control's earliest `control` verdict (by
  arrival, then id) in one pass, and the index. **Decision** (lead): claims
  stay. A v20 control that was claimed was searched; a finding a v20 race
  missed after that search is not marked by the upgrade.
- **Removed.** `LateControls` and `doubt_late`: the batch keeps nothing
  per control now (review th-2581tl's bound is moot), and its test went
  with it.
- **Tests.** Store (`tests/oob_late_control.rs`, two connections on one
  file): the finding written after another settle judged its control;
  the control judged after the finding; two threads racing on 40 points.
  `tests/schema_v21.rs`: a v20 project upgrades; a claimed control keeps
  its claim and takes its earliest callback as source; an unclaimed one
  is listed, searched and its finding marked once. CLI
  `a_control_judged_before_a_crash_still_marks_the_finding_at_the_next_poll`:
  a real scan and poll, then the store as a v20 crash leaves it after
  the upgrade (a source, no claim, no doubt); the next poll marks the
  finding with the first doubt, judging nothing. On main the store and
  CLI tests fail.

## 20. As built (bn-2xo4j)

Three blind CLI tests failed only under a loaded `just check`: a DNS
callback not a finding, a finding that counted one of its two callbacks,
and a gated rescan that found nothing. All three were `before-send`
verdicts on genuine callbacks, not callbacks outside the window.

- **Cause.** bn-bpe4 read a send's write time after the write: HTTP/1.1
  after the last piece was written and the flush returned
  (`replay::send`, `sent_at`), HTTP/2 after the frame that ended the
  stream was written (`WireRecorder`). The fixtures call back while they
  handle the request, before they answer, so a callback can reach the
  server before the engine's task runs again after its write. On a loaded
  machine that gap passed the least clock bound (`replied - answered` of
  the mint, a few ms), and the callback was certainly "before" the send.
  The cut-bound failure kept the second (`%40`) callback: the first was
  the `before-send` one. A stress run (`--stress-count 20 -j 32`, 48 CPU
  hogs) failed 3 of 520 test runs before, all `before-send`.
- **Fix (round 2, review cr-2z6m5q th-fgv1yb).** A send has a write
  interval on the engine's clock (`replay::WriteSpan`, reported through
  `WriteClock` as `Written::Whole(span)`): `began`, read before the
  write (HTTP/1.1 just before the first piece, `began_at`; HTTP/2 at the
  attempt of the frame that opens the stream, `h2::upstream::Sent::began_at`),
  and `finished`, read after it, what bn-bpe4 had (HTTP/1.1 after the last
  piece and the flush, `sent_at`; HTTP/2 when the frame that ended the
  stream was written, `Sent::body_done_at`). Both are set only when the
  request went out whole, and HTTP/2 gives both or neither. `began` is the
  `before-send` bound: no peer held a byte of the request before it, so no
  callback the request caused is before it. `finished` opens the window
  (`after-window`, `decide_after`): the request was whole at the peer by
  then, so a slow write does not use the window up. One time cannot
  serve both (round 1 used `began` for both, and a 2 s write with
  `--oob-window 1` judged a callback right after the body `after-window`).
  `oob_blind::first_write` gives `WriteSpan { began, finished }`, the
  earliest of each over the label's sends, or `Unknown` when any send
  lacks either: one is never taken for the other. A finding's evidence is
  the sends whose write began before the callback may have come; its
  `sent` gives `at` (the finish, as before) and `began`.
- **Store v23** (`sql/v23_oob_write_began.sql`): `oob_sends.began_ns`
  beside `written_ns` (v20, the finish), read by `oob::sends` into
  `SendRow::began_ns`. **Decision** (lead, review cr-2z6m5q round 2,
  th-2armh4, superseding round 2's "a send recorded before is
  `write-unknown`", which lost a pending finding at the upgrade): the
  migration copies `written_ns` into `began_ns` for every send that has
  one. That is the bound v22 judged by (before-send against the finish),
  so a label pending at the upgrade is judged as before it. A send with
  no `written_ns` stays NULL in both. There is no runtime fallback: every
  row has both times or neither, a table CHECK `((began_ns IS NULL) =
  (written_ns IS NULL))` says so, and the verdict keeps one rule (a row
  missing either time is `write-unknown`). SQLite cannot add a table
  CHECK with `ALTER TABLE`, so v23 rebuilds `oob_sends` (same columns,
  order and constraints as v22, `began_ns` last) and copies the rows.
- **Not bn-25qzi's undo.** `store::judge` undoes a finding's write only
  when the same interaction already has a verdict (`ON CONFLICT
  (interaction)`), which the other settle wrote with its own count in
  the same transaction. No count is lost there; every failing run showed
  the missing callback as `before-send`.
- **Tests.** Lab `replay::a_sends_write_time_is_read_before_its_first_byte_not_after_its_last`:
  the engine's end stalls 1 s mid-request; the write began no later than
  the peer's first byte (on main it is 1 s after) and finished no earlier
  than the peer had the request. Lab
  `replay::a_callback_right_after_a_slow_write_is_within_a_one_second_window`
  (the reviewer's reproducer): a 2 s stall mid-request, a callback 50 ms
  after the peer had the whole request, `--oob-window 1`: through the
  real sender, `WriteSpan::of` and `verdict`, a finding (round 1:
  `after-window`); a callback before the first byte is `before-send`.
  Unit `oob_blind`: `the_write_began_bounds_before_send_and_the_window_runs_from_its_end`
  (both bounds, the window's last nanosecond, `decide_after` from the
  finish) and `a_send_with_half_a_write_interval_makes_no_finding`. Unit
  `h2::upstream::write_time_tests`: the begin is the clock's reading at
  the opening frame's attempt, the finish at the end frame's write.
  `m4_outcomes` bn-bpe4 test: the dropped send began after its start and
  finished when its flow says it was written. Store `tests/schema_v23.rs`:
  a v22 project upgrades once, a send with a finish begins at it and one
  without has neither; a send with only one time is refused (raw SQL and
  `insert_send`); a new send keeps both. Unit
  `oob_blind::a_v22_send_pending_at_the_upgrade_is_judged_as_before_it`
  (the reviewer's round-2 reproducer): a v22 project with a send at 200 s
  and a callback at 206 s, window 60 s, upgraded and read back through
  the store: one finding (round 2's migration: `write-unknown`).
- **The CLI tests, as a class.** Each test that decides at the scan's end
  uses `DECIDE_AT_END` (`--oob-window 3 --oob-wait 30`): the fixtures call
  back within milliseconds, so the window is never what they judge, and
  the wait only bounds the end, which stops once the points can be
  decided. `a_callback_after_the_window_is_no_finding` (the window under
  test) waits until the window has closed by the label's own times
  (first send + the mint's most-ahead + window) instead of a fixed 2 s.
  `a_scan_that_ends_before_its_window_closes_...` flushes its queued
  callback right after the scan, not after four more commands. After: 20
  stress runs under the same load, 0 of 520 failed.
