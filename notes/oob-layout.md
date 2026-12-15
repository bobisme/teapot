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
  match the certificate. ring, TLS 1.2 and 1.3, `http/1.1`. The connection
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
- **Not done.** The scourge ADR's path-fetch control (a second label sent
  where a fetch of any URL would also call it) is not built, so a target
  that fetches every URL it is given is reported. A callback is not bounded
  by a window after the send. Template engines without a fetching
  construct are left out of `ssti.oob`.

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
  included: the largest hello rustls 0.23.46 accepts (it buffers at most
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
  before). An SNI that is no minted label under the domain writes nothing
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
  `wire::Interaction` and showing it in the project is a follow-up.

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
  here).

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
