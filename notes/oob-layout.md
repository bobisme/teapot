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
| Raw bytes exportable, byte-exact and digest-stable | `teapot oob export ID --raw` and `/v1/interactions/ID/raw` |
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
