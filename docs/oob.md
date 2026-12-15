# The out-of-band interaction server

Blind server-side request forgery, blind XXE and blind command injection show
only when the target calls out. `teapot oob serve` is the place it calls. It
records every request that carries a label it minted, with the raw bytes and
their SHA-256, and gives them to the client that minted the label.

There is no default public server. A payload host name or URL tells its
owner which target is being tested, so you run your own on a host you
control.

What ships now (bn-gwy8): the HTTP interaction listener, the store, the
clients and labels, and the pinned API. The engine binding (`[oob]` in a
project, `teapot oob status`, `mint`, `poll`, `export`) is bn-a4rr. DNS, label
host names and an HTTPS interaction listener are bn-bze7. The design is
[notes/oob-layout.md](../notes/oob-layout.md).

## Run it

Run the server on a host the targets can reach, outside any worker's network
namespace. Never run it under playpen: it receives connections, it is not a
destination.

1. Make a client for each project. The secret is printed once:
   `teapot oob client add verifier --data /srv/oob`, then
   `teapot oob client add explorer --data /srv/oob`.
2. Serve. The targets reach `--http`, the clients reach `--api`:
   `teapot oob serve --data /srv/oob --http 0.0.0.0:80 --api
   203.0.113.5:8443 --public-http http://203.0.113.5`.

`serve` runs in the foreground until Ctrl-C or SIGTERM. It prints the data
directory, both listeners with their address class (`loopback`, `private`,
`public` or `wildcard`), the API pin and the callback URL shape. Add `--json`
for one JSON object instead.

These commands never start or reach an engine, and need no project.

## Flags

| Flag | Meaning |
| --- | --- |
| `--data DIR` | The data directory. Default: the state directory's `oob/` (`$XDG_STATE_HOME/teapot/oob`). It is made mode 0700, and its files are 0600. |
| `--http ADDR:PORT` | The interaction listener, plain HTTP. Required, no default. A wildcard is taken only when written out (`0.0.0.0:80`, `[::]:80`). An IPv6 address listens on IPv6 only. |
| `--api ADDR:PORT` | The API listener, HTTPS only. Required. It must differ from `--http`. |
| `--public-http URL` | The base of the callback URLs, `http://HOST[:PORT]` with no path. Without it the bound `--http` address is used and `serve` and `/v1/health` warn: behind NAT the server cannot know its public address. |
| `--max-store SIZE` | The most bytes stored, e.g. `512MiB`. Default `1GiB`. |

One `serve` per data directory: it holds an exclusive lock, and a second one
exits 2 (`oob-in-use`).

## Clients

- `teapot oob client add NAME` prints the secret (once) and the pin.
- `teapot oob client list` lists each client's name, when it was added and
  how many labels it minted.
- `teapot oob client remove NAME` removes it. Its secret is refused from the
  next request.

A name is 1 to 64 of `a-z`, `0-9`, `-` and `_`. A secret is 256 random bits.
Only its SHA-256 is stored, and a presented secret is compared with every
client's in constant time. The client commands work while `serve` runs.

Use one client per project. A client reads only the interactions of the
labels it minted. A removed client's labels stay bound to it: a client added
again under the same name sees none of them, and their interactions stay
recorded where no client can read them.

## The pin

The API uses a self-signed certificate made when the data directory is made.
Clients pin it by `sha256:<hex>`, the SHA-256 of its DER. `client add` and
`serve` print it. There is no public CA and no trust on first use: copy the
pin into the client's configuration. A client that sees another certificate
refuses before it sends its secret. The certificate is kept in the data
directory, so a restart keeps the pin.

## Interactions

The interaction listener accepts any request on any path. A request whose
first path segment is a minted label (26 base32 characters, any case) is
recorded:

- its id (a ULID; ids sort in arrival order) and the label;
- when its first byte arrived, in UTC with microseconds;
- the source and local address and port, and the protocol (`http`);
- the method, the target and the `Host`;
- the head as received and the body (chunk framing removed), each with a
  truncated flag;
- the raw bytes exactly as read for that request, and their SHA-256.

Every request gets the same answer: `200`, `text/plain`, `ok`. Nothing of the
request is ever in it, so the listener is neither a reflection nor an open
redirect. Pipelined and keep-alive requests are recorded one by one, each
with exactly its own bytes. A request with no known label is counted per
source address, and only the first 4 KiB of the first one from each address
is kept, for the operator. No client sees it.

## The API

Every request carries `Authorization: Bearer <secret>`. Without a valid one
the answer is `401`, whatever the path. Another client's label or
interaction, an unknown one, and a spelling that is neither all get the same
`404`. Error bodies are fixed text.

| Endpoint | Returns |
| --- | --- |
| `POST /v1/labels` with `{"purpose": "..."}` or an empty body | `201`: the label, the purpose (at most 128 bytes), when it was made, and `urls.http` (`http://<public-http>/<label>/`). At the store cap: `507` with `{"error": "store-full", ...}`, and nothing is written. |
| `GET /v1/interactions?label=L&since=T&until=T&after=ID&limit=N` | The caller's interactions, oldest first. All parameters are optional. `since` is inclusive and `until` exclusive (RFC 3339; percent-encode a `+`). `limit` is 1 to 1000, default 100. Pass `next_after` as `after` for the next page. `head` and `body` are base64. |
| `GET /v1/interactions/ID/raw` | The raw bytes, `application/octet-stream`, with their SHA-256 in `teapot-raw-sha256` |
| `GET /v1/health` | The listeners and their classes, the callback base and warnings, the store use, every limit with how often it was reached, unmatched counts, and the server clock |

The JSON types are `teapot_oob::wire`.

## Limits

| Limit | Value | Past it |
| --- | --- | --- |
| Interaction connections | 256 at once | closed unread, counted |
| API connections | 32 at once | closed unread, counted |
| Requests per connection | 100 | the connection is closed after the answer |
| Request head | 32 KiB (256 header lines) | the head is cut, recorded with `head_truncated`, answered, closed |
| Request body | 64 KiB on the wire | the body is cut, recorded with `body_truncated`, answered, closed |
| Read timeout | 10 s from a request's first byte | what arrived is recorded as cut; no answer |
| Idle timeout | 30 s for the next request | closed |
| Interactions per label | 1000 | counted, not stored |
| Store | `--max-store`, default 1 GiB, counting interactions, labels with their purpose, and kept unmatched requests | the write is refused and counted under `store-bytes`, never evicted; a mint gets `507 store-full` |
| API request | 16 KiB head, 4 KiB body, 10 s, TLS handshake 10 s | `400` or `413`, or closed |

`GET /v1/health` lists each limit and how often it was reached: per label and
store refusals since the data directory was made, the others since this
`serve` started.
