# M6 spike: supplied-stream HTTP/2 on asupersync 0.6.2

Bone `bn-32hs`. This is throwaway code, in its own Cargo workspace. It changes
nothing under `crates/` and opens only loopback sockets. The dependency remains
exactly `asupersync =0.6.2`.

**Verdict: GO.** `asupersync::http::h2::Connection` is a usable sans-I/O core
for both client and server roles on streams teapot supplies. It exposes enough
control to retain exact received frames, enforce useful resource limits, and
complete several HTTP/2 request streams in one outer-stream write. No fallback
is needed.

The M6 implementation should be a teapot-owned driver, not the asupersync H2
listener/client. Suggested layout is `engine/relay/http2/{mod,driver,raw}.rs`:
`driver` owns `Connection`, `FrameCodec`, deadlines and the supplied stream;
`raw` retains exact frame bytes and the HEADERS/CONTINUATION fragments before
they are passed to `Connection::process_frame`. Client-side replay can use the
same driver in `engine/replay`.

## Answers

### 1. Caller-owned bytes and transport: yes

`src/lib.rs`'s generic `server<S>` and `client<S>` require only
`S: AsyncRead + AsyncWrite + Unpin`. They:

1. read/write the client preface themselves;
2. instantiate `Connection::server` or `Connection::client`;
3. call `next_frame`, encode that frame, and write the resulting bytes;
4. read bytes into a caller-owned bounded buffer, decode one frame with
   `FrameCodec`, and call `process_frame`.

No asupersync listener or socket-owning H2 client participates. The identical
driver ran in both roles over:

- an Ed25519/rustls `TlsStream<VirtualTcpStream>` under the lab runtime; and
- an Ed25519/rustls `TlsStream<TcpStream>` over real loopback TCP, with ALPN
  `h2` and `TCP_NODELAY` on both ends.

This also exposes the required control-frame work. SETTINGS, SETTINGS ACK,
PING ACK and WINDOW_UPDATE enter `Connection`'s pending queue and leave through
`next_frame`. A production driver must keep driving reads and pending writes
while application streams are idle, and arm the duration returned by
`continuation_timeout_remaining`; checking only when another frame arrives is
not sufficient for a peer that stalls mid-header-block.

### 2. Raw frames, HPACK bytes and order: yes, before `process_frame`

`Reader::item` finds the exact 9-byte frame header and declared payload in its
own byte buffer, splits exactly that one frame, and gives only that frame to
`FrameCodec`. That one-frame contract matters because the public codec skips
unknown extension frames: decoding a shared coalesced buffer could otherwise
pair the extension's raw bytes with the following decoded frame. A valid
extension is now reconstructed as `Frame::Unknown` beside its `RawFrame` and
passed through `Connection::process_frame`. That preserves the connection
state machine's mandatory initial-SETTINGS and CONTINUATION sequencing checks
before the library ignores an extension it is allowed to ignore.
`RawFrame` retains the whole frame, flags, type, stream ID, boundary and
payload. For HEADERS and CONTINUATION, the payload contains the original HPACK
fragment exactly as received. The driver must copy/store that observation
before moving the decoded `Frame` into `Connection::process_frame`; the
connection intentionally returns decoded headers, not the original wire
representation.

Malformed and truncated input is evidence too. `FrameReadError` returns every
byte read but not yet emitted as a `RawFrame`, including trailing frames in a
coalesced read, together with the decode/I/O reason. Tests prove exact recovery
for an invalid SETTINGS frame with a valid trailing DATA frame and a DATA frame
cut off mid-payload. They also cover a lone unknown extension, coalesced
unknown+known frames under one-byte and full reads, and an unknown extension
interrupting CONTINUATION. Bidirectional client/server tests prove an unknown
frame before SETTINGS is rejected under one-byte and coalesced delivery, while
one after SETTINGS is accepted and ignored. An oversized declared length is
rejected as soon as its nine-byte header arrives, with that header retained.
The recorder must persist either `RawFrame` or `FrameReadError::bytes` before it
closes the connection.

The representative request emitted:

```text
HEADERS stream=1 payload_len=38 flags=0x05
HPACK 83448562c190ac038741859c4ba4a84f4085f2b4a6b109823d454086f2b20a43d527834f83ff
```

The decoded vector preserved the sent order exactly:

```text
:method, :path, :scheme, :authority, x-first, x-second
```

This is enough for plan 6.1's “bytes as received”: retain raw frames (including
every continuation fragment) as the authoritative wire evidence and retain the
ordered decoded vector as the semantic view. Do not attempt to recreate raw
headers by re-running HPACK; dynamic-table state and encoder choices make that a
different byte sequence.

### 3. One-write race: yes

The lab case opened four streams with request HEADERS but without END_STREAM.
It then queued a final one-byte DATA+END_STREAM for each stream, drained the
four encoded frames into one contiguous release buffer, and called
`TlsStream::write` once. The result was:

```text
4 DATA frames, 40 bytes total, 1 outer TlsStream poll_write
```

All four responses completed. A HEADERS+END_STREAM final frame works by the
same mechanism; DATA was used because it is the harder flow-control case.

`engine/replay/hold.rs` must own this seam. It should retain the **encoded final
frames** for one connection, then concatenate/release them through the sole
connection writer in one `write` call. The sequence is:

1. send each stream's non-final HEADERS/body;
2. queue and drain each terminal DATA or HEADERS from `Connection::next_frame`,
   retaining its encoded bytes in `replay::hold` rather than writing it;
3. at the rendezvous, concatenate the retained frames in stream order and make
   one write.

The connection writer must be exclusive while terminal frames are held, so a
SETTINGS ACK, PING ACK or WINDOW_UPDATE cannot be written past them. If a final
frame cannot be emitted because flow-control credit is zero, staging has not
completed and that participant must not report ready. One transport write is
observable at the rustls plaintext seam; TLS record and IP-packet coalescing are
kernel/rustls behavior and cannot be promised from an HTTP/2 API alone.

### 4. Limits: configurable and bounded

The spike exercised the public settings and hostile-control paths directly:

| Control | Probe | Result |
|---|---|---|
| Concurrent streams | server advertised 2; client kept 2 open and tried a third | `PROTOCOL_ERROR: max concurrent streams exceeded` |
| Hostile inbound streams | raw HPACK HEADERS bypassed the compliant client guard and opened streams 1, 3 and 5 against a server limit of 2 | server retained 2 active streams and answered stream 5 with `REFUSED_STREAM` |
| Server push | role-correct client settings advertised push disabled; server attempted PUSH_PROMISE | `REFUSED_STREAM: peer disabled server push` |
| Decoded header list | server set 128 bytes; client sent a 512-byte value | `COMPRESSION_ERROR: header list too large` |
| Initial stream window | server advertised 1,024; client queued 2,048 DATA bytes | first frame was exactly 1,024 bytes; the remainder stayed blocked |
| Rapid Reset | server received 101 resets inside a 100-reset/30 s budget | reset 101 produced `ENHANCE_YOUR_CALM` |
| CONTINUATION fragment count | one incomplete HEADERS plus empty continuations | 1,023 continuations accepted (1,024 total fragments), then `ENHANCE_YOUR_CALM` |
| CONTINUATION time | incomplete HEADERS, injected clock advanced to 5 ms | `PROTOCOL_ERROR: CONTINUATION timeout` at the configured 5 ms |

Relevant 0.6.2 bounds found in source and exercised here:

- `Settings::{max_concurrent_streams,max_header_list_size,initial_window_size}`
  are caller-selected. The separate connection receive window can be enlarged
  during the handshake with `set_initial_connection_recv_window`.
- Rapid Reset defaults to 100 peer resets/stream errors per 30 seconds and is
  configurable with `RstStreamRateLimit`.
- accumulated header fragments are bounded by four times the configured header
  list size and an absolute 256 KiB cap; fragment count is capped at 1,024, so
  zero-length CONTINUATION frames cannot bypass the byte bound.
- the CONTINUATION timeout defaults to 5 seconds and is caller-configurable.
- the teapot-owned partial-frame input buffer is also required. This spike caps
  it at exactly 256 KiB plus the frame header, caps each read to the remaining
  allowance, rejects an oversized declaration at the header, and configures
  `FrameCodec` to the same effective maximum. A maximum-sized frame followed by
  more peer bytes consumed exactly the frame and left the following bytes in
  the stream. Production should set both limits from one reviewed policy.

Client and server settings are role-specific. The client starts from
`Settings::client()`, advertises `SETTINGS_ENABLE_PUSH=0`, and treats any
surfaced PUSH_PROMISE as an error rather than counting a pushed response toward
the requested-stream total.

The raw `Connection` does not itself impose the high-level client/listener
“overhead frame” budget used by asupersync's packaged drivers. Teapot's driver
must add a per-connection budget for unsolicited SETTINGS, PING, PRIORITY,
unknown extensions, and empty non-final DATA, then answer with GOAWAY/drop when
it is exhausted.

### 5. Lab determinism with the Ed25519 test PKI: yes

The lab path uses spike 1's fixed-length-serial PKI with Ed25519 CA and leaf,
rustls ALPN `h2`, four virtual workers and a `VirtualTcpStream` pair. The test
runs 20 seeds twice each. For every seed, these were identical:

- the complete client and server raw-frame/decoded-event traces;
- `LabRunReport::steps_total`; and
- `LabRunReport::trace_fingerprint`.

There were zero same-seed mismatches. A representative run was:

```text
seed=12869 steps=15 fingerprint=05faf39cd86a490e quiescent=true
```

The TLS ciphertext is deliberately not part of the HTTP/2 raw trace; “raw” here
means HTTP/2 plaintext after TLS, which is what the proxy parses and stores.

### 6. Throughput: adequate; comparison is directional

Release-mode loopback measurement: one real TCP+rustls H2 connection, 50
multiplexed in-flight requests, 20,000 total requests, 1 KiB response bodies,
four asupersync workers, `TCP_NODELAY` on both ends. Five runs:

```text
156,048  152,577  158,354  156,563  155,791 req/s
```

Median: **156,048 req/s**; range: **152,577–158,354 req/s**.

Spike 1 recorded **131,611 req/s** for its HTTP/1 keep-alive interception path
with 50 concurrent clients and 1 KiB bodies. The H2 spike median is 1.19 times
that number. This is encouraging, not an apples-to-apples speed claim: spike 1
had client→proxy and proxy→origin TLS legs plus interception, whereas this spike
has one TLS leg and no storage, hooks or flow construction. The useful result is
that the supplied-stream state-machine driver is well above the 1,000 req/s
floor and did not reveal a throughput reason to reject it. M6 must benchmark the
finished two-leg proxy again.

## Go/no-go consequences

**GO with the teapot-owned driver described above.** The fallback candidates
(teapot-core owning all HTTP/2 framing, or HTTP/2 upstream only through
`impersonate`) remain contingency plans, not the recommendation.

The layout and implementation bones should carry these requirements forward:

- raw-frame capture happens before `process_frame` and spans HEADERS plus every
  CONTINUATION;
- one writer owns a connection, including control frames and held race frames;
- `replay::hold` retains encoded terminal frames and releases one buffer in one
  write;
- driver polling includes connection control traffic, flow-control progress,
  the independent CONTINUATION deadline, a partial-frame buffer cap, and an
  overhead-frame budget;
- all configurable limits are set explicitly rather than accepting library
  defaults silently;
- the completed two-leg M6 proxy gets the same 50-concurrency/1 KiB benchmark.

## Method and machine

- AMD Ryzen Threadripper 9970X, 32 cores / 64 threads; 125 GiB RAM.
- Linux 7.2.8-arch1-2 x86_64.
- rustc 1.100.0 stable, the repository's pinned toolchain.
- Commands:

  ```text
  cargo test --manifest-path spikes/h2/Cargo.toml --release -- --nocapture
  cargo run --manifest-path spikes/h2/Cargo.toml --release
  for run_id in 1 2 3 4 5; do spikes/h2/target/release/teapot-spike-h2; done
  ```

- `cargo test --release`: 6 passed, including 20 seeds × 2 lab runs, exact
  malformed/truncated-frame retention, one-frame raw/decoded alignment, and
  bidirectional unknown-frame handshake sequencing.
- No external hosts were contacted by the spike and no service was left
  running. Cargo's registry access during the first isolated build was only to
  resolve/download the pinned dependency graph.
