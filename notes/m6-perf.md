# M6 performance

## Decoded body windows (bn-2oa9)

The release measurement opens a new `FlowReader` for each window, as
`flows show` does. It uses a deterministic 20,000,000-byte payload in a
20,001,548-byte gzip member with stored DEFLATE blocks. The counter sums the
bytes the decoder returns before the requested window is sliced. It excludes
the decoder's one-byte probes and measures neither wire I/O nor wall time.
The original path at `38cd2f9a`, with only the counter and harness added,
produced the same counts as the cache-disabled control below.

| Windows | Before, decoded bytes | With cache, decoded bytes |
|---|---:|---:|
| Sequential index, 20 windows of up to 1 MiB | 219,229,440 | 21,064,870 |
| Six 4 KiB windows at offsets 0, 10,000,000, 19,995,904, 4,096, 2,000,000, 19,995,904 | 52,020,480 | 20,016,384 |

With caching, the first index window emits 1,064,870 bytes and the first seek
emits 20,000,000. Each of the next 18 windows emits zero. In the second case,
the preview emits 16,384 bytes and the first seek emits 20,000,000. Each of the
remaining four windows emits zero. A single cold seek can decode more than
before. A cold offset-zero preview for a single gzip, Brotli, or zstd stream
uses the same read sizes as the full decode, including after short reads.
It stops after the first successful read past the window. This preserves the
bytes a read returns or withholds when it encounters a fault. Nested
encodings and deflate decode to the usual limits on their first read, so
intermediate stages and the raw-deflate fallback always have the same
allowance.

```sh
cargo test --release --locked -p teapot-store --lib coded_body_window_work \
  -- --ignored --nocapture
```

The measurement supports retaining the capped output once per body. It uses
the existing gzip, deflate, Brotli and zstd decoders without adding
codec-specific checkpoint state. Only engine `flows show` readers share the
cache. The LRU retains up to 40 MiB of decoded buffer capacity across at most
32 entries, keyed by blob hash and the ordered content codings. Every lookup
verifies the stored bytes against their BLAKE3 hash. This retains the cost of
reading and hashing the wire bytes even on a hit. Only blobs that fit within
the decode input cap can use the cache. Live bodies are eligible once sealed,
and stored-byte reads bypass the cache. A seek after
eviction decodes again. Concurrent cold requests may fill the same entry
independently and retain one result.

The decoder still applies the 20 MiB input and output caps, the expansion
ratio of 1,000 with a 1 MiB floor, and the three-coding depth cap. The ratio
comes from the existing implementation's recorded lead decision, which
supersedes the ratio of 100 quoted in plan §6.2. Capped or malformed output
keeps its partial bytes and stop status. Windowing the capped output also
lets a nested decode use the proper input for every stage.
