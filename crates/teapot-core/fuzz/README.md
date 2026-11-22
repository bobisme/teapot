# Fuzzing teapot-core

This directory is its own Cargo workspace (it is not built by `just check`).
Everything runs on the pinned stable toolchain: no nightly, no sanitizer
(`-s none`; teapot code has no `unsafe`). You need
[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) 0.13.1
(`cargo install cargo-fuzz --version 0.13.1 --locked`).

Run the commands below in `crates/teapot-core`.

## Targets

| Target | What it checks | Input |
|---|---|---|
| `head` | Head parsing: whole and split agree, limits hold, offsets are inside the head, httparse and the scanner never disagree | control byte, then bytes |
| `framing` | The whole message reader (heads, framing, bodies, pipelining, resume, close) whole, split and byte by byte; memory bounds; `Framing` follows `Head`; ambiguous is followed by `Malformed` | control byte, then bytes |
| `chunked` | The chunked decoder, and its round trip with a chunk encoder | control byte, then bytes |
| `serialize` | The next-hop serializer on hostile structured messages: a typed refusal that writes nothing, or a message the codec reads back with the framing asked for, the same body, no leftover | structured (`Unstructured`), not wire bytes |
| `roundtrip` | Parse, forward, parse again, and the smuggling invariant (module docs of `tests/codec_props/cross.rs`) | control byte, cut byte, then bytes |
| `raw` | `exact_request` / `exact_response` return the original bytes or a typed `NotExact`, never other bytes | control byte, cut byte, then bytes |
| `filter_parse` | The filter language parser (bn-ely) | text |
| `points` | Insertion points (bn-2iui): extraction within the cap with unique bounded ids that `--at` chooses one by one; writes at a spread of points give requests the codec reads back and keep the other points; a point's own value written back changes nothing; `--at` text and `§` templates never panic (checks in `tests/points_props/check.rs`, also run by `cargo test --test points_props`) | control byte (bit 0: JWT writes; bit 1: session cookie; bit 2: hostile header names; bits 3-5: marker weave; bit 6: no request line), then request `0xFF` `--at` text `0xFF` payload `0xFF` template. A finding goes whole into `tests/corpus/points/<what>.bin` |
| `html` | The HTML wrapper (bn-4914): caps hold (bytes, depth, nodes, output counts), links are `http`/`https` without fragment, form plans, `GET` URLs and selections never panic | control byte (bit 0: small limits; bit 1: `http:` page), then bytes |

The control byte of `head`, `framing`, `roundtrip` and `raw` is documented in
each target (bit 0: response; bit 1: small limits; bits 2-3: the method a
response answers; for `roundtrip` and `raw` also bit 4: proxy next hop and
bit 5: close). `framing` is the target for the reader; there is no separate
`reader` target because it already covers whole message streams. The body
decoders (`decode/`, bn-3tf) are not merged yet and have no target.

`roundtrip` and `raw` share their checks with the property tests in
`tests/codec_props.rs`: the target includes `tests/codec_props/cross.rs`, so
what the fuzzer breaks, `cargo test -p teapot-core --test codec_props` breaks
the same way.

## Seeds

The corpus directory `fuzz/corpus/` is gitignored. Make the seeds from
`tests/corpus/{heads,bodies,regress}` (the same files the corpus tests use)
with:

    fuzz/seed-corpus.sh        # or: just fuzz-seed

It prefixes each file with the control bytes each target expects (responses
once per method), and can be run again at any time: it overwrites only its own
files.

## Run

Build all targets (what CI does):

    cargo fuzz build -s none   # or: just fuzz-build

Replay the seeds and fuzz every target for 10 seconds (what CI does):

    just fuzz-smoke

A long run of one target (about three minutes each was used for M1; an hour
or more finds more, and run only one at a time, they use a full core):

    fuzz/seed-corpus.sh
    cargo fuzz run -s none roundtrip -- -max_total_time=3600 -timeout=10 -rss_limit_mb=2048

`-timeout` turns a hang into a finding, and `-rss_limit_mb` turns unbounded
allocation into one. To use several cores, add `-jobs=N -workers=N`.

Replay a seed corpus without fuzzing: `cargo fuzz run -s none <target> -- -runs=0`.

## A crash

`cargo fuzz` writes the input to `fuzz/artifacts/<target>/crash-<hash>` and
prints how to reproduce it. Then:

1. Minimise: `cargo fuzz tmin -s none <target> fuzz/artifacts/<target>/crash-<hash>`.
2. Read the panic message: the checks print the input they failed on.
3. Decide whether it is a bug in the codec (fix it) or in the property (fix
   the property, with the reason in a comment; never weaken it to get green).
4. Make it a regression test, which must fail before the fix:
   - `head`, `framing`, `chunked`, `roundtrip`, `raw`: copy the minimised file
     to `tests/corpus/regress/<target>-<what>.bin`. `cargo test -p teapot-core
     --test codec_props regression_inputs` runs every file there through
     `check_roundtrip` and `check_raw` using its first byte as the control
     byte (and, as a seed, `fuzz/seed-corpus.sh` picks it up). A bug that
     deserves a precise assertion also gets a unit test in the module's own
     `tests.rs` (what the correct result is, not just that it does not panic).
   - Heads and message streams worth keeping as documented cases go in
     `tests/corpus/heads/` or `tests/corpus/bodies/` with a row in the
     corpus table (`tests/corpus/main.rs`, `bodies.rs`), as the corpus README
     in those files says.
   - `serialize`: the input is structured, so write the failing message as a
     unit test in `src/codec/serialize/tests.rs`.
   - `filter_parse`: add the text to the filter tests.
5. Delete the artifact (it is gitignored anyway).
