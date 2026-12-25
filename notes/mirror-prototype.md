# Mirrored ClientHello: a prototype

bn-1l2l1. Can teapot's own TLS send a ClientHello like the one the user's browser
sent, with its own fresh keys, and complete the connection? Then impersonation
needs no browser profiles, no wreq and no BoringSSL. The code is in
`spikes/mirror`, outside the product workspace. Everything ran on loopback.

## Recommendation: go

A fork of rustls 0.23.49 with 519 added lines does it. The hello matches Chrome 160
and Firefox 162, for which the wreq backend has no profile, and every choice a
server can make from it, in the table below, was tested: it works, it is ignored on
purpose, or the error names it.

What decides it:

- **No more waiting for profiles.** The template is learnt from the browser's own
  hello, which teapot already reads. The code was written from Chrome 160 and Firefox
  162; Chrome 147 and 159 then needed nothing more.
- **The rest of teapot's native path stays.** The mirrored connection is an ordinary
  rustls connection with teapot's own verifier, HTTP/1.1 and HTTP/2. The separate
  backend (8,500 lines in `backend.rs` and `impersonate.rs`) and its limits can go.
- **The build gets smaller**: see [What leaves the build](#what-leaves-the-build).

What it costs:

- **A fork of the TLS library that teapot uses everywhere**, not only for mirrored
  hosts. It must follow rustls's security releases. See
  [Following rustls](#following-rustls).
- **Six older TLS 1.2 suites are lost.** The BoringSSL backend can use them. See
  [The six suites](#the-six-suites).
- **The HTTP/2 part is not built.** Today teapot's first HTTP/2 frames look like no
  browser's. Until they do, the mirrored route would be a step back from wreq for a
  server that looks at them. See [HTTP/2](#http2-what-is-missing).

Keep the wreq backend until the mirrored route has the HTTP/2 part. The bones are
[at the end](#product-bones).

## The hello

From each of the 35 captured hellos alone, 40 new ones were made (1,400). For Chrome
for Testing 160, field trials on and off, and Firefox 162, https and wss,
`compare.py` says "no difference that stays". `check.py` looks at what `compare.py`
leaves out and finds no difference either. The same holds for Chrome for Testing 147
and 159, for which nothing was added.

`src/hello.rs` reads the hello as received. teapot already has these bytes:
`passthrough::read_hello` returns them. `src/template.rs` keeps what a server can
tell a browser by, and draws a new hello for each connection. The fork of rustls only
writes the list it is given, so every rule about browsers is outside it:

| Part | Rule |
|---|---|
| Random, session id, key shares, server name | rustls's own, new each time |
| Ticket, pre-shared key, early data, cookie | never taken from the browser's hello |
| GREASE | one draw each for suites, groups, signature algorithms and versions; the key share repeats the group's; the two extensions differ, as in BoringSSL |
| Order | Chromium: drawn anew between the two GREASE extensions. Firefox: as received |
| X25519 share | Chromium: a key of its own. Firefox: the one inside the X25519MLKEM768 share |
| ECH GREASE | new key, id and payload. Chromium: 144, 176, 208 or 240 bytes, a real X25519 key. Firefox: the size received, a random key, AES or ChaCha |
| Other known extensions | body as received; it is the same in every captured hello |
| Unknown extensions (4832 in Chrome 160) | body as received; left out if it differs between two hellos of the browser |

A second hello, after a HelloRetryRequest, repeats the first one's random, session
id, order, GREASE and ECH. It has one key share and no GREASE share.

## What a server may choose

The rule in the fork: an answer to anything offered that nobody handles is an error,
`PeerIncompatible::UnusableOffer`, which names it. It holds in every message in which
a server answers. `src/explain.rs` turns it into text for the user.

Every row has a test in `tests/answers.rs`, for Chrome 160 and Firefox 162 where both
offer it. "By hand" means a server written for the test, because no other can be made
to give that answer.

| Offered | Result | Tested against |
|---|---|---|
| ALPS (Chrome) | works: the client sends its settings after the server's Finished | BoringSSL, which waits for the message |
| Record size limit (Firefox) | the server's limit is kept, ours is enforced; one under 64 is refused; TLS 1.3 and 1.2 | GnuTLS for theirs; by hand for ours |
| Signed certificate timestamps | accepted, **content ignored**; TLS 1.3 and 1.2 | BoringSSL |
| Trust anchors (Chrome) | accepted and ignored; the certificate is verified as ever | by hand |
| Delegated credentials (Firefox) | refused, named | by hand |
| 4832 and any unknown extension | refused, named, in each of the three messages | by hand |
| Compressed certificates | brotli (both), zlib and zstd (Firefox) work; one without a decompressor is named | BoringSSL |
| Groups | X25519MLKEM768, X25519, P-256, P-384 and P-521 (Firefox) all work, by key share or after a HelloRetryRequest | OpenSSL |
| Finite field groups | neither browser offers them any more. A HelloRetryRequest for one is refused; if a browser did offer it, it is named | by hand |
| Signature algorithms | all work, ML-DSA 44, 65 and 87 (Chrome) included, except the next row | OpenSSL |
| RSA and ECDSA with SHA-1 (Firefox, TLS 1.2) | refused, named: the provider cannot check them | OpenSSL |
| Six TLS 1.2 suites | work: the ECDHE ones with AES-GCM and ChaCha20 | OpenSSL |
| Six older TLS 1.2 suites | refused, named: [the six suites](#the-six-suites) | OpenSSL |
| ECH retry configurations | ignored: they are for a client that really used ECH | BoringSSL |
| Session tickets | taken and not used, as in teapot today | OpenSSL |

The tests were tested: with five of the fork's rules switched off, the six tests that
cover them fail and the other eight pass.

Ignored on purpose, so a server's answer has no effect:

- **Timestamps.** teapot does no certificate transparency check, on any path. It
  offers them because the browser does. A certificate a browser would refuse for
  missing timestamps is accepted here.
- **Trust anchors, groups and ECH retry configurations** in EncryptedExtensions, and
  groups in a TLS 1.2 ServerHello. They are hints for later connections.

Chrome's ALPS settings are empty: Chrome 160 was run against BoringSSL and sent the
message with nothing in it. The template does the same. Chrome's older ALPS number,
17513, is not handled; no captured browser sends it, and an answer to it would be
named.

Not tested: ALPS together with a client certificate. teapot uses no client
certificates.

### The six suites

Both browsers offer these for TLS 1.2, and this build cannot use them:

| Suite | Name | Why not |
|---|---|---|
| c013, c014 | ECDHE_RSA with AES-CBC and SHA-1 | rustls has no CBC |
| 009c, 009d | RSA key exchange with AES-GCM | rustls has no RSA key exchange |
| 002f, 0035 | RSA key exchange with AES-CBC and SHA-1 | both |

**This is a loss against today's backend**, which has all six. It hits a server that
has only these, which teapot's native path cannot reach either, and a TLS 1.2 server
that has a newer suite and prefers one of these. The second kind works with
impersonation off, because teapot's own hello does not offer them; that is tested.
The message:

> the server chose the cipher suite TLS_RSA_WITH_AES_128_CBC_SHA (002f), which the
> browser offers and teapot cannot use; if the server also has a newer one, it works
> with impersonation turned off for this host

Leaving the suites out of the hello would change its fingerprint. Adding them to the
fork would make it much bigger and bring back code that rustls left out for safety.

## The connection

All 12 browser and kind pairs complete TLS 1.3 with a rustls server and with OpenSSL
4.1.1, and TLS 1.2 with Bun's server. The configuration is
`UpstreamTls::for_connection`, unchanged, and its verifier records `Verified`. A
certificate for another name and one from an unknown issuer are refused, for all 12.

HTTP works on top (`tests/http.rs`): a POST of 100 KB answered with 300 KB, over TLS
1.3 and 1.2, with teapot's own HTTP/2 driver for `h2`, and over HTTP/1.1. The servers
are Bun's, and Node's in a second run.

## HTTP/2: what is missing

`h2_capture.py` ran Chrome for Testing 160 and Firefox 162 against a BoringSSL server
that prints every frame. `first_frames teapot` prints the same for teapot's own
HTTP/2 over a mirrored connection.

| | Chrome 160 | Firefox 162 | teapot today |
|---|---|---|---|
| SETTINGS, in order | 1=65536 2=0 4=6291456 6=262144 | 1=65536 2=0 4=131072 5=16384 | 2=0 3=100 6=65536 |
| Then, for the connection | WINDOW_UPDATE +15663105 | WINDOW_UPDATE +12517377 | nothing |
| First stream | 1 | 3 | 1 |
| Priority in HEADERS | yes, exclusive; the parent and weight go by the kind of request | yes, on stream 0; the weight goes by the kind of request | none |
| Pseudo-header order | method, authority, scheme, path | method, path, authority, scheme | method, scheme, authority, path |
| `:path` in the HPACK table | not added | not added | added, unless it is `/` |
| After a request | nothing | WINDOW_UPDATE +12451840 on its stream | nothing |
| Cookies | one field for each | one field for each | one field for all |

The order of the other headers needs nothing: the browser's own order is kept.

Where the change goes:

| Change | Where |
|---|---|
| SETTINGS values, order and defaults that are written out; priority; pseudo-header order; Firefox's update on the stream; cookies | teapot's driver. Every frame passes `flush_with` before it is written |
| Connection window apart from the stream window | teapot's driver |
| First stream number; which fields enter the HPACK table | asupersync has no setting for either. A change there, or an encoder and a stream count in teapot |

The same idea as for the hello works here too: the browser speaks HTTP/2 to teapot,
so its SETTINGS, window and priorities can be read there. That needs no table of
browsers, except when the client side of the connection is HTTP/1.1.

Two things to take care of:

- **Memory.** The browsers' windows are 6 MB a stream and 15 MB a connection. teapot
  advertises 64 KB. It must hold back updates when the client reads slowly, or bound
  what it stores.
- **A fault in the product, today.** With `h2_initial_window_bytes` above 65,535,
  teapot sends WINDOW_UPDATE before SETTINGS. RFC 9113 section 3.4 wants SETTINGS
  first. Bun's server tolerates it; Node's (nghttp2) ends the connection.
  `Driver::new` queues the update and `start` queues the settings after it. The
  default of 65,535 is not affected. This needs a bone of its own, whatever is
  decided here.

## What leaves the build

`measure-cost.sh` made two cold release builds, without and with `--features
impersonate`, with sccache off. The mirrored route would be close to the first.

| | Without wreq | With wreq | Leaves |
|---|---|---|---|
| Program | 93.7 MB | 100.2 MB | 6.5 MB |
| Target directory | 2.0 GB | 2.4 GB | 0.35 GB |
| Packages | 342 | 392 | 50 |
| Compile work, all packages | | 1,647 s | 176 s, 11 % |

The last row adds up cargo's times of single packages (`cost-by-package.py`), from a
machine under load, so read it as "about a tenth". tokio, bindgen and BoringSSL's own
build are two thirds of it. **There is no usable before and after for the whole
build:** other checks ran at the same time, and the build without wreq came out slower
(2,049 against 1,943 CPU-seconds).

Also gone:

- **Tools.** cmake, clang and libclang, in CI, in the release job and on every
  machine that builds with the feature. The optional BoringSSL tests still need them.
- **The second check.** The feature is a second build and test run of six packages:
  about 2,300 CPU-seconds on top of the 2,500 of `just check`
  (`notes/build-speed.md`). With one TLS stack there is no feature, and no
  `check-all`. This is the largest saving in daily work.
- **Two async runtimes and two HTTP/2 stacks** in one program.

Nothing new comes in. brotli, zstd and flate2 are in teapot already, so the product
can decompress certificates with those. The spike uses rustls's own `brotli` and
`zlib` features, which bring other versions; the product should not.

## Following rustls

`follow.py` applies the patch to other releases. No hunk was edited.

| Release | Result |
|---|---|
| 0.23.45 to 0.23.48 (September to December 2026) | applies as it is. On 0.23.45 the patched rustls and teapot's crates compile; the spike's template does not, as the choice of key shares it uses (`KeyShareSelector`) is new in 0.23.49 |
| 0.23.43 (July 2026) | one hunk of 48 fails: two lines in `client/tls12.rs` |
| 0.23.35 to 0.23.40 | five hunks fail |
| 0.24, development branch of 23 December 2026 | 24 hunks fail and four of the patched files are gone |

So a move within 0.23 should be small: between 0.23.45 and 0.23.49 rustls changed over
1,100 lines in the files the fork touches, with no conflict. For 0.24 the changes have
to be made again in rewritten code. That can wait until teapot's other dependencies
move to 0.24.

The rules for browsers are not in the fork, so a new browser version does not touch
it, and a new rustls release does not touch them.

## The fork

This is the spike's own copy. teapot's fork was made from it in bn-143a1 and differs:
[rustls-fork.md](rustls-fork.md).

`rustls.patch` against rustls 0.23.49: 519 lines added, 13 removed. 108 of the added
lines are comments or empty.

| File | Added | What |
|---|---|---|
| `client/shape.rs` (new) | 353 | the public `ClientHelloShape` and `Offer`; what is refused; ALPS; record size limit |
| `msgs/handshake.rs` | 39 | writes the extensions from the shape; reads ALPS, the limit and unknown certificate extensions |
| `client/hs.rs`, `tls12.rs`, `tls13.rs` | 67 | the calls, one or two for each server message |
| `record_layer.rs`, `common_state.rs`, `msgs/fragmenter.rs` | 27 | record size limits |
| the rest | 33 | the field in `ClientConfig`, names, errors, three lines in rustls's own tests |

Without a shape, a connection is rustls's own, as before.

rustls's own unit tests (`own-tests.py`) give the same result with and without the
patch: 198 pass. 68 fail in both runs, because the published crate comes without
their test data. A fork made from rustls's repository has the data and the larger
integration tests; those were not run here.

For comparison, Apify's fork (branch `chore/merge-v0.23.46`) adds 2,651 lines, of
which 1,534 are a module of browser tables. No code was taken from it.

P-521 and the zstd decompressor are outside the fork (`src/extra.rs`), through
rustls's own interfaces.

### One UpstreamTls for each shape

The groups belong to the crypto provider, which is fixed when `UpstreamTls` is built,
so the spike builds one for each browser shape. **Keep that in the product, and do
not grow the fork for it.** There are few shapes: one for each browser and connection
kind. A small cache by shape is enough, and the roots can be shared between them.

## Known gaps

- **After the hello**, only the first HTTP/2 frames were compared with a browser.
  Record sizes, alerts and how a connection ends were not.
- **Resumption.** `UpstreamTls` has it off, so a server never sees teapot resume,
  where a browser that comes back would.
- **ECH.** Firefox's size is copied. All captures are for the name `sni.test`, so
  whether it depends on the name is not known. If the browser has a real ECH
  configuration for the host, its outer name is not the host's; this was not looked
  at.
- **Padding** is copied, not computed. No captured hello has it.
- **Shuffled or fixed cannot be seen in one hello.** The template says "shuffled" when
  a GREASE extension leads and there is ECH, or when two hellos differ in order. That
  is right for the captured browsers.
- **Safari** was not measured. There is no sample here.
- **Requests without a browser** (replays, jobs, `requests send`) have no hello to
  learn from. The product must decide which template they get.

## Product bones

In this order. Sizes as in bones.

1. **Send SETTINGS first** (s). The fault above. Needed with or without this work.
2. **The fork** (m). A repository of the owner's, pinned by `rev` in
   `[patch.crates-io]`, as `ftui-core` is, and allowed in `deny.toml`. Recipes that
   move it to a new release and run rustls's own tests. Needs a security review: all
   of teapot's TLS goes through it.
3. **HTTP/2 like the browser's** (l). The table above, read from the browser's own
   connection. Decide with asupersync's author or work around the two points there.
   Bound the memory.
4. **Learn and keep templates** (l). From `read_hello`, by the browser's `User-Agent`
   and by connection kind (page or WebSocket); bounded; what a request without a
   browser gets. The captures in `notes/browser-hellos` can be shipped as a
   fallback, as data.
5. **The mirrored route** (l). `impersonate` for a host means the native path with a
   template: connection reuse only within one template, `explain`'s messages, what
   the flow records. Behind a setting beside wreq until 3 and 4 are done.
6. **Remove wreq** (m). The crate, the feature, `just check-all`, the CI jobs, the
   notices, the limits in `docs/bot-protection.md`. Keep the tests against BoringSSL
   in an optional suite: it is the only server here that speaks ALPS, and it needs
   cmake and clang.
7. **WebSockets on a mirrored host** (m). Replaces bn-3hw1a, over teapot's own relay.
   Chrome offers only `http/1.1` there. Firefox offers `h2` too: what it does when
   the server picks `h2` must be looked at first.

bn-w3dxi (upgrade wreq) is not needed if this is a go. bn-3hw1a should wait for 7.

## Run it

```sh
cd spikes/mirror
./prepare.sh                      # rustls 0.23.49 from cargo's registry, plus rustls.patch
./run-tests.sh                    # 21 tests, in a namespace with only loopback
mkdir -p out
cargo run --offline -- ../../notes/browser-hellos/hellos.txt 40 > out/mirrored.txt
python3 check.py ../../notes/browser-hellos/hellos.txt out/mirrored.txt
python3 -I ../../notes/browser-hellos/compare.py ../../notes/browser-hellos/hellos.txt out/mirrored.txt -- \
  "Chrome for Testing 160.0.8195.19 | on | https" "Chrome for Testing 160.0.8195.19 | on (teapot) | https"
cargo build --offline --examples
target/debug/examples/first_frames teapot "Firefox 162 (system package) | - | https"
unshare -Urn python3 h2_capture.py target/debug/examples/first_frames /usr/bin/firefox
```

The tests need openssl, gnutls-serv, bun, cc, cmake and clang. `check.py` was itself
checked: it reports replayed captures as not fresh, and it finds a shared X25519 key,
a shuffled Firefox and a missing extension.
