# M6 impersonate backend spike (bn-z698)

Date: 2026-11-23. Host: Arch Linux x86-64. Rust was the repository-pinned
`rustc 1.100.0 (0ef1bc386 2026-11-09)` and Cargo 1.100.0. Every network test
used a loopback listener. No third-party service or bot-protection product was
contacted.

## Decision

**NO-GO for option A in M6 with this pinned wreq version.** The safe spike must
force HTTP/1 because wreq 6.0.0-rc.31 derives HTTP/2 `:authority` from the same
URI authority that supplies TLS SNI; setting a different `Host` leaves two
conflicting routing authorities. The public API does not expose a safe way to
decouple them. A future GO requires either a dependency/connector that can bind
checked address, SNI, and one explicit HTTP/2 authority independently, or an
explicit product decision to accept HTTP/1-only impersonation with reduced
browser fidelity. Within that limitation, the spike demonstrates these gates:

- a private current-thread Tokio runtime can own `wreq`, behind a synchronous
  standard-library channel API;
- a zero-capacity command channel plus a single-flight admission permit refuses
  concurrent work instead of retaining a stale post-gate backlog;
- an absolute authorization deadline and revocation generation are checked at
  admission and immediately before dialing, then watched for the whole request;
- each opaque authorization is single-use and bound to its originating gate,
  non-secret decision ID, and the complete validated request scope: scheme, TLS
  name, checked address, Host, path/query, User-Agent, ordered headers, and TLS
  verification mode;
- the only resolver installed in a client returns one already-checked
  `SocketAddr`, rejects any other name, and never falls back to system DNS;
- automatic system-proxy discovery is disabled, so ambient proxy variables
  cannot select an unchecked intermediary;
- dependency-level retries are disabled, so each physical request requires a
  fresh call through teapot's authorization and accounting gate;
- only canonical WHATWG `Domain` hosts are accepted as TLS server names; all
  IPv4/IPv6 literal spellings are rejected because wreq connects literal URI
  hosts without consulting a custom resolver;
- the complete absolute URI is parsed without wreq's `url::Url` fallback before
  authorization, and that exact typed URI supplies the emitted HTTP/1 target;
- the URI hostname supplies TLS SNI while one validated `Host` authority is the
  only HTTP application-routing authority;
- HTTP/2 is disabled at the client builder, and a TLS peer offering h2 observes
  an `http/1.1`-only ClientHello offer and `http/1.1` selection, never h2;
- `Host`, `User-Agent`, proxy, hop-by-hop, and framing headers are reserved
  structured fields rather than duplicable free-form headers;
- redirects are disabled, so each hop must return to teapot's gate;
- automatic decompression is disabled and encoded response bytes are consumed
  incrementally under a hard 1 MiB spike cap;
- one absolute deadline covers client construction, connect/TLS, response
  headers, and the complete bounded response stream;
- header order/casing can be preserved for a rebuilt HTTP request, while
  malformed wire requests remain intentionally impossible; and
- the build and binary-size costs alone are acceptable for an optional release
  feature on this host, but do not override the protocol blocker.

Pin these exact direct versions for M6 (and commit the resulting lockfile):

```toml
futures-util = { version = "=0.3.34", default-features = false, features = ["async-await", "std"] }
tokio = { version = "=1.54.1", default-features = false, features = ["rt", "net", "time", "macros"] }
url = "=2.5.9"
wreq = { version = "=6.0.0-rc.31", default-features = true, features = ["stream"] }
wreq-util = { version = "=3.0.0-rc.14", default-features = true }
```

These are release candidates, so do not use a range such as `6` or `3`: the
address-pinning and profile APIs are part of the acceptance boundary and must
not drift under M6. The lockfile resolves `btls`/`btls-sys`/`tokio-btls` 0.5.6,
`wreq-proto` 0.2.6, `wreq-rt` 0.2.2-rc.4, and `http2` 0.5.20.

For production, cache clients only by the complete tuple `(profile,
tls_server_name, checked_socket_addr)` and discard those clients when a pass is
narrowed. `wreq` exposes address overrides only on `ClientBuilder`, not on an
individual `RequestBuilder`; reusing a client across checked addresses would
therefore be unsafe. This spike takes the simplest safe route and creates one
pinned client per request.

## 1. Build, packages, time, and memory

`Cargo.toml` is its own `[workspace]`, so this crate and lockfile do not alter
teapot's production workspace. An empty target directory was built offline
with:

```console
$ ./measure-cold.sh
cold build: elapsed=38.74 cargo_max_rss_kib=543968
peak rustc: crate=impersonate rss_kib=543968
```

That is 38.74s from an empty target directory (registry/index/source and host
filesystem caches were warm), 531.22 MiB maximum RSS for Cargo/the build
process and the largest individually measured rustc invocation.
`rustc-time-wrapper.sh`
times each rustc child independently; the peak was the final `impersonate`
binary link/codegen. `artifacts/cold-build*.log` and
`artifacts/rustc-rss.log` are reproducible, gitignored evidence.

The build succeeded on the pinned Rust 1.100 toolchain. On this Arch host the
production build prerequisites are `base-devel`, `cmake`, and `clang` (including
`libclang` for bindgen). The actual build used CMake's Unix Makefiles generator,
`/usr/bin/cc` and `/usr/bin/c++`. Observed package/tool versions:

- cmake 4.4.4-1;
- clang/libclang/llvm-libs 23.1.1-1;
- make 4.4.1-3;
- gcc/g++ 16.2.1;
- pkgconf 3.0.7-1; and
- perl 5.42.2-2.

OpenSSL 3.6.5, strace 7.2, and OpenBSD netcat 1.238 are needed only by
`run-loopback-tls.sh`, not by the Rust library or release binary.

## 2. Checked address, SNI, Host, and no DNS

`CheckedResolver` implements `wreq::dns::Resolve`. It accepts exactly the URI
hostname recorded in the checked request and returns exactly one checked
`SocketAddr`; any other query returns `PermissionDenied`. The URI is built from
the separately held fields:

```text
https://<tls_server_name>:<checked_addr.port()>/<path>
```

and the `Host` header is installed independently. A non-zero port is mandatory.
This also avoids `ClientBuilder::resolve`'s documented behavior of replacing a
resolver-provided port with the URI port. Automatic redirects are disabled.
Automatic proxy discovery is also disabled with `ClientBuilder::no_proxy()`;
any future explicit proxy mode must pass through its own checked address and
name gate instead of inheriting process environment configuration.
Wreq's retry policy is explicitly `Policy::never()`: a retry must be a new
backend call after a new hallpass decision and spend.
The TLS server name is parsed with `url 2.5.9`, the same URL semantics wreq
depends on, and must be a bare, canonical `Host::Domain` with no userinfo, port,
query, or fragment. This rejects ordinary and alternate IPv4/IPv6 spellings
(`127.0.0.1`, `2130706433`, `0x7f000001`, `0177.0.0.1`, `127.1`, `127.0.1`,
and `[::1]`) before wreq sees them. Wreq intentionally skips DNS resolution for
literal URI hosts, so accepting any such spelling would bypass
`CheckedResolver` and violate the checked-address gate. Production should pass
an already-IDNA-normalized, lower-case DNS name into this boundary.

The complete absolute URI is parsed into `wreq::Uri` before a lease is issued,
and its serialized form must be byte-for-byte identical to the supplied form.
The worker sends that typed URI, so wreq cannot enter its `url::Url` fallback.
Spaces/control bytes combined with dot segments, fragments, backslashes, empty
targets, and query-only targets are refused before connect. Peer-observed HTTP/1
regressions prove literal dot segments, percent-encoded dot segments, root, and
query targets are emitted exactly as authorized rather than normalized.

The unit test `pinned_http_dial_preserves_header_order_and_case` uses the
deliberately unresolvable name `does-not-exist.invalid`, a listener on a checked
`127.0.0.1:<ephemeral>` address, and a different
`Host: host-is-separate.example:8443`. It observes that exact Host and request
bytes at the server and reports exactly one resolver call.
It also asserts that exactly one `Host` field is present on the wire. The
`reserved_wire_headers_are_refused_before_connect` regression supplies mixed-
case duplicate `Host` and `User-Agent` fields plus framing, hop-by-hop, and
proxy headers and observes that all are rejected before the listener receives
a connection. `Host` is parsed separately as the RFC Host-field form: one
canonical DNS name, canonical IPv4 address, or bracketed IPv6 literal, followed
only by an optional non-empty decimal u16 port. Raw or percent-encoded userinfo,
empty/non-numeric/out-of-range ports, unbracketed IPv6, malformed brackets, and
ambiguous delimiters fail before authorization; a nonblocking listener confirms
none of those negative cases connects. The DNS branch has an explicit canonical
ASCII policy: 1 to 253 total bytes, non-empty 1-to-63-byte labels, lowercase
letters/digits/interior hyphens only, and no terminal root dot. Regressions accept
the 63-byte-label and 253-byte-name boundaries, while `.org`, `.`, `..`,
`example..test`, a terminal dot, 64-byte labels, 254-byte names, underscores,
uppercase, and leading/trailing hyphens all fail without connecting.

The TLS test is:

```console
$ cargo build --release --offline --bins
$ ./run-loopback-tls.sh
PASS: SNI=sni.test, ALPN=http/1.1-only (h2 server-capable), address=127.0.0.1:38443, DNS=none, ambient_proxy=ignored
Evidence copied to spikes/impersonate/artifacts/ (gitignored).
```

The local OpenSSL server decoded the ClientHello as:

```text
TLS client extension "server name" (id=0), len=13
0000 - 00 0b 00 00 08 73 6e 69-2e 74 65 73 74  .....sni.test
TLS client extension "application layer protocol negotiation" (id=16), len=11
0000 - 00 09 08 68 74 74 70 2f-31 2e 31        ...http/1.1
ALPN protocols advertised by the client: http/1.1
ALPN protocols selected: http/1.1
EncryptedExtensions
  extension_type=application_layer_protocol_negotiation(16), length=11
    http/1.1
```

The traced process made one socket and one connect target:

```text
connect(... sin_port=htons(38443), sin_addr=inet_addr("127.0.0.1") ...)
```

There was no port-53 traffic and no other `connect(2)` target. The client
reported `resolver_calls=1` and worker `teapot-impersonate-tokio`. The script
sets uppercase and lowercase HTTP, HTTPS, and all-protocol proxy variables to
an active, unchecked netcat listener while clearing both no-proxy variables.
The proxy listener remains untouched. The script fails if it receives bytes,
if any connect target is not the checked loopback port, if DNS traffic is
present, or if the SNI extension is absent.
The server is configured with `h2,http/1.1`; the decoded ClientHello advertises
only `http/1.1`, and both OpenSSL's selection report and the decoded
EncryptedExtensions select `http/1.1`. The script fails unless all three
witnesses are present or if `h2` appears in the decoded trace. This is evidence
of the deliberate h1 restriction, not evidence that HTTP/2 SNI/authority
separation works.

All wreq automatic response decoders (gzip, Brotli, zstd, and deflate) are
disabled. `bytes_stream` is consumed one chunk at a time and refuses actual
encoded bytes beyond 1 MiB; `Content-Length` is not trusted. One regression
sends 1 MiB + 1 byte and sees an incremental cap error. Another sends a valid
gzip body with over 100:1 expansion whose decoded size exceeds the cap and
verifies that the exact small encoded bytes are returned instead of expanded.
M6 should feed these encoded chunks into teapot's existing bounded relay and
capture path; the Vec and 1 MiB cap are only the self-contained spike sink.

## 3. Private Tokio thread and API boundary

`ImpersonateClient::spawn` creates one named OS thread. That thread builds a
Tokio `current_thread` runtime and owns all `wreq` work. Callers hand `Request`
values through a zero-capacity `std::sync::mpsc::sync_channel` and receive
`Response` values through a standard-library synchronous channel. An atomic
single-flight permit is acquired before the caller performs its final gate
decision and spend, then held through the reply. Concurrent callers receive
`backend busy` before authorization and must re-enter the gate rather than
queue. Dropping the facade sends a shutdown command and joins the worker.

`Authorization` carries only standard-library values: an absolute `Instant`
deadline, revocation/stop generation, unique gate and decision IDs, a validated
copy of the complete `RequestScope`, and a shared atomic one-use claim. The scope
includes scheme, TLS name, checked address, Host, path/query, User-Agent, ordered
header names and values, and the certificate-verification mode. Its fields are
private and it is deliberately not `Copy`. Admission validates the gate identity,
exact scope, freshness, and unused claim; the worker validates the exact scope and
freshness again immediately before constructing the client. A generation watch
cancels an in-flight future after revocation. The complete client/send/body future
races one absolute deadline clamped to both the 10s backend maximum and the
authorization lease. It does not use wreq 6.0.0-rc.31's restartable response
timeout. Regressions prove foreign-gate, changed-address, changed-name, changed
Host, changed path/query, changed User-Agent, changed or reordered headers,
changed TLS-verification mode, replayed, expired, and revoked capabilities do not
connect. GET is the only method and is fixed structurally by the send API; a future
multi-method API must add method and body identity to `RequestScope`. A stalled
first request causes a second to be refused instead of queued;
in-flight revocation cancels the operation; and separate 125ms header and body
delays fail at one 200ms combined deadline.

The public API contains only these types:

```text
BrowserProfile
profile_for_user_agent(&str) -> Result<BrowserProfile, String>
Authorization { Instant, u64 }
RequestScope { String, SocketAddr, Vec<(String, String)>, bool }
AuthorizationGate::new/authorize_for(&RequestScope)/revoke
Request { Authorization, RequestScope }
Response { u16, Vec<u8>, usize, String }
ImpersonateClient::spawn(AuthorizationGate) -> Result<Self, String>
ImpersonateClient::try_reserve() -> Result<SendPermit, String>
SendPermit::send(Request) -> Result<Response, String>
available_profiles() -> Vec<String>
```

`cargo rustdoc --offline --lib -- -D warnings` passed, and searching the crate's
generated public rustdoc found no `tokio::` or `wreq::` type. The successful
loopback response identifies the worker thread as
`teapot-impersonate-tokio`.

## 4. cargo-deny, new licences, and notices

Using the repository's current `deny.toml` against this isolated lockfile fails
on exactly one new license expression:

```text
error[rejected]: webpki-root-certs 1.0.12
license = "CDLA-Permissive-2.0"
└── wreq 6.0.0-rc.31
```

All other declared license expressions in the spike already occur in or are
allowed by teapot's dependency policy. The spike-local `deny.toml` is the
ordinary allow-list plus `CDLA-Permissive-2.0`. With it:

```console
$ /home/bob/.local/share/mise/installs/cargo-cargo-deny/0.20.2/bin/cargo-deny \
    --offline --locked check
advisories ok, bans ok, licenses ok, sources ok
```

It reports only the policy's existing multiple-version warnings (`shlex` 1/2
and `syn` 2/3). The `cargo-deny` mise shim itself has no selected version on
this host, so the already-installed 0.20.2 binary was invoked explicitly.

Production packaging needs all of the following:

1. Add `CDLA-Permissive-2.0` to root `deny.toml`'s ordinary allow-list. It is
   used only by the Mozilla root-certificate data in
   `webpki-root-certs 1.0.12`.
2. Add `CDLA-Permissive-2.0` to root `about.toml`'s `accepted` list so the
   license text and `webpki-root-certs` attribution are generated.
3. Add a BoringSSL subsection to `about.hbs` (and its overview) that identifies
   `btls-sys 0.5.6` and reproduces the vendored
   `btls-sys-0.5.6/deps/boringssl/LICENSE`. Cargo-about otherwise sees only the
   Rust FFI wrapper's declared MIT license; it does not discover the separately
   vendored C/C++ library license. `artifacts/about.json` confirms that
   `btls-sys` is classified only as MIT.

The bone's expectation that the pinned BoringSSL copy still carries old
OpenSSL/ISC-style top-level terms is stale for this exact crate. Its 238-line
vendored `LICENSE` is now Apache-2.0. OpenSSL-attributed source files in the
vendored copy explicitly say they were relicensed under Apache-2.0. The same
file includes BSD-style notices for Go/Chromium support and test infrastructure
and explicitly says those parts are not compiled into `libcrypto`/`libssl`.
The safest notices implementation is still to reproduce that complete vendored
license file verbatim in the explicit BoringSSL subsection rather than trying
to trim it.

`wreq 6.0.0-rc.31`, `wreq-util 3.0.0-rc.14`, `btls 0.5.6`, and the remaining
new Rust packages are covered by already-accepted Apache-2.0/MIT/BSD/ISC/Zlib/
Unicode expressions. Regenerate and commit `THIRD-PARTY-NOTICES` after adding
the production dependency.

## 5. Stripped binary size

Both bins were produced by the same release profile (`codegen-units = 1`, thin
LTO, `strip = true`) from the isolated package:

```text
baseline       372,120 bytes (364 KiB)
impersonate  6,470,688 bytes (6.2 MiB)
delta        6,098,568 bytes (5.82 MiB)
```

`file` confirms both ELFs are stripped. The baseline is a standard-library
thread/channel facade; the impersonate binary exercises the same public facade
and therefore retains wreq, Tokio, BoringSSL, and the profile tables. HTTP/2 code
remains a transitive part of wreq, but the spike client cannot select it.
This measures incremental executable size, not total package size or duplicated
debug artifacts.

## 6. Header order/casing and malformed requests

Yes, for a rebuilt HTTP request. The client disables profile default headers
for the replay request, parses each supplied name/value through `http`'s typed
header types, and supplies a `wreq::header::OrigHeaderMap`. The loopback server
observed this exact order and casing, with exactly one `Host` field:

```text
Host: host-is-separate.example:8443
X-Zed: one
x-Second: two
User-Agent: Mozilla/5.0 ... Firefox/151.0
```

TLS emulation remains selected even when the profile's default header set is
disabled, but HTTP/2 is deliberately disabled. M6 can choose either
browser-profile default headers or the caller's rebuilt order, but cannot claim
full browser protocol fidelity or byte-exact forwarding from this backend.

Malformed requests are refused by construction. Invalid header names and
values (the test uses an embedded CRLF), invalid schemes, zero ports, malformed
or non-canonical TLS names, URL-canonicalized IP literal spellings, authority
delimiters, and paths not beginning with `/` are rejected before dialing.
The exact-URI check also rejects spaces/control bytes, fragments, backslashes,
empty targets, query-only targets, and any input the typed URI would serialize
differently. Literal and percent-encoded dot segments are allowed only when the
typed URI preserves them exactly, as confirmed by the HTTP/1 peer regression.
`Host` and `User-Agent` are accepted only through their structured fields; the
free-form list also rejects `Connection`, `Proxy-Connection`, `Keep-Alive`,
`Transfer-Encoding`, `Content-Length`, `Trailer`, `Upgrade`, `TE`, and proxy
authentication fields case-insensitively. `Host` must be a canonical DNS/IPv4
host or bracketed IPv6 literal plus an optional decimal u16 port; URI userinfo,
percent escapes, empty or invalid ports, and malformed brackets are rejected.
DNS names are validated directly as lowercase LDH labels with 63-byte label and
253-byte total limits; empty labels and a terminal root dot are not accepted.
Wreq then constructs a typed `http::Request` and its HTTP/1 codec supplies the
request line and framing. It cannot reproduce malformed request lines, bare-LF
headers, invalid header bytes, or conflicting raw framing.
Those cases must remain on teapot's native/raw-send backend, exactly as plan
9.4 says.

## 7. Profiles and User-Agent selection

The pinned `wreq-util` exposes 133 profiles. The authoritative list is printed
by `target/release/impersonate profiles`; grouped here without omission:

- Chrome (41): Chrome100, Chrome101, Chrome104, Chrome105, Chrome106,
  Chrome107, Chrome108, Chrome109, Chrome110, Chrome114, Chrome116, Chrome117,
  Chrome118, Chrome119, Chrome120, Chrome123, Chrome124, Chrome126, Chrome127,
  Chrome128, Chrome129, Chrome130, Chrome131, Chrome132, Chrome133, Chrome134,
  Chrome135, Chrome136, Chrome137, Chrome138, Chrome139, Chrome140, Chrome141,
  Chrome142, Chrome143, Chrome144, Chrome145, Chrome146, Chrome147, Chrome148,
  Chrome149.
- Edge (19): Edge101, Edge122, Edge127, Edge131, Edge134, Edge135, Edge136,
  Edge137, Edge138, Edge139, Edge140, Edge141, Edge142, Edge143, Edge144,
  Edge145, Edge146, Edge147, Edge148.
- Opera (16): Opera116 through Opera131 inclusive.
- Firefox (20): Firefox109, Firefox117, Firefox128, Firefox133, Firefox135,
  FirefoxPrivate135, FirefoxAndroid135, Firefox136, FirefoxPrivate136,
  Firefox139, Firefox142, Firefox143, Firefox144, Firefox145, Firefox146,
  Firefox147, Firefox148, Firefox149, Firefox150, Firefox151.
- Safari (29): SafariIos17_2, SafariIos17_4_1, SafariIos16_5, Safari15_3,
  Safari15_5, Safari15_6_1, Safari16, Safari16_5, Safari17_0, Safari17_2_1,
  Safari17_4_1, Safari17_5, Safari17_6, Safari18, SafariIPad18, Safari18_2,
  SafariIos18_1_1, Safari18_3, Safari18_3_1, Safari18_5, Safari26,
  Safari26_1, Safari26_2, Safari26_3, Safari26_4, SafariIPad26,
  SafariIpad26_2, SafariIos26, SafariIos26_2.
- OkHttp (8): OkHttp3_9, OkHttp3_11, OkHttp3_13, OkHttp3_14, OkHttp4_9,
  OkHttp4_10, OkHttp4_12, OkHttp5.

The spike's selector identifies family in the ambiguity-safe order Firefox,
Edge, Opera, Chrome/CriOS, then Safari (requiring both `Safari/` and `Version/`),
and chooses the current profile in that family: Firefox151, Edge148, Opera131,
Chrome149, Safari26_4, or SafariIos26_2. Unknown families fail instead of
silently becoming Chrome. Production should additionally parse the browser
version and choose an exact available version when one exists; if none exists,
it should either use the newest same-family profile while replacing all UA and
client-hint headers consistently, or refuse impersonation. It must never keep
an arbitrary old UA while presenting a different-version TLS profile,
because challenge clearance is bound to that identity.

## Reproduction summary

```console
$ cargo test --offline
15 passed; 0 failed

$ cargo rustdoc --offline --lib -- -D warnings
Finished; no tokio/wreq public type in generated rustdoc

$ cargo build --release --offline --bins
Finished

$ ./run-loopback-tls.sh
PASS (loopback only; checked address, SNI, http/1.1-only with h2 server-capable, no DNS/no other connect, proxy ignored)

$ ./measure-cold.sh
38.74 s; peak rustc 543968 KiB

$ /home/bob/.local/share/mise/installs/cargo-cargo-deny/0.20.2/bin/cargo-deny \
    --offline --locked check
advisories ok, bans ok, licenses ok, sources ok
```

The root-policy comparison was also run explicitly and failed only until
`CDLA-Permissive-2.0` was added, as described above.
