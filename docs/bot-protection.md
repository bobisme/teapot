# Bot protection

```sh
teapot guide bot-protection
```

The guide covers the diagnostic, manual clearance and automatic solving in
eligible jobs. The `doctor --target` diagnostic reports observations without
attempting a solve.
Scan, fuzz and HTTP crawl jobs default to one contained Chromium solve per
host and one retry when the job encounters a supported challenge. Operators
can disable solving per job with `--no-solve` or set `[challenge] solve = false`.
A solve has a budget of 90 seconds and 64 browser requests. Requests that
are challenged while it runs start no second browser. A request of the
same job for the same URL, port, vendor and headed mode waits for the
solve and shares its result. It does not count toward `[challenge]
host-limit`, because the solve decides it: the request that started the
solve sends the one retry, or the failed solve ends the host. Any other
challenged request to the host, including one of another job, counts as a
blocked answer as usual and goes on at once. A solve that fails ends the
host for the job. A solve fails
when it times out, when the browser fails or ends with no clearance, or when
the one retry is still challenged. The job starts no other solve for that
host and skips its later work. When no Chromium is found, no solve runs, and
the host is stopped after its blocked answers as usual. A plain `http://`
host gets no solve either: teapot stores a clearance only for an HTTPS host,
so it refuses the solve before any browser starts, with the reason
`plain HTTP: a clearance cannot be stored`. No solve runs either for a
challenge on a redirect hop, for a check's timing probe, for an answer
whose request may already have acted, or when the host is stopped for
blocked answers before a solve. A scan lists every
challenged host that it did not clear in `challenged_not_cleared`, with the
reason; `teapot scan status` shows the same list.

The bound: with `host-limit` L and per-host concurrency C, a job that uses
one port of a host whose solve fails sends it at most L + C challenged
requests. That is at most L counted blocked answers (the one that starts
the solve included), at most C − 1 requests that wait for the solve, and
the one retry. A waiting request is on the same port as the solve, and it
keeps its slot of that port until the solve ends, so at most C − 1 can
wait. Then the host is stopped, and a request that was waiting for a turn
is skipped too. Each other port the job uses adds at most C: the requests
already in flight there when the host stops.
If the count reaches L while the solve runs, for example from requests for
other URLs, the host is stopped, but the solve goes on. The solve browser's
own requests to the host still pass, and the retry of a solve that recorded
a clearance is still sent. Every other rule still applies to them: scope,
the pass, the per-host limit, a stop and the job's budgets. Teapot knows
the browser's requests by the solve that the job runs, never by their host,
headers or URL. A request of another job's solve, or of a solve that has
ended, gets no such pass. So past a count stop the job sends the host at
most the rest of the solve's budget (64 browser requests in 90 seconds, the
challenged page included) and the one retry. A host stopped any other way
gets none of them, and neither does a stopped job.

Macro replay solving requires `--solve`. Pair it with `--headed` to show the
solve browser for operator interaction.

A site can bind a clearance to the TLS hello that earned it, and the hello
includes the ALPN offer. Teapot records the offer with the clearance:
`h2,http/1.1` or `http/1.1`. Every request that carries the clearance makes
the same offer:

- A job's own request, a replay or a send carrying a clearance earned with
  `h2` offers `h2` too, even though such a request offers HTTP/1.1 only by
  itself.
- A request that a bound job listener relays offers `h2` only when the
  clearance was earned with `h2`. With `proxy.http2` on, an `http/1.1`
  clearance is relayed with an HTTP/1.1-only offer.
- The solve browser's requests offer HTTP/1.1 only, even when `proxy.http2`
  is on, so a solved clearance works on the job's retry.
- On the impersonate backend the hello offers `h2` where the Host field is the
  TLS name. A clearance earned under `http/1.1` narrows that offer to
  `http/1.1` before the request is sent; one earned under `h2` is sent with
  `h2` and is refused where the Host field rules `h2` out.

When a request cannot make the recorded offer, teapot refuses it before it
connects, with `clearance-alpn-unavailable` and the reason. Examples are an
upgrade request, a held race or a send on a fixed diagnostic backend for an
`h2` clearance, a listener with `proxy.http2` off for an `h2` clearance, and an
HTTP/2 race for an `http/1.1` clearance.

Every new connection makes the offer again. A retry on a fresh connection
after a pooled connection closed is an example. As a last check, teapot
compares the offer of the connection's hello with the recorded offer just
before it writes the clearance. If they differ, it writes nothing and refuses
with `clearance-alpn-unavailable`.

On a job's listener, such a refusal is the job's refusal. Teapot lists it in
the job's result and counts it toward `[jobs] max-refused`. After the job
ends, the request is refused with `job-ended`.

A clearance stored before teapot recorded the offer has no offer. Teapot does
not guess it. Every request that would carry it is refused with
`clearance-alpn-unrecorded`. Drop it with `teapot clearances drop HOST` and
earn it again.

`teapot clearances list` shows each stored clearance with its offer in the
`alpn` column: `h2,http/1.1`, `http/1.1`, or `unrecorded` for a clearance
stored before teapot recorded the offer. `teapot clearances show HOST` shows
one host, with the same `alpn` field and its times. Neither shows a cookie,
the User-Agent or a client hint.

A flow sent with a clearance keeps the identity it carried in the store, but
a new send built from that flow never uses it again. `flows replay`, `flows
race`, `flows minimise`, `fuzz start`, `scan start`, `params discover`,
`authz compare`, `findings repro --verify` and a macro made with `macros
create --from` start from the flow's request without its `Cookie` field,
`User-Agent` and `Sec-CH-UA` hints. If the host has a current clearance,
teapot adds it to each send. `flows replay --as-sent` refuses such a flow.

A browser earns an `h2` clearance on the main listener when `proxy.http2` is
on and the site selects `h2`. The challenge and the cookie request can share
one kept-alive client connection. The relay sends a response from an `h2`
origin to the HTTP/1.1 client with chunked framing, also when the origin
stated a length, so that HTTP/2 trailers can follow the body. The client
connection stays open.

The job solver supports a limited set of JavaScript clearance challenges.
Image CAPTCHAs and plain flow replay remain outside its coverage. The optional
impersonation backend can compare a browser profile in the diagnostic. Treat
any result as an observation of that exchange. Manual clearance is scoped to
its exact host and recorded identity. The target owner can allowlist an
authorized test source.

The impersonate backend is a reachability aid. It sends GET, HEAD, POST, PUT,
PATCH and DELETE. It runs up to `[jobs] concurrency` requests at once to one
host (4 by default); the rest wait for a turn, and a request that cannot wait
(64 already wait) is refused before anything is sent. The wait counts against
the request's own response timeout, and a stop ends it. A request body
goes out whole: under the request's own `Content-Length`, or chunked when the
request is chunked, with the framing header in its place. Teapot holds the
whole body before it sends it, so a body larger than the proxy buffer limit
(`[proxy] buffer-limit-bytes`, 8 MiB by default) is refused before anything is
sent. A header name that repeats (`Cookie`, a custom `X-A`) keeps every value
in the order given; the profile places the name once, and its values stay
together there. A repeated `Content-Length` or `Transfer-Encoding` is still
refused, as are chunk extensions, request trailers and upgrades. The response
head must come within the upstream connect timeout. The body then streams as
it arrives, with no limit on the whole exchange, under the same idle timeout
between reads and the same body limits as a native upstream's; a body cut
there leaves the flow interrupted, and a stop ends a body still streaming.
With `event-stream-idle-timeout-secs = 0` an event stream through this backend
is still cut after the upstream idle timeout.
Its TLS handshake follows the browser
profile, and so does its ALPN offer, `h2` then `http/1.1`. Over HTTP/2 it sends
the profile's SETTINGS, connection window and pseudo-header order; a server
that picks `http/1.1` gets HTTP/1.1. It offers `h2` only when the Host field
is the TLS name (with the port unless it is 443), because the HTTP/2
`:authority` comes from the TLS name; any other Host field gets an
`http/1.1`-only offer. The flow's `upstream_alpn` says which protocol the
server chose. Over HTTP/2 a request body goes out as DATA frames: the
request's `Content-Length` is kept, and a chunked request goes without a
length, since HTTP/2 has no chunked encoding. HTTP/2 could carry request
trailers, but the backend does not send them, so a request with trailers or
with a chunk extension (which has no HTTP/2 form) is refused before any byte
leaves, as on HTTP/1. It carries a DNS name only: the name is
the TLS server name, so a host that is an IP address (`127.0.0.1`,
`192.0.2.10`) cannot use it. A challenge from an address is reported and
recorded, and the host stays on native (the notice says it is an IP address;
reach the host by a name to use the impersonate backend). A request the backend
refuses names the check that failed, for example "the checked request scope is
invalid: DNS name must not be an IP literal or alternate numeric IP spelling".

Teapot does not switch a host on its own. `[challenge] auto-impersonate`
defaults to `false`. On the first challenge from a host on the native backend,
teapot reports that the host is behind bot protection. The CLI shows this as
advice in the JSON envelope and the text output, and the TUI shows the same
notice. It includes the exact command that switches that host, for example
`teapot upstream backend set app.example.test impersonate`. The command changes
that host's entry only; other hosts keep their backends. Restart the engine to
apply it. `teapot upstream backend list` shows the entries, and
`teapot upstream backend unset app.example.test` removes one (the host uses
native again after a restart). `teapot config set upstream.backend ...` still
works, but it replaces the whole map. A switched host goes through the
impersonate backend, with its limits, on every port, until you remove the entry
and restart.

To get the old behaviour, set `teapot config set challenge.auto-impersonate true`
and restart. The first challenge then switches the exact host for the engine's
lifetime, across its ports, and audits the change. Configs that already set
this key keep their value.

### Recover a host that a challenge switched

A switched host goes through the impersonate backend, so a later request it
cannot send unchanged (a raw send, a race, a body past the buffer limit) is
refused before anything is sent.
Nothing falls back to native on its own. The refusal (exit 4,
`backend-refused` or `native-required`) names the backend, the host and the
command that returns the host to native, for example
`teapot upstream override clear app.example.test`.

`teapot upstream override list` shows every runtime override with its cause: the
bot-protection vendor, the flow of the challenge and the time of the switch.
An override applies to every port of the host. `upstream override clear HOST`
returns that exact host to native on every port, at once and without a restart.
Other hosts keep their overrides. The clear is audited, and the TUI offers the
same clear (through the same command) when a send is refused this way. The
refused request is not sent again: send it again after the clear. It then goes
through scope, the pass, the allocator and the audit as usual, and the JSON
result of `requests send` and `flows replay` names the backend in each hop.

A crawl that meets this says so in its result. `refused_by_reason` counts the
requests the backend refused (`backend-refused`), counted once whichever send
they came from (a page, a form, the one retry after a switch). `backend_refused`
lists them by host: how many, the first few (method and URL), the refusal's own
message and the command that returns the host to native, and the crawl's advice
(type `backend-refused`) repeats that message and command, the same ones
`requests send` prints for the same refusal. For example, after a switch a
`--forms all` crawl refuses its POST form, never sends it, and advises
`teapot upstream override clear app.example.test`; clear the host and crawl
again to submit the form natively.

A runtime override lasts only as long as the engine that set it. A job's
stored result keeps the switch as evidence: read later, after the override
was cleared, after a restart or with no engine running, the job's advice and
a crawl's `backend_refused` message say the override has ended and offer no
`upstream override clear`, which would fail. The advice offers
`teapot upstream backend set HOST impersonate` instead, the persistent way to
present the fingerprint again.

After a clear, automatic switching stays off for that host until the engine
stops. A later challenge from the host is reported, once, and recorded as
evidence (tag `challenge`), but the host stays on native and the request is not
retried. To present a browser fingerprint for the host again, opt in through
config: `teapot upstream backend set app.example.test impersonate`, then restart
the engine. A host that config.toml sets to impersonate is not a runtime
override: `upstream override clear` refuses it and names
`teapot upstream backend unset HOST`, which applies after a restart.

To stop automatic switching for every host, run
`teapot config set challenge.auto-impersonate false` and restart the engine.
