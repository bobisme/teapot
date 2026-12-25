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

### What a scan says of a challenge

A scan that lost anything to a challenge is `incomplete: blocked-endpoints`,
and `scan start --wait` exits 3. There is no threshold: one request of one check
counts. The message says how much it was, once for each vendor:

```text
cloudflare challenged 1 of 1102 requests, so 1 point(s) of 1 endpoint(s) were
not fully tested (1 of 241 check runs lost or cut short: sqli.boolean)
```

An endpoint of which nothing could be judged is `blocked`, one that lost a part
is `partial`, and `not_tested` lists the same in the JSON result.

A request that got no whole answer counts in the same way, with a reason of its
own, `unanswered-endpoints`: some protections close the connection instead of
answering, and teapot cannot tell that from a crash or a slow line.

```text
2 of 1102 requests got no whole answer, so 1 point(s) of 1 endpoint(s) were not
fully tested (2 of 241 check runs lost or cut short: sqli.error, xss.reflected)
```

It does not count when the check asked for the same again and was answered, or
when it reports a finding with that request as its evidence.

What helps depends on what was challenged, and the advice says which it was:

- Only test requests, while the scan's ordinary ones were answered. If the
  protection acts on what the tests contain, a test behind a WAF tests the WAF.
  To test the site itself, have its owner let your address through, then scan
  again. The impersonate backend does not change that.
- Ordinary requests too. Earn a clearance or use the impersonate backend. If the
  challenges came after many requests, a lower `--rate` may do.

### What the impersonate backend can and cannot send

The impersonate backend is a reachability aid. It rebuilds each request with a
browser's TLS and HTTP/2 fingerprint, and refuses, before anything is sent, a
request it cannot send unchanged. It sends GET, HEAD, POST, PUT, PATCH, DELETE
and OPTIONS, so a browser's CORS preflight works. It refuses:

- every other method
- upgrades, so WebSockets too
- raw sends, races and malformed requests, which need the native backend
- request trailers, chunk extensions, and a repeated `Content-Length` or
  `Transfer-Encoding`
- a body over the proxy buffer limit (`[proxy] buffer-limit-bytes`, 8 MiB by
  default)
- a `User-Agent` or client hint that names a browser version with no profile
  (see [Browser versions](#browser-versions))
- a path or query with a character that a URL may not hold, such as `"`, `<`,
  `>`, a backslash or a backquote
- a host that is an IP address
- every request while teapot itself uses an upstream proxy (see
  [Behind an upstream proxy](#behind-an-upstream-proxy))

#### Browser versions

The newest profiles are Chrome 149, Firefox 151, Safari 26 and
Safari on iOS 26. Some older versions have none either. A
request that names a version without a profile is refused before anything is
sent, and the refusal names the version and the newest one that has a profile.
Teapot never sends another version's TLS hello under that name, because the
mismatch gives it away more surely than the native hello does. A client that
names no browser (curl, a script) gets `upstream.impersonate-default-profile`.

So an up-to-date Chrome or Firefox cannot use a host on this backend. Send the
host with native, or use a browser version that has a profile. While a browser
has no profile:

- A challenge to it never switches its host, whatever `auto-impersonate` says.
  The notice says why and offers no command.
- `teapot upstream backend set HOST impersonate` cannot know which browser you
  will use, so it does not warn.
- A clearance it earned is sent on native only. The impersonate backend refuses
  each request that carries the clearance, because the clearance brings the
  browser's `User-Agent` with it. Teapot's own browser can be such a one: it is
  the Chromium installed here, often newer than the profiles.
  `teapot clearances show HOST` warns about it.

#### How a request is sent

**Headers.** Headers go out in the request's own order, after `Host`, and the
browser profile adds none. So a browser that uses teapot as its proxy keeps the
order it is known by. A replay, a job or a client such as curl keeps its own
order too, which no browser may use, and a request without a `User-Agent` is
sent without one. A name that repeats (`Cookie`, a custom `X-A`) keeps every
value in the order given, but the values stay together at the name's first
place. Over HTTP/1.1 a request that came with a `Connection` header is sent with
`Connection: keep-alive` in the same place, whatever the header said, as on
native. The other fields it named are not sent, except `Host` and the body's
`Content-Length` or `Transfer-Encoding`, which every request keeps. Over HTTP/2
there is no `Connection`.

**Bodies.** Teapot holds the whole body before it sends it. The body goes out
under the request's own `Content-Length`, or chunked when the request is
chunked, with the framing header in its place. Over HTTP/2 it goes out as DATA
frames. The `Content-Length` is kept, and a chunked request goes without a
length, since HTTP/2 has no chunked encoding.

**HTTP/2.** The TLS handshake offers `h2`, then `http/1.1`, as the browser
profile does. Over HTTP/2 teapot sends the profile's SETTINGS, connection window
and pseudo-header order. A server that picks `http/1.1` gets HTTP/1.1. Teapot
offers `h2` only when the Host field is the TLS name (with the port unless it is
443), because the HTTP/2 `:authority` comes from the TLS name. Any other Host
field gets an `http/1.1`-only offer. The flow's `upstream_alpn` says which
protocol the server chose.

**Names.** The host's DNS name is the TLS server name, so an address
(`127.0.0.1`, `192.0.2.10`) cannot use this backend. A challenge from an address
is reported and recorded, and the host stays on native. The notice says that it
is an IP address. To use the impersonate backend, reach the host by a name.

A refusal names the check that failed, for example "the checked request scope is
invalid: DNS name must not be an IP literal or alternate numeric IP spelling".

### Turns, time limits and stops

The backend runs up to `[jobs] concurrency` requests at once to one host (4 by
default). The others wait for a turn. At most 64 requests wait, for all hosts
together, and one more is refused before anything is sent.

Each phase of a request has its own limit, as on native. A time-out names the
phase and the setting:

| Phase | Limit | When it runs out |
| --- | --- | --- |
| The request body from the client | `idle-timeout-secs`, 60 seconds by default, between two reads. The whole upload has no limit, as on native. | Nothing was sent. The client gets a 408. |
| The wait for a turn | `upstream-response-timeout-secs`, 120 seconds by default. Native gives a request the same time to get a stream on a full HTTP/2 connection. | Nothing was sent. |
| The connection, with its TLS handshake | `upstream-connect-timeout-secs`, 30 seconds by default, with the name look-up. A request on an open connection skips this phase. | Nothing was sent. |
| The response head | `upstream-response-timeout-secs`, from the open connection | The request may have been sent, so its outcome is unknown. |

`teapot requests send --timeout` replaces the response timeout, for the turn
too. A relayed request that runs out of time gets a 504.

While a request with a clearance waits for its response head, a clearance or
backend change waits for it too: at most the connect timeout, then teapot cuts
the request and its outcome is unknown. Without such a change, the request has
its full time.

One count differs from native. The transport does not say when a request's last
byte left, so the time to send the request counts towards the response head.

Teapot holds a request body until it is whole and only then sends the request.
Until then the request takes no turn, no place among the 64 that wait, and does
not hold up a clearance or backend change. When the body is whole, the request
asks for its place, so a queue that filled during the upload refuses it. A scope
change, a stop, a revoked or expired pass, or a clearance that changed or expired
during the upload also ends the request with nothing sent. Teapot connects after
the upload, to the address it looked up and checked before it. Native connects to
that address first and sends the body as it comes.

All bodies still coming in share one bound: 64 times `buffer-limit-bytes`, 512 MiB
by default. A request that would pass it is refused.

The response body then streams with no limit on the whole exchange. It has the
same idle timeout between reads and the same size limits as on native. A body cut
there leaves the flow interrupted. With `event-stream-idle-timeout-secs = 0`, an
event stream through this backend is still cut after the upstream idle timeout.

When something ends several requests together, teapot first withdraws the ones
that wait and only then cuts the running ones. A turn that comes free is never
given to a request that is ending too. This holds for a stop, a revoked or
expired pass, the end of a job, a client that closes its HTTP/2 connection, a
closed browser session and the engine's shutdown. Nothing is sent for the
requests that waited. A response body still streaming ends as well. A replay cut
there is recorded as stopped, with the request's byte count unknown.

- A job that used up its request budget or reached its refusal cap starts
  nothing new, but the requests it already admitted finish. `teapot jobs stop`
  cuts those too.
- Once the engine shuts down, no request is admitted. A new one is refused with
  `engine-stopping`.
- A scope change withdraws the waiting requests that it no longer covers. See
  [Changing the scope while requests wait](scope.md#changing-the-scope-while-requests-wait).

### Switching a host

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

A challenge switches the host only when the backend could send the challenged
request's headers. If its User-Agent and client hints contradict each other, or
a header is ambiguous or not text, the host stays on native, the notice says
so, and the next client's challenge can still switch it.

### Behind an upstream proxy

The impersonate backend cannot send through an upstream proxy
(`--mode upstream:...` or `proxy.mode`). While teapot uses one:

- A challenge never switches its host, whatever `auto-impersonate` says. The
  notice says that the host stayed on native and why, and offers no command.
- `teapot upstream backend set HOST impersonate`, and the same change through
  `teapot config set upstream.backend`, is refused before anything is stored
  (`impersonate-behind-proxy`). With no engine running, `proxy.mode` decides.
- A host that was already stored as impersonate keeps its entry, and every
  request to it is refused (`backend-refused`). Teapot never sends it with
  native on its own. The refusal names the proxy and the command back to
  native, `teapot upstream backend unset HOST`; restart the engine after it.
  `teapot upstream backend list` warns about such hosts.

### An IP address

The impersonate backend needs a host name, because a browser's TLS greeting
names the host. `teapot upstream backend set 192.0.2.7 impersonate`, and the
same change through `teapot config set upstream.backend`, is refused
(`impersonate-address-host`). Leave the address on native, or reach the host by
its name.

A `config.toml` that already has such an entry still loads. Every request to
the address is then refused (`backend-refused`), and
`teapot upstream backend list` warns about it. Remove the entry with
`teapot upstream backend unset 192.0.2.7` and restart the engine.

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

A crawl, a scan, a fuzz run or a race that meets this says so in its result.
`backend_refused` lists the refused requests by host: how many, the first few
(method and URL), the refusal's own message and the command that returns the
host to native now. The job's advice (type `backend-refused`) repeats that
message and command, the same ones `requests send` prints for the same refusal.
A race that could not start has them in its error's advice. Each request is
counted once, whichever send it came from (a page, a form, the one retry after
a switch).

Such a job never reads as "nothing found":

- A scan with an endpoint that got nothing but refusals is
  `incomplete: backend-refused`, also when other endpoints were scanned. The
  endpoint's state is `refused`: nothing of it was sent. The message names the
  hosts of these endpoints, and `refused_hosts` lists them.
- The message says once for each reason what was not tested, for example:
  "the impersonate backend cannot send `"`, `<` or `>` in a URL, so 3 point(s)
  of 2 endpoint(s) were not fully tested (4 of 24 check runs lost or cut short:
  xss.reflected)".
  `not_tested` has the same in the JSON result.
- An endpoint where the backend sent some requests and refused others, a probe
  of one point or a request of a check, is `partial`: not all of it was tested.
  The scan is incomplete for the same reason. Expect this on most hosts set to
  impersonate: the scan probes each point with `<` and `>`, and the backend
  refuses them in a path or a query. Scan such a host with native where you can.
- A crawl that read no page because of refusals is incomplete too:
  `crawl start --wait` exits 3. One that read some pages is not.
- A fuzz run that could send nothing at all ends with exit 4 (`send-refused`).

A teapot built without the impersonate backend refuses a host that is set to
it in the same way. The message says that this teapot lacks the backend and
that the target is not at fault.

For example, after a switch a
`--forms all` crawl refuses its POST form, never sends it, and advises
`teapot upstream override clear app.example.test`; clear the host and crawl
again to submit the form natively.

A runtime override lasts only as long as the engine that set it. A job's
stored result keeps the switch as evidence: read later, after the override
was cleared, after a restart or with no engine running, the job's advice and
its `backend_refused` message say the override has ended and offer no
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
