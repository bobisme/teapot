# The out-of-band interaction server

Blind server-side request forgery, blind XXE and blind command injection show
only when the target calls out. `teapot oob serve` is the place it calls. It
records every request that carries a label it minted, with the raw bytes and
their SHA-256, and gives them to the client that minted the label.

There is no default public server. A payload host name or URL tells its
owner which target is being tested, so you run your own on a host you
control.

What ships now: the HTTP interaction listener, the store, the clients and
labels, and the pinned API (bn-gwy8); with `--domain`, label host names, a
DNS listener, an HTTPS interaction listener with your certificate, and the
NS delegation check (bn-bze7); `teapot oob unmatched`, a local view of the
requests that carried no known label (bn-2gse); and the engine binding: `[oob]` in a project
and `teapot oob status`, `mint`, `poll`, `show` and `export` (bn-a4rr,
[Use it from a project](#use-it-from-a-project)), where `status` also shows
the delegation check. The design is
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

With a domain whose name servers point at this host:

3. `teapot oob serve --data /srv/oob --http 0.0.0.0:80 --api 203.0.113.5:8443
   --public-http http://203.0.113.5 --domain oob.example.net --dns 0.0.0.0:53
   --ns ns1.oob.example.net --public-ip 203.0.113.5 --https 0.0.0.0:443
   --https-cert /srv/oob-tls/fullchain.pem --https-key /srv/oob-tls/key.pem`.

   At the registrar of `example.net`, delegate `oob.example.net` to
   `ns1.oob.example.net` with a glue record `203.0.113.5`. `serve` checks the
   delegation when it starts, and prints what is wrong and the fix.

`serve` runs in the foreground until Ctrl-C or SIGTERM. It prints the data
directory, both listeners with their address class (`loopback`, `private`,
`public` or `wildcard`), the API pin and the callback URL shape. Add `--json`
for one JSON object instead.

`serve`, `client` and `unmatched` never start or reach an engine, and need no
project.

## Flags

| Flag | Meaning |
| --- | --- |
| `--data DIR` | The data directory. Default: the state directory's `oob/` (`$XDG_STATE_HOME/teapot/oob`). It is made mode 0700, and its files are 0600. |
| `--http ADDR:PORT` | The interaction listener, plain HTTP. Required, no default. A wildcard is taken only when written out (`0.0.0.0:80`, `[::]:80`). One address, so one IP family: an IPv6 address listens on IPv6 only, and the flag cannot be given twice, so one `serve` cannot take IPv4 and IPv6 targets at once ([One address per family](#one-address-per-family)). |
| `--api ADDR:PORT` | The API listener, HTTPS only. Required. It must differ from `--http`. |
| `--public-http URL` | The base of the callback URLs, `http://HOST[:PORT]` with no path. Without it the bound `--http` address is used and `serve` and `/v1/health` warn: behind NAT the server cannot know its public address. |
| `--max-store SIZE` | The most bytes stored, e.g. `512MiB`. Default `1GiB`. |
| `--domain NAME` | Match a label as the leftmost label of a name under `NAME`, in the `Host` and in DNS. Every flag below needs it; without it none of them is active. At most 226 characters, so that `<label>.NAME` is a host name. |
| `--dns ADDR:PORT` | The DNS listener, UDP and TCP on this one address. The address rules of `--http` apply. Needs `--ns` and `--public-ip`. |
| `--ns NAME` | A name server of the domain, repeatable: the apex NS answer. The first is the SOA's primary. Needs `--dns`. |
| `--public-ip IP` | The address the A or AAAA answer gives for every name at or under the domain, repeatable. Needs `--dns`. Not a wildcard. |
| `--https ADDR:PORT` | The HTTPS interaction listener. The address rules of `--http` apply. Needs `--https-cert` and `--https-key`. |
| `--https-cert FILE` | Its certificate chain, PEM, leaf first (for example a `*.oob.example.net` certificate). |
| `--https-key FILE` | Its private key, PEM. It must belong to the user `serve` runs as and must not be readable by its group or by others (`chmod 600`), or `serve` exits 2 with the fix. No certificate is made or fetched. |

One `serve` per data directory: it holds an exclusive lock, and a second one
exits 2 (`oob-in-use`).

### One address per family

Every listener is one address and one family. An IPv6 socket is
`IPV6_V6ONLY`, so `[::]:80` does not take IPv4, and `0.0.0.0:80` does not
take IPv6. Giving `--http` twice (one IPv4, one IPv6) is refused (exit 1),
and so is the same for `--api`, `--dns` and `--https`: the listeners, their
connection caps, their health entries and the callback URL are built for one
address each, and one `serve` per data directory is the rule. So pick the
family your targets use. A target that can reach only the other family
cannot call back; `--public-ip` may list both families, since an A or AAAA
answer only names an address. Serving both at once is a follow-up if a
real target needs it.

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

## Use it from a project

A project uses one server. Its engine is the only client: `teapot oob
status`, `mint` and `poll` run in the engine, and `show` and `export` read
what `poll` copied into the project, with or without an engine.
`teapot guide oob` lists the steps.

1. Store the client secret `client add` printed as a session secret. Its
   origin must be the API, because a session secret goes only to its
   session's origins:
   `teapot sessions create oob --origin https://203.0.113.5:8443 --secret
   client=@client.secret`.
2. Name the server in the project config. The keys apply when the engine
   starts:

   ```toml
   [oob]
   server = "https://203.0.113.5:8443"   # the --api listener
   pin = "sha256:..."                    # as serve and client add print it
   client = "oob.client"                 # SESSION.NAME of the session secret
   excluded-sources = ["198.51.100.0/24"] # optional: never a blind finding
   ```

   `oob.client` names where the secret is. The secret itself never goes in
   config.toml, and `config set` refuses a key named like a credential.
   `oob.excluded-sources` is optional: addresses and networks whose
   callbacks the blind checks judge as teapot's own (see
   [Verdicts](#verdicts)).
3. List the API's address and port in the engine's pass. The engine reaches
   the server only where the pass allows it, through the same address check
   as every upstream connection; under `--enforce`, playpen's policy holds
   too. When the pass does not allow it, `status`, `mint` and `poll` refuse
   (exit 4) with the pass's reason. The pass is asked again before every
   connection to the server, so a window that ends or a stop that latches
   in the middle of a poll refuses its next request (exit 4), and nothing
   more is sent. teapot never widens the pass or the sandbox for the
   server. With no pass the gate is unbound and admits the
   server, as it admits every address (`pass.required` refuses all of
   them).

| Command | Does |
| --- | --- |
| `teapot oob status` | Checks, in order: `config`, `resolve` (a pinned host first, as for any upstream), `connect`, `pin`, `credential`, `listener` and `delegation` (both from `/v1/health`). Each is its own result with a fix. The first that fails ends the run with exit 3; the ones after it are `skipped`. `delegation` is the server's NS delegation check: `ok` when the domain is delegated, `warn` with the NS names found and the server's fix when it is not delegated or unresolvable (DNS callbacks will not arrive; HTTP ones still do), and `not-applicable` on a server with no DNS listener. |
| `teapot oob mint [--purpose TEXT] [--job N] [--check ID] [--flow FLOW] [--point ID]` | Mints a label and records it with what it is for. `--flow` takes an ID, `@last`, `@-n` or `@sel`. Returns the label and every callback name the server gives: `callback_http` always, and with `--domain` `callback_host` (`http://<label>.<domain>/`), `callback_https` (with `--https`) and `callback_dns` (with `--dns`). A name the server does not give is absent from the reply, never an empty string. |
| `teapot oob poll [--label L] [--since T] [--until T]` | Copies this project's new interactions into the project and lists what it holds that matches, oldest first. It then judges the blind checks' labels of every scan that ended (see [Blind checks](#blind-checks)); `blind` counts the verdicts and lists the points it could not decide, the pending ones with when a poll can. Only a poll with no `--label`, `--since` or `--until` decides a pending point. |
| `teapot oob show ID` | One stored interaction and the label it came to, with every field the server gave (below). |
| `teapot oob export ID [--output FILE]` | The exact bytes: to `FILE` (mode 0600), or in base64 as `raw` without `--output`. Their SHA-256 is checked again before they are written. |

What `poll` keeps:

- An interaction is copied once. Its id is the server's, so a second poll
  copies nothing and counts it under `held`: held means the same id, label,
  SHA-256 and length as the stored row. The raw bytes are stored byte for
  byte after their SHA-256 is checked against both the listing and the
  `teapot-raw-sha256` header. A mismatch refuses (`oob-digest-mismatch`) and
  stores nothing.
- An id the project holds that the server lists with another label, digest
  or length is changed evidence. `poll` counts it under `changed` (the first
  32 ids in `changed_ids`), never fetches it or writes over the stored row,
  and ends with exit 3 (`oob-interaction-changed`).
- The server is not trusted for sizes, even when pinned. A page with more
  than the 100 interactions asked for is refused (`oob-page-too-long`). An
  interaction whose listed length, head or body is past the server's own
  capture limits (a 32 KiB head, a 64 KiB body) is refused
  (`oob-interaction-too-large`). The raw bytes are read up to the listed
  length and refused past it (`oob-answer-too-large`). An error answer is
  read under its own 64 KiB bound whatever the listed length, so a client
  removed between the list and the fetch is still `oob-credential-refused`. Fetched interactions
  are written in batches of at most 4 MiB, so a poll holds no more than
  that. Each refusal is exit 2 and keeps the rows written before it.
- Only interactions of labels this project minted on this server, with this
  pin, are copied. When the client is shared with another project, the
  server returns that project's interactions too: `poll` counts them under
  `foreign`, warns (`oob-shared-client`) and copies none. The store refuses
  an interaction whose label is not the project's, and the foreign key
  refuses it again. Give each project its own client.
- `show` and `export` read only the project's store, so another project's
  ids are unknown here (`no-such-interaction`).
- Every field the server gives about an interaction is kept, and `poll` and
  `show` print it: `source_verified`, `sni` (HTTPS), `dns` (the question:
  `name`, `qtype`, `type_name`, `qclass`, `transport`), `note` (what the
  server noticed while matching), `no_request` and `request_unmatched` (see
  [HTTPS](#https)). `source_verified` is `false` for a DNS query over UDP,
  and a blind check's finding from such a query says in its detail
  (`source_claim`) that the source address is a claim, not proof. A row
  copied before teapot kept these fields has `source_verified` `true` for
  HTTP and HTTPS and `false` for DNS, and `no_request` `true` for an HTTPS
  row with no request. A server that does not send `source_verified` (an
  older one) leaves it unknown: `null` in JSON, `unknown` in text, and a
  finding says "source not reported by the server", not that the source
  is a claim.
- A row the server wrote is never refused for its size. The server writes
  each text field within the bound `poll` checks, and names any field it
  cut in `cut` (see [Interactions](#interactions)). A row past those
  bounds can only come from a server that does not follow them, and `poll`
  refuses it.

The client secret is read from `project.db` when a command needs it, is
registered with the masker before it is used, and goes only into the
`Authorization` header of a request to the pinned API. It is not in any
output, audit row, log or error. A refused secret (a removed client) is
`oob-credential-refused`; the fix is to remove the session and create it
again with a new client's secret.

The client dials the API directly: it does not go through an upstream
proxy (`[upstream]`), and its requests spend no unit of the pass. Scope does
not apply to the server: it is not a target.

## Blind checks

Four active checks prove a flaw only by a callback to the server. They run
in a scan (`teapot scan start`) of a project that names an `[oob]` server.
The scan result has an `oob` part only when the scan selects a blind
check:

- With `[oob]`, a scan that plans one has the part (`state: ready`).
- Without `[oob]`, a scan whose `--checks` selects one does not plan it.
  The part says why (`state: not-configured` and the reason), and so does
  the advice (`oob-not-planned`). The scan runs its other checks. Not
  running the blind ones does not make it incomplete.
- Without `[oob]`, a scan with no `--checks` (the profile's checks, the
  blind ones among them) leaves the blind checks out and has no `oob` part.
- A scan that selects no blind check has no `oob` part.

| Check | Points | Payloads (each holds the label) |
| --- | --- | --- |
| `ssrf.oob` | query, body, header | the label's URLs and DNS name as the whole value: `http://<server>/<label>/`, `http://<label>.<domain>/`, `https://<label>.<domain>/`, `<label>.<domain>`, each when the server has it |
| `xxe.oob` | an XML element | two whole documents: an external entity whose system id is the label's URL, and the same as a parameter entity |
| `cmdi.oob` | query, body, path, cookie | `127.0.0.1` then, after each of `;`, `\|`, `&&`, a backtick pair and `$( )`, one command: `nslookup <label>.<domain>` (when the server answers DNS), then `curl -s <URL>`. No other command, no output read, no file written |
| `ssti.oob` | query, body, path, cookie | a Smarty `{fetch file="<URL>"}` and an Edge Side Include `<esi:include src="<URL>"/>` |

`ssti.oob` sends only constructs that fetch without running code. Jinja2,
Twig, FreeMarker, Velocity, Thymeleaf, Pebble, Django, Mako, ERB, Razor, Go
templates, Handlebars, Mustache, Liquid and Java EL have no such construct,
so they are left out; `ssti.arith` and `ssti.stored` cover them in band.

Each check mints one label per insertion point, check and scan
(`ctx:oob()`), through the same pinned client and pass gate as `teapot oob
mint`. The label is recorded with the job, the check, the endpoint's flow,
the point, the address the server saw the mint come from (teapot's own
egress) and the mint's three times. A send whose payload holds the label is
recorded with its flow and its write times, on the engine's clock: when
the sender began the write that sent the request whole (just before its
first byte over HTTP/1.1, or the frame that opened its stream over HTTP/2)
and when that write finished (after its last byte and the flush, or the
frame that ended the stream). The begin time is read before the write: a
target can read the request and call back before teapot's own task runs
again, so only a time read before the write is a lower bound of what the
target did with it. A callback is before the send only when it is before
the begin time. The window opens at the finish time: by then the target
had the whole request, so a slow write (a slow target, back-pressure)
does not use up the window. One time cannot serve both. "The first send"
below is the earliest such write. A retry of the same send (after a
login, a challenge or an unknown outcome) does not move it: the first
write that went out whole counts. Every send that carries a blind label
sets them the same way: a payload, a payload sent through a macro's link,
the control's own request, and the control sent through a link. A send
whose write times are not both known (its write failed midway, its
transport does not say when it began or ended, as the impersonating
transport does not) is recorded without them, and its label gives no
finding (`write-unknown`); one time is never taken for the other. A send
recorded by a teapot before store v23 kept only the finish: the upgrade
gives it that time as its begin too, the bound it was judged by before
(store v22 judged before-send against the finish), so a label pending at
the upgrade is judged as it would have been without it; a send that had
no finish has neither time. If a label cannot be minted (the server is unreachable, the
pin or the secret is refused, the pass does not allow it), the run sends
nothing and is unevaluated; every later run of that scan refuses at once
with the same reason, and the result's `oob` is `state: unavailable` with
it.

### The path-fetch control

A proxy, a scanner or a link unfurler on the path can fetch the URLs it
sees, or look up the names. It would fetch the payload's URL too, and that
would look like the target's callback. So each point also gets a second
label, its control, and the control goes where such a path looks: in the
same part of the request as the payload, where no application acts on it.
Every request that carries the point's label carries the control too, under
`teapot_oob_http`, `teapot_oob_host`, `teapot_oob_https` and
`teapot_oob_dns` (each when the server has that name), and always also in
the query:

| The point is in | The control goes |
| --- | --- |
| the query | in extra query parameters |
| a path segment | in extra query parameters only |
| a form body | in extra form fields |
| a JSON body | in extra keys of the object that holds the point (through any arrays) |
| an XML body | in a comment after the document's root element (`<!-- teapot_oob_http=... -->`) |
| a multipart body | in extra parts, before the close delimiter |
| a cookie | in extra cookies |
| a header | in extra headers `teapot-oob-http`, ... |
| a value inside another (base64, JWT, ...) | where the outermost value is |

So anything that scans that part of the request for URLs or names sees
the control's beside the payload's. Before the run's first payload, the
engine also sends the endpoint's request as captured (the point holds its
captured value) with the control written the same way. A path that fetches
only the first URL it sees, or only one in a request new to it, calls that
one.

Every send of the control is recorded under the control label, a payload's
also under the point's label. If the control cannot be written, no payload
that carries the label is sent (`oob-control-unsent`), and the point is not
tested: the result counts it (`oob.uncontrolled`, advice
`oob-uncontrolled`). That happens for a JSON value that no object holds (a
document that is a bare array or value), a multipart body whose type or
framing is not the strict one, a body with `Content-Encoding`, and a
callback name an XML comment cannot hold. The same holds when the
control's own request is not answered or not recorded.

A path segment has no part that no application acts on (any segment can
route), so its control is only in the query. A path that fetches URLs it
finds in the path and never reads the query is not covered: a callback
there can be such a path's, not the target's.

All four checks get the control, because each one writes the label's URL
or host name into the request as text, which is what such a path acts on:

- `ssrf.oob` sends the URL or the name as the value.
- `xxe.oob` sends it as an entity's system id. A path that extracts URLs
  from the body sees it there, and the control in the comment beside it.
- `cmdi.oob` sends it after `curl -s` and `nslookup`. A path that fetches
  URLs, or looks up names it sees (some intrusion detection does), sees it.
- `ssti.oob` sends it inside a Smarty `{fetch}` or an ESI include. An ESI
  processor that evaluates the include is the flaw itself; the control is
  not an include, so it does not fetch it.

The control's own request is one more send per point, counted with the
payloads in the plan (`plan.stages.payloads`) and in the result
(`oob.controls`).

If anything calls the control label (from any source) by the time the
point is decided, the path fetches what it sees. The point's interactions
are then `path-fetch`: no finding, and shown in `inconclusive`.

### Verdicts

At its end the scan waits until its points can be decided, at most
`--oob-wait` seconds ("The wait"; 0 collects at once, and a stop ends the
wait), collects the callbacks and judges each interaction of its labels
once. The first rule that applies
decides:

1. `control`: an interaction of a control label. It makes the point's
   interactions `path-fetch`.
2. `no-send`: no send that carried the label was recorded.
3. `write-unknown`: a send that carried the label lacks a write time
   (either one), so the window has no bound. Inconclusive: it fails
   closed, never a finding.
4. `no-control`: a send of the label did not carry its control, or the
   control's own request was not recorded (a label minted by an older
   teapot). Inconclusive.
5. `path-fetch`: the point's control label was called. Inconclusive.
6. `unknown-source`: the source address does not read.
7. `source-excluded`: it came from the excluded set, over a verified
   source (see below):
   - the address the server saw the mint come from. That is teapot
     itself, or a target that shares teapot's egress: one on the same host,
     or behind the same NAT. Teapot cannot tell the two apart, so this is
     never a finding. It is inconclusive, and the result says the target
     shares teapot's egress (`same_egress`, counted under
     `source_excluded` and `excluded_egress`, advice `oob-same-egress`). To
     decide, scan from a host with another egress address.
   - a network of `oob.excluded-sources`: other addresses of your own
     (a second scanner, a proxy you run, a monitor) whose callbacks must
     never count. Each entry is an address or `ADDRESS/PREFIX` with no
     host bits set (`198.51.100.0/24`, `2001:db8::/32`; an IPv4-mapped
     IPv6 network is refused: write the IPv4 form), at most 64. A bad entry
     or a longer list is a config error, never skipped. The list is kept
     with each label when it is minted, so changing it later does not
     judge older labels again. It is judged exactly as the egress is, by
     the same rule: inconclusive, counted under `source_excluded` and
     `excluded_listed`, shown in `inconclusive`, with the advice
     `oob-excluded-source`.

   Only a verified source is excluded. A DNS query over UDP can be sent
   with any source address, so its source is a claim (`source_verified`
   false), and so is one the server did not report on. Such an interaction
   is judged as if it came from elsewhere: a forged datagram that claims
   teapot's egress or a listed network cannot hide a callback. If it
   becomes a finding, the finding says the source is a claim
   (`source_claim`) and which excluded address it claims (`excluded_claim`:
   `egress` or `excluded-sources`).
8. `before-send`: it came certainly before the first send that carried the
   label began to be written (see [The clock](#the-clock)).
9. `after-window`: it came more than `--oob-window` seconds after the
   first send that carried the label finished being written (see
   [The window](#the-window)). The
   window is kept with the label, so a later `teapot oob poll` applies the
   same bound.
10. Otherwise it is the check's finding at the endpoint and point, once the
    point is decided (see [Deciding](#deciding)); until then it is
    `pending`. Its evidence is the sends that carried the label and can
    have come before the interaction. Its detail names the label, its
    control, the window, the first send's flow and write times (`at`, the
    finish, and `began`), the
    callbacks (below), the egress and the excluded networks kept with the
    label. The client secret is never in it.

A label can be called back many times: a command run after each of five
separators, a name looked up and then fetched, a resolver that asks again.
All its callbacks that are findings make one finding. Its detail counts
every one (`interaction_count`) and keeps the first 8 judged
(`interactions`): each with its id, protocol, source, `source_verified`
and `source_claim`, time, method, target, host, SNI, DNS question, note,
raw SHA-256 and length. Each text field is scrubbed whole first (secret
formats, URL user information), and only then cut to its own bound (256
bytes for the target, host, SNI, note and DNS name), as written in JSON.
A cut never comes first: it could split a password from the `@` that marks
it. A field over 16 KiB is not scrubbed in parts: it is withheld whole
(`[withheld: too long]`), and so is a cut text that scrubbing again would
change. `shortened` names the fields cut or withheld. So one kept
interaction is at most 4096 bytes and the list at most 32 KiB, half of
what a detail may hold. The engine copies each interaction whole: a
listed time, protocol or address longer than the project keeps is
refused (`oob-interaction-too-large`), never cut.
`findings show` (JSON and text, a `Callbacks` section) and every export
show the count and the kept ones (the detail in JSON, `callbacks` in the
SARIF result's properties, a `Callbacks:` line in Markdown). A finding
recorded before this (one `interaction`) becomes a list of it when its
label is called again.

`oob.matched` counts each verdict. `findings` counts distinct findings: a
callback that merges into a finding already counted is not counted again,
however many ids `finding_ids` lists (at most 50). `inconclusive` lists the
first 50 points that could not be decided, once per label and verdict,
with the check, the endpoint, the point and the label; a pending point's
entry also says when a poll can decide it (`decide_after`).

A finding recorded by a `teapot oob poll` after its scan ended is marked
`late` in its detail. A running scan's labels are judged only by its own
end. Each verdict is kept (`oob_verdicts`), so an interaction is judged
once. When the scan minted labels and could not collect their callbacks,
it is incomplete (`oob-unpolled`); a later poll still judges them.

A scan that ends with a point not decided yet is incomplete too
(`oob-pending`): the point's window and the storage delay had not passed
when the scan collected ("Deciding"), whether or not a callback had come
(`oob.undecided` counts them). A finding may still come from it, so every
gate that reads the scan's completeness treats it as it treats any
incomplete scan. `--fail-on`
fails its gate with reason `incomplete` (exit 3, not 0), a `--baseline` gate counts it
`run-incomplete`, and `baselines save` needs `--allow-incomplete`. The
advice gives the latest decide time (`oob.decide_after`) and `teapot oob
poll`. A later poll that decides the points does not rewrite the scan's
result: the scan stays incomplete, and the poll's reply counts the points
it decided and their findings (late). The default wait decides every
point within the scan ("The wait").

A blind finding names the session the scan sent as. Whether that session
was the same principal right before and right after each send that carried
the label is checked by the identity probe ("Session drift").

### Session drift

A callback proves that a party saw the label. If the session the scan
sent as logged out, or became another user, around the send that carried
the label, the finding may not be that user's. The identity probe checks it (scourge
ADR SSRF-06). Declare it on the session, in `config.toml`:

```toml
[sessions.alice]
probe = "https://app.example.test/api/me"            # a page that names the logged-in user
principal = { from = "json_pointer", expr = "/user" } # how to read the name from it
```

`probe` is the page `teapot sessions check` asks. `principal` is a macro
extract rule without its variable name: `from` is `json_pointer`,
`css_selector`, `regex`, `header` or `set_cookie`, and `expr` is checked
and read exactly as in a macro step. `principal` needs `probe`; a bad
rule fails the config load.

A scan whose blind checks run and that sends as such a session reads the
name right before and right after each send that carries a label (each
payload, and the point's path-fetch control): a bracket per send. Each
probe is one `GET` of the probe page, as the session, admitted like the
scan's other sends (scope, the pass, the budget), with no redirect
followed. The probe before a send may log the session in, as any send of
the scan would. The probe after never does, so a send that logged the
session out shows as logged out. Each probe's flow carries the tag
`identity-probe`.

Sends one after another share a probe: the reading after a send is the
reading before the next when it read a name and the scan admitted nothing
else in between, so N sends in a row cost N+1 probes. A send that runs
beside other sends gets its own probe before it.

The name is read exactly: the bytes the rule reads, nothing trimmed, and
for `json_pointer` the JSON type too, so `"alice"` and `" alice "` are two
names, and so are the number `1` and the string `"1"`. A number is its own
text, as the body writes it. A JSON `null`, an empty value or nothing at
all reads no name; a `regex` rule reads nothing from a body that is not
UTF-8. Each reading is kept as the full SHA-256 of the scan job, the type
and the length-prefixed bytes, with the send (`oob_sends.identity`), and
two readings are one name only when the digests are equal. Neither the
name nor its digest is shown, logged or exported.

A blind finding, recorded by the scan's end or by a later `teapot oob
poll`, is marked doubtful when a bracket of a send that carried its label
gives one of these (the first such send, in the order they were written):

| Doubt | When |
| --- | --- |
| `identity-probe-failed` | a probe before or after the send got no usable answer: refused, no whole answer, a challenge, an answer that matched the session's logged-out rule, a status that is not 2xx |
| `identity-unread` | a probe's answer did not hold a name where the rule reads |
| `session-drift` | the probes before and after the send read different names |

A doubt is information: the finding keeps its state and severity, and
still fails `--fail-on`. The doubt says the session, the send (its flow),
which probe and why, and the flow of that probe; never a name or a
digest. `findings show`, the three exports and the scan's
`findings.doubtful` list show it. The doubt is written with the finding
and its verdict, in one write. A finding keeps its first doubt: one
already doubtful (`control-late`) is not marked again, and a late
control's doubt does not replace an identity doubt.

The limit of the method: a bracket sees the name at its two ends only. A
switch to another user and back inside one bracket is not seen. With one
send at a time that window is the send's own round trip (the target
switches, acts and switches back before it answers). With sends that run
at the same time, another send of the scan can also run inside a bracket,
and a switch and back made by those sends inside it is not seen either;
`[jobs] concurrency = 1` narrows it to one send at a time per host.

The scan's oob part has `identity`: the session, `state`, `why`, and the
counts `brackets` (sends bracketed), `doubted` (of those, the ones that
gave a doubt) and `probes` (probes sent). `state` is `same`, `unsent` (no
send carried a label), `unchecked`, or the first doubt a bracket gave
(`pending` while the scan runs). The advice `oob-identity-doubt` says the
doubt once. With a named session that declares no `principal` (or no
`probe`), nothing is sent: `state` is `unchecked`, and the advice
`oob-drift-unchecked` says once that drift was not checked. With no named
session, there is no `identity` and no advice. A poll's tally counts the
findings it recorded doubtful by a bracket (`identity_doubted`).

### Deciding

A path can call the control later than the payload: an unfurler with a
queue, a slower DNS path. So no finding is recorded while a call of the
control that counts could still come, and nothing is recorded and then
taken back. An interaction that would be a finding is `pending`: counted
(`pending`), listed in `inconclusive` with `decide_after`, never in the
findings, and with no verdict kept, so the next collection judges it again.
The advice (`oob-pending`) says when to poll.

The point is decided by the first collection, the scan's end or a `teapot
oob poll`, that

- lists every interaction the server holds: no `--label`, `--since` or
  `--until`, and not cut (`oob-poll-cut`), and
- starts after `decide_after`: the first send's write finish, plus the spread of the
  clock bounds (the mint's round trip), plus the window, plus the server's
  storage delay.

The storage delay is how long after an interaction's time the server may
store it. A request's time is its first byte, and it is stored once it has
been read, within the server's read timeout. An HTTPS connection that sends
no request is stored when its handshake and idle timeouts have run out.
The engine reads these timeouts from the server's health and adds 2 s for
the write itself: with the server's defaults, 12 s without `--https` and
42 s with it. A server whose health does not list them decides nothing:
a collection that has a blind point to decide fails with `oob-no-delay`
(one with none never reads the timeouts). When the window has closed and
the delay has passed, every call of the control in the window is in the
listing. If there is one, the point is `path-fetch`; otherwise the
interaction is the finding. A control called after that is past the
window and decides nothing.

It does make the finding doubtful. A finding whose point's control has a
callback judged `control` carries `doubt`: `reason` `control-late`, `at`
(the time of the control's first callback judged `control`, the server's
clock), the control's `interaction` and `label`, its `source` and
`source_verified`. The rule holds whatever came first and whichever
process wrote it: the control's first verdict marks the findings of its
points in the same write, and a finding is written in one write with its
verdict, which marks it when its control was judged called already (by
another poll, say). The path may fetch what it sees on a queue slower
than the window, so the finding's callback may have been the
path's. `findings show` shows the doubt (JSON and text), and so does every
export (`doubt` in JSON and SARIF, a `Doubt:` line in Markdown). The poll's
tally counts what it marked (`doubted`, `doubted_ids`), with the advice
`oob-control-late`, and a scan's `findings.doubtful` lists the doubtful
findings it found. A finding keeps its first doubt.

Teapot looks for a control's findings once: at the first collection that
judges the control called. A target that calls the control again and
again makes no more of this work: the doubt is decided at the control's
first verdict, and each later callback or finding reads it by its key. A
collection also looks for the findings of controls judged called whose
findings were never looked for, at most 200 a collection (the next one
goes on): an older teapot wrote the control's verdict and the search
apart, so a process that stopped between them left them unsearched.

Doubt is information, not a pass. The finding is not removed, and its
verdict, state and severity stay. A doubtful finding still fails
`--fail-on` and counts in `findings.by_severity`, in baselines and in
exports like any other. To decide it, look at the control's interaction
(`teapot oob show ID`), then scan the point again or dismiss the finding
with a reason.

`teapot oob status` counts the interactions of ended scans that no
collection has judged yet (`undecided`); a poll judges them.

### The window

`--oob-window` (default 60 s, 1 to 86400) bounds how long after the first
send a callback counts. A point becomes a finding only after its window
has closed, so the window also delays every finding: with the default,
about 72 s after the point's first send (60 s, the round trip and the
12 s delay). With the default wait the scan's end waits for that, so a
default blind scan ends with every point decided; a shorter `--oob-wait`
leaves the last points undecided, and a `teapot oob poll` after their
`decide_after` decides them.

60 s is the default because the four checks' callbacks are made while the
target handles the request (a fetch, a parse, a command, a render) and
arrive within a second or two; a target that queues the work (a webhook
worker, a background job) usually reaches it within a minute. A longer
window would delay every finding for the rare later callback, and the
later a callback comes, the weaker its link to the send. For a target known
to work later, give a longer window, up to a day.

### The wait

A point is decided by time, not by what came: once a collection that
listed every interaction started after its decide time (first send, the
clock bounds' spread, the window and the storage delay). A point with no
send can never give a finding, so it is decided. At its end the scan reads
the storage delay, works out the latest decide time of its points, and
waits until then, until `--oob-wait` runs out or until it is stopped,
whichever is first; then it collects once. Collecting earlier would
decide nothing, so the wait ends as soon as every point can be decided.

With no `--oob-wait` the most it waits is the window, the storage delay
and 5 s, at most 300 s. A point's decide time is at most that long after
the end begins (its first send was before the end), so a default blind
scan ends complete: with the defaults, at most 77 s (60 + 12 + 5) without
`--https` and 107 s with it, less the time since the last point's first
send. That is the trade-off: scan time against completeness.

- To keep a scan short, give a shorter `--oob-wait` (0 collects at once).
  The points whose window is still open are undecided, and the scan is
  incomplete (`oob-pending`): `--wait` fails its `incomplete` gate (exit 3),
  even if nothing would have come. A later `teapot oob poll` decides them;
  the scan's result stays incomplete.
- A shorter `--oob-window` shortens the wait, at the cost of the callbacks
  of a target that works later.
- A window past about 280 s cannot fit in the 300 s bound: such a scan
  ends incomplete, and a poll decides its points.

### The clock

The server's clock and the engine's are not the same clock. The mint gives
four times: the engine's just before the request was written, the
server's when the request's first byte arrived and when it made its answer
(after it stored the label; both to the microsecond), and the engine's
just after the answer was read. The request arrived after it was written,
and the answer was made before it was read. So the server's clock runs
ahead of the engine's by at least (the server's answer time minus the
engine's read time) and at most (the server's arrival time minus the
engine's write time). The two bounds differ by the mint's round trip less
the server's own work on it: the network's part. One server time could
not narrow them, wherever it was taken, since it moves both bounds alike.
A mint answer whose times do not fit (an arrival after the mint or the
answer, or more time on the server than the round trip took) is refused
(`oob-api-error`), and a server that does not give both times runs no
blind check (`oob-no-egress`).

- An interaction is `before-send` only when it is before the first send's
  write began, even with the least the server's clock can run ahead. A
  callback the target made after the send is never judged before it,
  however close the target is to the server and however late teapot's
  own task runs after its write.
- The window ends at the first send's write finish plus the window, read
  with the most the server's clock can run ahead.

The cost: an interaction less than the network part of one mint round
trip before the first recorded send counts as after it. Only a party that saw the label before
that send can make one, and only the run's own sends give the label out.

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
- the source and local address and port, and the protocol (`http`, `https`
  or `dns`);
- whether the source is verified (`source_verified`, see
  [Sources](#sources));
- the method, the target and the `Host`, as text: each byte outside
  printable ASCII, and `\` and `"`, is escaped (`\xff`, `\r`, `\\`),
  as `oob unmatched` shows a request. Each has a bound on the escaped
  text: 256 bytes for the method, 8 KiB for the `Host`, and the rest of
  32 KiB for the target. A field past its bound is cut at a whole escape
  and named in the interaction's `cut` list (`sni` and `note` too, which
  the server writes itself and never cuts in practice). The exact bytes
  are always in the head and the raw export;
- the head as received and the body (chunk framing removed), each with a
  truncated flag;
- the raw bytes exactly as read for that request, and their SHA-256;
- over HTTPS, the TLS server name (SNI) the client sent, if any.

Over HTTPS, a handshake alone can also be an interaction (see
[HTTPS](#https)).

### Sources

The source of an interaction that came over TCP (HTTP, HTTPS, DNS over
TCP) is verified: the TCP handshake shows that the peer receives packets at
that address. The source of a DNS query over UDP is a claim, not proof:
anyone can send a datagram with another address as its source. Every
listed interaction says which it is, `"source_verified": true` or `false`.
A label in a UDP query still proves that someone asked for that name; it
does not prove who.

An unverified source is also kept out of the unmatched table: a UDP query
with no known label is counted (`unmatched.unverified` in `/v1/health`) and
nothing of it is kept, so forged sources cannot take the table's 4096
source rows from genuine ones. Rows kept before this rule (store version 3
and older) stay.

### Label host names

With `--domain`, the label can also be the leftmost label of the `Host`:
`<label>.oob.example.net`, in any case, with or without a port. When the
path and the `Host` both carry a label and they differ, the interaction is
recorded under the `Host` label, and its `note` says so. A `Host` under the
domain whose leftmost label is a label that was never minted is unmatched,
whatever the path says. A `Host` under the domain whose leftmost label is no
label (`www.oob.example.net`, or the domain itself) leaves the path to
decide. Only the `Host` header is read, not the authority of an
absolute-form target.

### DNS

`--dns` answers for the domain only, and asks no one anything: no
recursion, no forwarding.

| Query | Answer |
| --- | --- |
| A or AAAA, at or under the domain | the `--public-ip` addresses of that family, TTL 0 |
| NS or SOA at the domain itself | `--ns`; an SOA with the first `--ns` and `hostmaster.<domain>`; TTL 300 |
| any other type or class at or under the domain | an empty `NOERROR` |
| any name outside the domain | `REFUSED`, no records |
| unreadable (two questions, a pointer loop, a cut name) | `FORMERR` (`NOTIMP` for another opcode), a bare header |
| shorter than a header, longer than 512 bytes, or a response | dropped |

No name under the domain is `NXDOMAIN`. Answers are authoritative (`AA`).
A query whose leftmost label is a minted label is recorded before it is
answered, in any case (resolvers mix the case): protocol `dns`, the `dns`
question (the name as received, type, class, `udp` or `tcp`), the source,
and the DNS message as received as the raw bytes (over TCP, without its
two-byte length). Any other query at or under the domain goes the unmatched
path.

A UDP reply is at most twice the size of the query that caused it, and at
most 512 bytes. A longer answer is sent with `TC` and the question alone,
which is never longer than the query, and the resolver asks again over TCP,
where it gets every record. This holds for every reply over UDP, `REFUSED`,
`FORMERR` and `NOTIMP` included. So a spoofed UDP query reflects at most
twice its own size to the address it names, and the rate bounds (500
queries a second in all, 50 from one source) cap what that adds up to. A
single A or AAAA answer to a short query fits: `x.oob.example.net` asking
for AAAA is 35 bytes, and its answer with one address is 63. Larger record
sets go over TCP.

Why not zero amplification: a DNS answer repeats the question and adds its
records, so it is always longer than its query. A bound of one times the
query would send every answer, even one address for a label, to TCP, and
many resolvers and targets then give up or retry slowly. Twice the query is
the smallest bound that lets the common lookup of a label take one UDP
exchange. `/v1/health` counts the bytes of every UDP datagram received
(`dns.queries.udp_bytes_in`, dropped ones included) and of every reply sent
(`udp_bytes_out`), so the ratio the server actually reflects is visible. A query for
a minted label is recorded when it arrives, whichever transport the
answer then takes. An answer holds at most 256 bytes of records beside the
question it repeats, and `serve` refuses `--ns` and `--public-ip` lists that
would make one longer. That bounds the TCP answer; the size bound above is
what limits reflection over UDP.

### HTTPS

`--https` is the interaction listener over TLS (1.2 or 1.3, `http/1.1`),
with the certificate and key you give. Requests are matched and answered as
on `--http`.

A target that opens `https://<label>.<domain>/` and refuses your
certificate sends no request, but its TLS server name (SNI) already proves
the callback. So a connection whose `ClientHello` carries a minted label in
its SNI, and that ends with no request, is recorded as one interaction with
`"no_request": true`. That covers a target that refuses the certificate,
one that stalls in the handshake (it is cut at the 10 s handshake timeout),
and one that finishes the handshake and closes, or sends nothing within the
30 s idle timeout. The row has protocol `https`, the label, the SNI, the
source and local address, and the time the server read the `ClientHello`.
The server reads the SNI from the `ClientHello` as it arrives, before the
TLS library checks it, so a hello the library then refuses (TLS 1.0, or no
`signature_algorithms`) is recorded too. It reads ahead at most 65,535 bytes for
the hello, record headers included: the largest hello the TLS library
accepts. A longer hello, which the library refuses too, gives no row, and
so does one the server cannot read (an SSLv2-compatible hello, lengths that
do not add up). At 256 HTTPS connections at once that read-ahead, and the
TLS library's own buffer of the same size, come to about 33 MiB at most.
The method, target, head and body are empty, and so is the raw export. It
is counted per label and against the store cap like every other row.

There is one row per connection. A connection that sends a request with a
known label records that request as above, and no handshake row.
The SNI is matched as a `Host` is: its leftmost label under the domain must
be a minted label. Any other server name (a label never minted, a name
outside the domain, `www.<domain>`) leaves no trace, not even an unmatched
count. A handshake row is written when its connection ends, so its id can
sort after interactions that arrived later; its `received_at` is still the
`ClientHello`'s time.

The one exception: a connection whose SNI carries a minted label and whose
request carries no label the server minted (in its `Host` or its path).
That request is counted unmatched, as any such request, and the connection
also gets one row under the SNI's label with `"request_unmatched": true`,
so the SNI's proof is kept. The row's `host` is the request's `Host`, its
`note` says what happened, and its method, target, head, body and raw
export are empty. A project sees that the request was not its own.

### The delegation check

With `--dns`, `serve` asks the system resolver (the `nameserver` lines of
`/etc/resolv.conf`, at most three) for the NS records of the domain, and
compares them with `--ns`. It also asks for the A and AAAA records of each
`--ns` name, and says whether one of them is a `--public-ip` address. It
checks when it starts, after its listeners run, and again on a
`/v1/health` request when the last result is more than a minute old. A
check takes at most 5 s in all: each step of each lookup (the UDP receive,
the TCP connect, each partial write and read) waits only for the time left
until that one deadline, so a resolver that answers slowly, or one byte at
a time, cannot hold `serve` starting or a health request past it. A TCP
answer longer than 8 KiB is refused before it is read. A UDP answer with
`TC` is asked again over TCP whatever its answer section holds, even when
it ends inside a record. Only answer records owned by the name asked count
(in any case): an NS record of another name is not the domain's
delegation, and an A record of another name is not the name server's
address. A CNAME is not followed: an NS name must not be an alias. These
lookups are the only DNS queries the server sends.

The result is `delegated` (the NS records are exactly `--ns`, in any order
and case), `not-delegated` (no such domain, no NS records, or other ones: it
names the ones found, the missing and the extra), or `unresolvable` (no
answer, and why). Each problem comes with its fix, for example "at the
registrar or parent zone of oob.example.net, set its NS records to
ns1.oob.example.net, with glue A/AAAA records for the ones under
oob.example.net (203.0.113.5)". `serve` prints them when it starts.

Every request gets the same answer: `200`, `text/plain`, `ok`. Nothing of the
request is ever in it, so the listener is neither a reflection nor an open
redirect. Pipelined and keep-alive requests are recorded one by one, each
with exactly its own bytes. A request with no known label is counted per
source address, and only the first 4 KiB of the first one from each address
is kept, for the operator, for at most 4096 addresses. No client sees it.
A DNS query over UDP with no known label is only counted, since its source
is unverified (see [Sources](#sources)).

### Unmatched requests

`teapot oob unmatched [--limit N] [--bytes N] --data DIR` shows what the
server kept of them. It reads the data directory's store directly (not the
API, so there is no secret and no client), starts no engine, needs no
project, changes nothing and works while `serve` runs (SQLite waits up to 5 s
for its lock). It shows the newest `--limit` sources (default 20, at most
4096), each with:

- the source address;
- the listener its first request came to (`http`, `https` or `dns`);
- whether the source is verified. Only a source that came over TCP is kept
  ([Sources](#sources)), so it reads `verified`; `unverified` or `unknown`
  stands for a row kept by an older store, which did not record it;
- when the first request arrived, and how many came from the source;
- the first bytes of the first request, at most `--bytes` of them (default
  256, at most the 4096 kept), escaped: `\r`, `\n`, `\xNN` for anything
  else that is not printable ASCII, so that a hostile request cannot send
  control sequences to your terminal. What is left out is counted.

`--json` gives the same as one object: `sources` (how many are kept),
`shown`, and `unmatched[]` with `source`, `protocol`, `source_verified`,
`first_at`, `requests`, `kept_bytes`, `first_bytes` (escaped) and
`first_bytes_cut`. `protocol` and `source_verified` are `null` for a row an
older store kept. `unmatched` and `client list` open the database read-only
(`SQLITE_OPEN_READ_ONLY`): they never migrate or write a row. Like every open of the store they first run its private-store guard: a directory or file of another user, or a link, is refused, and a loose mode is tightened to 0700 and 0600 (the database holds the API private key).
A store of an older version is read as it is (only `serve`, `client add` and
`client remove` migrate it, so an older `serve` still running is not touched);
a store of a newer version is refused (exit 2) with its version. No client can
see these rows;
`/v1/health` still counts them (`unmatched`).

## The API

Every request carries `Authorization: Bearer <secret>`. Without a valid one
the answer is `401`, whatever the path. Another client's label or
interaction, an unknown one, and a spelling that is neither all get the same
`404`. Error bodies are fixed text.

| Endpoint | Returns |
| --- | --- |
| `POST /v1/labels` with `{"purpose": "..."}` or an empty body | `201`: the label, the purpose (at most 128 bytes), when it was made (`created_at`), when the request's first byte arrived (`received_at`) and when the answer was made (`answered_at`), the caller's address as the server saw it (`client_address`), and `urls.http` (`http://<public-http>/<label>/`). With `--domain`, also `urls.host` (`http://<label>.<domain>/`, with the port of `--public-http`, else of `--http`, unless it is 80); with `--https`, `urls.https`; with `--dns`, `urls.dns` (`<label>.<domain>`). At the store cap: `507` with `{"error": "store-full", ...}`, and nothing is written. |
| `GET /v1/interactions?label=L&since=T&until=T&after=ID&limit=N` | The caller's interactions, oldest first. All parameters are optional. `since` is inclusive and `until` exclusive (RFC 3339; percent-encode a `+`). `limit` is 1 to 1000, default 100. Pass `next_after` as `after` for the next page. `head` and `body` are base64. An HTTPS handshake with no request has `"no_request": true`, and a handshake row kept for a request with no known label has `"request_unmatched": true` ([HTTPS](#https)); other interactions omit both fields. Every interaction has `source_verified`: `true` over TCP, `false` for DNS over UDP ([Sources](#sources)). `method`, `target` and `host` are escaped text within their bounds, and `cut` lists the fields cut to fit; it is omitted when none was ([Interactions](#interactions)). |
| `GET /v1/interactions/ID/raw` | The raw bytes, `application/octet-stream`, with their SHA-256 in `teapot-raw-sha256` |
| `GET /v1/health` | The listeners and their classes (`https` and `dns` too, when they run), the callback base and warnings, the store use and `store.errors` (store reads and writes that failed since `serve` started; each is also logged), every limit with its value and how often it was reached ([Limits](#limits)), unmatched counts (`requests`, the `sources` kept, and `unverified`: the UDP queries only counted), and the server clock. With `--domain`, a `dns` section: the domain, the DNS listener's address and class, `--ns`, `--public-ip`, the query counts (answered, refused, malformed, truncated), the UDP bytes received and sent (`udp_bytes_in`, `udp_bytes_out`) and the last result of the delegation check. |

The JSON types are `teapot_oob::wire`.

## Limits

`GET /v1/health` lists every limit the server enforces, one entry each
(`limits[]`: `name`, `value`, `reached`). A name ending in `-bytes` is in
bytes, one ending in `-ms` in milliseconds; the others are counts. `reached`
counts since this `serve` started, except `per-label` and `store-bytes`,
which count since the data directory was made. A limit inside
another is smaller than it, so that input the outer one stops is not hidden
from the inner one: a chunk extension and the trailers lie inside the body, so
on the API (body 4 KiB) they are 1 KiB and 2 KiB, and under the defaults every
entry can count (`ReadLimits::unreachable`, tested). Each cause has its own
entry: a head cut at its byte limit, at its line limit and at its start-line
limit are three entries, and a request that stopped arriving is counted only
under the timeout that ended it. The `https-` entries show with `--https`,
the `dns-` entries with `--dns`.

The interaction listener (`--http`, and `--https` after its handshake):

| Entry | Value | Past it |
| --- | --- | --- |
| `connections` | 256 at once | closed unread |
| `requests-per-connection` | 100 | the connection is closed after the answer |
| `head-bytes` | 32 KiB | the head is cut, recorded with `head_truncated`, answered, closed |
| `header-lines` | 256 header lines | as `head-bytes` |
| `start-line-bytes` | 16 KiB | as `head-bytes` |
| `body-bytes` | 64 KiB on the wire | the body is cut, recorded with `body_truncated`, answered, closed |
| `chunk-extension-bytes` | 4 KiB on one chunk-size line | as `body-bytes` |
| `trailer-bytes` | 32 KiB of trailers, or the header-line limit's 256 lines | as `body-bytes`; the value is the byte limit |
| `read-timeout-ms` | 10 s from a request's first byte | what arrived is recorded as cut; no answer |
| `idle-timeout-ms` | 30 s for the next request | closed |

The API (`--api`), one request per connection:

| Entry | Value | Past it |
| --- | --- | --- |
| `api-connections` | 32 at once | closed unread |
| `api-handshake-ms` | 10 s for the TLS handshake | closed |
| `api-head-bytes`, `api-header-lines`, `api-start-line-bytes` | 16 KiB, 256 lines, 16 KiB | `400` |
| `api-body-bytes` | 4 KiB on the wire | `413` (`401` without a valid secret) |
| `api-chunk-extension-bytes`, `api-trailer-bytes` | 1 KiB on one chunk-size line, 2 KiB of trailers | `413` (`401` without a valid secret) |
| `api-read-timeout-ms` | 10 s from the first byte | closed, no answer |
| `api-idle-timeout-ms` | 10 s for the request to start | closed |
| `api-purpose-bytes` | 128 bytes of `purpose` | `400` |
| `api-page-size` | `limit` at most 1000 | `400` |

Every TCP listener:

| Entry | Value | Past it |
| --- | --- | --- |
| `write-timeout-ms` | 10 s to write an answer or close | closed |
| `linger-ms`, `linger-bytes` | 1 s and 256 KiB read and dropped after the server closes its side | the socket is closed; this keeps a reset from destroying the answer |

The store:

| Entry | Value | Past it |
| --- | --- | --- |
| `per-label` | 1000 interactions per label | counted, not stored |
| `store-bytes` | `--max-store`, default 1 GiB, counting interactions, labels with their purpose, and kept unmatched requests | the write is refused, never evicted; a mint gets `507 store-full` |
| `unmatched-sources` | 4096 addresses, verified (TCP) sources only | counted, first bytes not kept; a UDP source is never kept |
| `unmatched-keep-bytes` | 4 KiB of a new source's first unmatched request | the rest is not kept |

With `--https`:

| Entry | Value | Past it |
| --- | --- | --- |
| `https-connections` | 256 at once | closed unread |
| `https-handshake-ms` | 10 s for the `ClientHello` and the TLS handshake | closed; a hello with a minted label is still one row |
| `https-hello-bytes` | 65,535 bytes of `ClientHello`, record headers included | no handshake row; the TLS library refuses it too |

With `--dns`:

| Entry | Value | Past it |
| --- | --- | --- |
| `dns-per-source` | 50 queries a second from one IPv4 address or IPv6 /64 | dropped unanswered (over TCP, the connection is closed) |
| `dns-global` | 500 queries a second in all | as `dns-per-source` |
| `dns-query-bytes` | 512 bytes | dropped, also counted as malformed; more than one question gets `FORMERR` |
| `dns-tcp-connections` | 64 at once | closed unread |
| `dns-tcp-queries` | 16 queries on one connection | closed |
| `dns-tcp-idle-ms` | 10 s for the next query | closed |
| `dns-tcp-read-ms` | 10 s for each query, from its length | closed |
| `dns-udp-reply-bytes` | 512 bytes | sent with `TC` and the question alone; the resolver asks over TCP |
| `dns-udp-reply-ratio` | twice the query's length | as `dns-udp-reply-bytes`; a reply is cut at whichever of the two is smaller, and counted under that one |
| `dns-delegation-budget-ms` | 5 s for one delegation check, one deadline for every step | `unresolvable`, with why |

The UDP reply counts are also in `dns.queries.truncated`, and the bytes in
and out in `dns.queries`. Some bounds have no entry because nothing a peer
sends reaches them as a limit: DNS name and label lengths and compression
pointers (a longer name is malformed, counted in `dns.queries.malformed`),
the delegation check's own lookups (2 s per query, a TCP answer of at most
8 KiB, three name servers; a lookup they stop fails the check, with why), the
size of an answer's records (refused when `serve` starts), and SQLite's 5 s
wait for its own lock (a statement past it fails, counted in
`store.errors`). The test `every_constant_is_a_bound_or_says_why_not`
(`crates/teapot-oob/src/limits.rs`) fails on a new constant that is neither.
