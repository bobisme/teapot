# Supported platforms and known limits

This page describes release 0.2.0 (M6.5, "release 1.1"). `teapot version --json` identifies an
installed binary's build target, revision and features. `teapot doctor` reports
local prerequisites. `teapot guide limits` covers the engagement controls.

## Platforms, archives and browsers

| Component | Qualification and what to use |
| --- | --- |
| Linux x86_64 with glibc (`x86_64-unknown-linux-gnu`) | Releases 0.1.0 and 0.2.0 target this platform only. See [Packaging](packaging.md), [M6 exit](../notes/m6-exit.md) and [M6.5 exit](../notes/m6-5-exit.md). It needs Linux 5.11 or later: every program teapot starts (an ssh, a detached engine, playpen, a browser, a probe) gets no descriptor above standard error that teapot inherited, marked with `close_range`, and on an older kernel that start fails (bn-rjsa0). `teapot run --` and `debug sibling --` pass every descriptor on to your program. |
| macOS (including arm64) | Not supported in the first release. No native macOS build, capture or browser run exists (`bn-1x31`, `bn-3j72`). The target-specific control-socket length fix landed in `868f9049`. Qualifying macOS later needs a native aarch64 run of the check, `teapot doctor`, capture through `teapot run` and a browser smoke, plus a hosted macOS CI job. See [Plan §12](../notes/plan.md#12-risks). |
| Linux arm64, other Linux targets and Windows | Unqualified. Windows is outside the first-release scope. Use Linux x86_64 with glibc. See [Plan §12](../notes/plan.md#12-risks) and `bn-2nx`. |
| Hosted release | Pushing a `vX.Y.Z` tag runs the Linux release workflow. It builds the archive with `just release`, smoke-tests the installed binary, and creates a draft GitHub release with the archive and its `.sha256` file. The owner publishes the draft. The cold native build is memory-intensive and the workflow uses one Cargo job. See [Packaging](packaging.md). |
| Browser | Chrome for Testing 147 is the browser baseline in the plan. The integrated real-Chromium suite passed 21/21 on Linux, and the extracted local candidate captured a synthetic challenge with four seccomp-filtered renderers and removed its profile. Teapot discovers installed Chromium-based browsers and bundles none. Other Chromium, Chrome, Brave and Edge builds and anti-detection browsers are outside the first-release baseline. Set `browser.path` to the baseline executable, or use HTTP crawl without a browser. See [M1 exit](../notes/m1-exit.md), [Plan §9.1](../notes/plan.md#91-crawler), [Browser tests](../notes/browser-tests.md) and `bn-1z1b`. |

Release-profile archives enable the optional impersonation backend. Default
development builds can omit it. Check `teapot version --json` before relying
on the feature. The TLS profiles can age as browsers change. `doctor --target`
checks the native path. Its optional profile comparison is limited to an
isolated hostname that resolves exclusively to loopback and is unavailable in
upstream-proxy mode. See
[Packaging](packaging.md) and [Protocols and bot protection](protocols.md).

The impersonate backend is a reachability aid with narrow limits:

- It sends GET, HEAD, POST, PUT, PATCH, DELETE and OPTIONS only, with request
  bodies up to the proxy buffer limit (`buffer-limit-bytes`). It refuses other
  methods, upgrades and WebSockets, raw sends, races, malformed requests,
  request trailers, chunk extensions and a repeated framing header.
- It presents only the browser versions it has a profile for, and refuses a
  request that names another one. The newest profiles are Chrome 149,
  Firefox 151, Safari 26 and Safari on iOS 26. A current Chrome or Firefox is
  newer, so it needs the native backend. See
  [Browser versions](bot-protection.md#browser-versions).
- It needs a DNS name, and does not work while teapot uses an upstream proxy:
  no host is switched to it then, by a challenge or by hand.
- It runs up to `[jobs] concurrency` requests at once to one host. The rest
  wait, at most 64 in all.
- The wait for a turn, the connection and the response head each have the limit
  they have on native (120 s, 30 s and 120 s by default). The time to send the
  request counts towards the response head. The response body then streams
  under the same idle timeout and body limits as on native, with no limit on the
  whole exchange.
  With `event-stream-idle-timeout-secs = 0` an event stream through it is still
  cut after the upstream idle timeout.
- It holds a request body until it is whole. The client may take as long as on
  native, with at most `idle-timeout-secs` between two reads. The bodies still
  coming in hold at most 64 times `buffer-limit-bytes` together (512 MiB by
  default), and a request past that is refused.
- It offers HTTP/2 with the profile's fingerprint only when the Host field is
  the TLS name (with the port unless it is 443). Any other Host field gets
  HTTP/1.1.
- Header order is the request's own, after `Host`. A repeated header name
  (`Cookie`) keeps every value in order.

`[challenge] auto-impersonate` is off by default, so a challenge does not switch
a host. The first challenge prints the command that does. Bodies, HTTP/2,
concurrency and streamed responses came in M7 (`bn-3v5y`). See
[Bot protection](bot-protection.md).

A scope change withdraws requests that have not started
([Scope](scope.md#changing-the-scope-while-requests-wait)). Two rare cases remain
(`bn-1wv04`). If the connection takes no byte at the first attempt to write and
the scope changes before the next, the request is not sent but its unit is used.
On HTTP/2, teapot must then also end the shared connection, and the other
requests on it end as with any lost connection.

At engine shutdown, a native request that passed its last check and is still
connecting counts as started. It can be sent until the shutdown cuts it
(`bn-1n7ys`).

## Input and protocol support

| Limit | What to use and where it is tracked |
| --- | --- |
| HTTP/3 and QUIC | Use a client configured for HTTP/1.1 or TLS-negotiated HTTP/2. QUIC is outside Teapot's proxy coverage. See [Plan §2](../notes/plan.md#2-what-teapot-is). |
| Cleartext HTTP/2 (`h2c`) and WebSocket over HTTP/2 | Use HTTP/1.1 for cleartext and for WebSocket upgrades. The preview lacked HTTP/2 inspection. TLS HTTP/2 landed on the intercepted and upstream legs (`bn-ksw5`, `66af331d` and `bn-1nh4`, `b68aadc7`). Translation between HTTP/1.1 and HTTP/2, including streaming and supported trailers, landed in `bn-817c`, `68c9fffa`. See `teapot guide http2`. |
| WebSocket message handling | HTTP/1.1 upgrades and bounded message capture work. Lua hooks can process eligible whole messages. Public commands can inspect the live queue, edit paused messages and send messages on an existing connection (`bn-2je8`, `fcb5bd53`). Oversized messages skip whole-message handling. Compressed messages (`permessage-deflate`) are read, up to 64 MiB inflated for each message; any other extension offer is removed. See [Compressed WebSocket messages](protocols.md#compressed-websocket-messages) for what happens to one that cannot be read. Use the peer's own tooling when you need those messages in full. See `teapot guide websocket` and [Protocols](protocols.md). |
| WebSocket messages held whole | While a `websocket_message` hook is loaded, teapot holds at most 20 MiB of one message (the capture cap) plus 64 KiB for its frames, in each direction of a connection. With intercept rules only, it holds a fifth of `[intercept] websocket-message-retained-bytes` plus 64 KiB when that is less. A longer message passes as it comes. A hook loaded while a connection is open raises that connection's limit to the hook's, never higher, and it stays there until the connection ends. Paused messages have budgets of their own, for a message, a connection and the whole queue (`websocket-message-retained-bytes`, `websocket-connection-retained-bytes` and `websocket-queue-retained-bytes`), and a hook does not change them. |
| API descriptions (`api import`) | A local file, or a URL the running engine fetches: OpenAPI 3.0 and 3.1, Swagger 2.0 (JSON or YAML), Postman collections v2.0 and v2.1, and a saved GraphQL introspection result. A file is refused whole over 16 MiB, 64 levels of nesting (YAML aliases counted), 1,000,000 values, a 1 MiB string (a server or Postman variable substituted included), 64 MiB of text made in all (aliases, variables, `$ref` pointers and the operations made counted), 100,000 `$ref` steps, 10,000,000 values looked at (a schema read again through a `$ref` counted each time), 20,000 operations or 512 parameter entries on one operation (repeats counted), and for a `$ref` loop. Each limit is charged as the file is read, so a file over one is refused at the step that passes it. A `$ref` to another file or a URL is counted and never read. A URL (http or https; no user information, query or fragment) is fetched with one `GET` and no credentials: the request and each redirect (at most 5, none from https to http) are judged by the scope and the pass before they are sent. The body is read through the same 16 MiB limit and decoded under it, so a compression bomb stops there; the fetch is cut after 60 s. `--graphql URL` sends one introspection `POST` to that URL and follows no redirect. Anything but a complete 2xx answer writes nothing, and the version imported before stays; so does a GraphQL result that carries `errors` (its schema may be partial), from a URL or a saved file. See `teapot api import --help`. |
| API descriptions inferred (`api infer`) | Flows of one host, the flows teapot's own scans, fuzzing, races and minimisation sent never read. A run fails whole and writes nothing past 100,000 flows, 256 MiB of bodies, 2,000 operations, 512 parameters on one operation, 16 MiB of description built or a 32 MiB document. Each limit is charged as the flows are read, so the order of capture does not change the outcome. A body over 1 MiB, cut or not decoded is counted and not described; JSON is read 32 levels deep, and deeper values are typed and not walked. Without `--output` the document is printed only up to 4 MiB. See `teapot api infer --help`. |
| Comparing API descriptions with flows (`api diff`) | The flows read are `api infer`'s, of the hosts the descriptions name (or of HOST). Operations join on method, origin and path only, a placeholder segment matching one segment; a GraphQL field, an operation on no origin and a path past 32 segments are listed as `unjoined`. Only query and body parameters are compared, and a body declared without fields is not. A query or body name the flows' redaction withheld, or one that is itself variable (an id, a hash), is counted and not compared. When a flow's body was not read (cut, invalid, or of a type no fields are read from), no documented body field is claimed missing. A parameter a description gives only as a reference to another file is not stored, so it shows as observed-only. Nothing is compared past 50,000 imported operations, 100,000 flows, 256 MiB of bodies, 2,000 observed operations or 256 origins. 500 rows and 32 parameters each are listed; the counts are whole. A run raises at most 200 leads. See `teapot api diff --help`. |
| Run baselines (`baselines`) | `baselines save NAME --job JOB` saves one finished scan job. A scan that ended incomplete needs `--allow-incomplete`. Check versions are not recorded per check: a baseline records the check IDs, the teapot version that saved it and the versions of its identities (shape key, point ID, fingerprint). An endpoint the scan planned but never tested is in the counts only. The file is `teapot-baseline` version 1; another version is refused. An import is refused whole over 32 MiB, 50,000 endpoints, 500,000 insertion points, 2,000,000 evaluations, 100,000 findings, 10,000 items in another list, a 4096-byte string or 8,000,000 entries (strings, list items and keys), each charged as the file is read. Every string field is either a fixed form (a time, a version, a state, a check ID, a shape key, a point ID), refused unless canonical, or free text, which the export rules mask again on import and on export; the name is never masked, and a secret-shaped name is refused. A refusal gives a reason and a place in the file, never its text. A baseline is stored or written only when this teapot reads its own compact file of it back. A host the scan saw challenged or blocked and did not clear is recorded (`run.challenged`); when the scan report's list was cut, the baseline marks it partial and no host counts as clear. `baselines diff A B` calls a finding gone only where B evaluated the same check at the same endpoint and point cleanly, on a host that was not challenged, with the same scope, teapot version and profile and the check a member of both runs' recorded check sets; everything else is unevaluated, with the reason. A baseline records the scan's whole check set from its job row and says so (`"checks_partial": false`); a job of an older teapot recorded only the report's first 50 checks, so its baseline says `true`. A file saved before teapot recorded the whole set has no `checks_partial`: it is read as partial, not refused, and keeps its bytes and digest through import and export. A partial or unknown set accepts evidence for checks outside it, and no finding of it is gone (`check-set-unknown`); a whole set refuses such evidence. An endpoint origin must be exactly `scheme://host[:port]` (http or https, a canonical host, an IPv6 address in brackets, a port 1 to 65535): an import with any other origin is refused, and a diff counts such an origin as challenged. The diff counts every item and keeps only the listed ones. Endpoints and points are never gone: a baseline holds what its scan evaluated, not what it looked for, so a removed endpoint stays unevaluated. Check versions are taken from the teapot version, so a diff across a teapot upgrade marks no finding gone. Each list of a diff holds the first 1000 items; the counts are whole. `scan start --wait --baseline NAME --fail-on new` judges the finished run through the same diff: exit 0 only when the run completed, is comparable (scope, profile, check set, classes, methods, passive, active, session and teapot version all the same), re-evaluated every finding of the baseline, left no work item unevaluated and found nothing new, else 3 with every cause (`new-findings`, `incomplete`, `incomparable`, in that order). A work item is one check at one endpoint and insertion point (or the endpoint) of the scan's own plan, held in memory by the waiting command: it is evaluated when the check finished cleanly there, or the scan recorded that it did not apply (`check-method`, or `silent` when the probe stage ran to its end and the point did not react), on a host that was not challenged. An item the baseline holds that the run did not plan is unevaluated too. `--allow-unevaluated N` relaxes the work-item count only; a finding of the baseline left unevaluated is `incomplete` (`baseline-not-retested`) whatever N is. The recorded decisions are `endpoint_tests` rows with `skipped` in their detail; they are no evaluation for `baselines save` or `baselines diff`, nor a test for lead ranking. A new finding is any finding the diff calls new, whatever its state. The verdict is in the `--wait` reply only, never stored with the job. See `teapot baselines save --help`, `teapot baselines diff --help` and `teapot guide baselines`. |
| Crawl from an API description (`crawl start --from-api`) | HTTP mode only. One request per operation, its values only from the examples, defaults and enums the description gives or a Postman collection recorded (never one `api import` made from the type): an operation with a required value and no such value, or an example not of its type, is not requested. A path segment that would be `.` or `..` or hold a `/` or `\` once its values are in is not requested. Header and cookie parameters are never sent. GET, HEAD and OPTIONS unless `--api-methods all`. GraphQL fields are not requested. JSON and form-encoded bodies only: an operation whose declared body cannot be built in full (another media type, an empty or unreadable body, or no fields to build it from) is not requested, never sent without its body; the stored description does not say whether a body is optional. A body's fields pass the same avoid rules as an HTML form's, so a destructive one is sent only with `--include-destructive`. At most 50,000 operations, 512 parameters each and 32 MiB of text are read; past that the crawl does not start. See `teapot crawl start --help`. |
| Hidden parameters (`params discover`) | One recorded flow, sent again only to its own destination; no URL form yet. Candidates come from the bundled `teapot-param-names` v1 list, the parameter inventory (at most 50,000 names read) and captured scripts (at most 128, 8 MiB each), at most `--max-candidates` (2,000 by default, 10,000 at most) in all. A name the request already has there, or the session sends, is never sent, and no header in the hop-by-hop or framing set (`Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `TE`, `Upgrade`, `Expect`, `Trailer`, `Cookie`, `Content-Type`, `Content-Encoding`, the proxy headers, ...) or the clearance identity (`User-Agent`, `Sec-CH-UA`, `Sec-CH-UA-*`) is ever added. Every candidate's value is the marker: CSRF tracking leaves candidate names alone. Each step is one request: no CSRF source fetch, login, backend switch, clearance solve or retry around it, and the session is not refreshed during a run (refresh a stale one first; a stale one's disagreeing controls give `unstable-baseline`). A clearance-provenance flow is sent without its captured cookie and browser identity. A batch holds at most `--batch-size` names (32; 128 at most) and 4 KiB added, inside the codec's start-line and head limits. The body class needs a whole urlencoded or JSON object body that decodes whole; any other body is refused (`uneditable-body` for a coded one that does not), never given a field. The cookie class is refused with a named or anonymous session (it sends its own `Cookie` field) and on a host a clearance is active for; a clearance that goes live after the plan ends the run too: the send that a record would change (it replaces a cookie of its own name) is refused (`send-refused`), never judged with the record's value in the marker's place. One probe of each class is built before anything is sent. Three unmodified controls come first: when they disagree, nothing is judged (`unstable-baseline`). A name is found only when it changes the answer alone and again on one confirmation; a batch whose halves do not change is `interaction`, one past `--max-depth` (7; 16 at most) is `max-depth`. A challenge, a stop, the pass, a refused send or an answer that did not come whole ends the run, and every name not judged is inconclusive with that reason. The estimate (the worst case, with every probe changing) is the job's request budget. Probe flows are not folded into the site map or the parameter inventory. Each name found is one lead (`params.discovered`), merged by the endpoint shape key of the request that carried the name, the point id and the name, so a run again or traffic that later carries the name updates it and never raises a second; at most 200 leads a run (the open leads' cap of 1,000 holds), a name that holds a secret raises none, and neither does a name whose request the shape reading did not take whole (more than 128 query names, a body over 1 MiB, a name the shape does not list where it was added): the result marks it `not_raised` (`shape-incomplete`) and counts it in `leads_not_raised`. `params list` marks the name discovered and links the lead and its evidence flows (the reference, the controls and the probes: flow IDs and the outcome, never a page's text or a value); a discovered name no flow carried is a marked row with no observed counts. The result and `jobs show` list at most 32 names or leads beside the whole counts; `params list` reads at most 8 leads and 16 evidence flows of a name, whatever number of leads (dismissed ones too) the store keeps, and takes the whole counts from the database; a blocked, stopped or inconclusive name is never called discovered. See `teapot params discover --help`. |
| TLS below 1.2 and legacy ciphers | The native interception path requires TLS 1.2 or newer and compatible ciphers. For an authorized legacy or certificate-pinned host, use `ignore-hosts` to tunnel it without inspecting its contents. See [Plan §6.3 and §12](../notes/plan.md#63-proxy-and-tls). |
| SOCKS5 | The listener supports `CONNECT` without authentication. There is no `BIND`, `UDP ASSOCIATE` or upstream SOCKS5 chaining. Keep the unauthenticated listener on loopback. Use HTTP `CONNECT` for upstream chaining. See `teapot guide socks`, `bn-rii2` and [Plan §6.3](../notes/plan.md#63-proxy-and-tls). |
| HTTP/1 fidelity and strict framing | Ambiguous framing is refused. Ordinary forwarding may normalize head bytes. An intercepted edit repairs framing, including the length of an edited body. Inspect received and forwarded representations for the difference. Use `ignore-hosts` when a permitted peer requires a transparent tunnel. See `bn-3gxa`, `68c9fffa` and [Capture](capture.md). |
| Streaming and large bodies | Server-sent events, bodies over `proxy.buffer-limit-bytes` (8 MiB by default), and streams selected by a rule or header hook skip body rules, body hooks and intercept. Header edits still apply. Capture stops at its cap, and passive checks see a bounded prefix. Inspect the flow's recorded limits and raise the buffer only for a finite body you need to edit. See [Plan §6.5](../notes/plan.md#65-flow-pipeline) and `bn-25s`. |
| Passive checks and size or count bounds | A passive check that cannot see everything (an engine-cut body, its own read limit, a parser or field cap, a token, candidate or claim bound) never reports a finding from the gap and never counts it as a clean pass. It records coverage by fixed reason word (`read-cut`, `body-cut-by-engine`, `parser-list`, `claim-budget`, ...). The counts show in `checks list` and `checks show` JSON as `health.coverage`, in `proxy status` per check as `coverage`, and as a `passive-coverage` note in a `--passive` scan's advice. The SameSite memory of `csrf.form-no-token` is ordered by a per-host high-water flow id (`hw`, kept in the store with the time that flow's response head was complete, when a browser applies Set-Cookie; flow ids follow the request start, so a flow whose head completed before it or at the same instant, or that has no head-completion time, is `cookie-order-unknown`): a flow below it changes nothing (no set, new identity, replace, delete, expiry or overflow clear), the rejection is noted as `stale-cookie-state` coverage, and so a removal can never be restored by replaying older responses (no tombstones are needed). A flow below `hw` or out of order never changes the stored cover. It is judged from that cover only when no cookie in play (sent by its request, or set by its response) was changed by a later flow, as for a page that took long to arrive; else its own page gives coverage only. The passive watermark is committed only after every `t.store` value has reached the table (the follower waits up to two seconds for the script store to settle; otherwise the watermark waits for the next pass), so a restart never finds the watermark ahead of the values the checks stored. A response with more Set-Cookie fields than are read gives no cookie evidence at all (a field past the cap may replace one that was read). `disclosure.internal-ip` never reports an address labelled as the client's own: past its suppression budget such addresses are `suppression-bound` coverage. Its 200-distinct-address ceiling is `match-cap` coverage beside the report. The cookie checks judge each cookie as the last Set-Cookie line of its identity (name, Domain, Path) leaves it: a later line that corrects or deletes it wins, as in a browser. A cookie's life (Max-Age) counts from when the response head was complete, and head-completion stamps compare as RFC 3339 instants (their offset applied); a missing one proves nothing. A tokenless form is not judged by `csrf.form-no-token` when no session cookie is in play (none sent, none set by the response, none remembered for the host). Otherwise it is reported only on positive evidence: a session cookie provably in the browser's jar for the action (set by this very response, or remembered and sent with exactly that identity's value) whose SameSite mode lets it ride a cross-site request of the form's method. When cover cannot be shown from what the check saw (a sent session cookie it never saw set, two identities of one name, an action on another origin or a child path, a host state that is unknown or unwritable), the form is `cookie-unproven` coverage, never a finding and never a pass; a cap on the cookie memory is `cookie-bound`. A secret check keeps at most 5 reports per response, firm matches before placeholder-shaped ones, and notes `report-cap` with the omitted count in `detail.omitted`. A cookie check keeps at most 16 reports per response and notes `report-cap` when one of another cookie name was left out. `cookies.session-in-url` keeps one report per point (a repeated parameter is the same finding), so repeats never crowd out another parameter. Every finding is PRESENCE or ABSENCE evidence. Presence (a secret matched, a stack trace seen, a `javascript:` sink proven) is wholly inside what was read, so it is reported from an incomplete view with its coverage attached. The exception is a match that ends where the body was cut and could go on: `10.0.0.1` may be the start of `10.0.0.12`. The checks for keys and tokens, internal addresses and source maps skip that one match and note `match-at-cut`, so a real key that ends exactly at the cut is coverage, not a finding. A run longer than any token of its format is `token-size` coverage. Absence, or anything an unseen part could override (no CSRF token, no prohibiting `Cache-Control` directive, a flag a later duplicate `Set-Cookie` could carry, a header missing), is never reported from an incomplete view: `csrf.form-no-token` gives coverage only from any body, parser or meta bound or cap; `transport.cacheable-auth` from a `Cache-Control` value over 2,000 bytes; `cookies.no-secure`, `no-httponly`, `no-samesite`, `host-prefix` and `secure-prefix` from a response with more than 64 cookies; `headers.csp-weak` and `framing-missing` past 16 policies; `headers.referrer-policy-missing` from an engine-cut body or one not handed over. |
| Passive checks and flows in progress | A flow is judged when its response head is in, in the order of the flow IDs. A check or lead rule that reads what may still change (a body still arriving, the timing, the tags, the end state) is stopped there and run again when the flow has ended. So a finding or lead from a body comes when the body has ended, never from a part of it: a stream gives what its body holds when it ends. A response head that takes longer than 5 seconds holds up no later flow, and a request held at intercept holds up none: such a flow is judged from when its response head is in. `leads list --wait` waits at most 5 seconds for a flow in progress. `proxy status` shows how many flows wait as `health.pending.passive_waiting`, and `proxy status`, `checks list` and `leads list` say so in a `passive-waiting` note: until it is gone, no findings yet is not no findings. The flows that wait are kept in the project, so an engine that stops or is killed judges them at its next start, from the bytes it had stored. At most 4,096 flows wait, and only flows the checks would judge. Past that the one that waited longest is given up: a check that wanted more notes `body-open` coverage and makes no finding, and `proxy status` counts such flows in a `passive-judged-open` note. Only the scope at a flow's end rules it out: one out of scope before that is kept too, though not shown as waiting, is the first to be given up and never takes the place of one in scope. To judge a flow that ended while its host was out of scope, run `teapot scope add` and then `teapot scan start --passive` (the checks, not the lead rules). `scan start --passive` does not wait: it says how many flows had not ended (`open_flows`), makes no finding from what is still to come of them, and counts the calls that wanted it as incomplete. The rules that compare flows read a script when its body has ended. Versions up to and including 0.2.1 judged each flow once: see [Troubleshooting](troubleshooting.md#findings-missing-from-021-and-earlier). |
| Host echo past the read limit | `host.header` is not judged when the foreign name could sit past the response read limit (1 MiB): a cut body that does not show the name is inconclusive and reports nothing. A proven `link` is reported from a cut body; a cut body whose every visible occurrence is a header-dump structure (a phpinfo row, `HTTP_HOST:`) is not an echo and reports nothing. The active-check API has no coverage channel, so this gap is silent; only passive checks record coverage. |
| Reflected XSS in a URL attribute | `xss.reflected` runs ONE selector list for every executable pair (`a[href]`, `form[action]`, `iframe[src]`, `map area[href]`, `frameset frame[src]`, `button[formaction]`, `input[formaction]`): one walk of the document, each node dispatched by tag and attribute, and a `formaction` control submits only by the HTML type state (exact keywords, ASCII case-insensitive, never trimmed; a button with `command` or `commandfor`, or inside a `select`, does not submit), and a value counts as `javascript:` only by the URL parser's own rules (leading and trailing C0 controls and spaces stripped, tab and newline removed anywhere, then an ASCII scheme; an inner space or other control byte is not executable), so no pair can starve another of the page's work budget; it looks at every element the list selects, up to the HTML API's own bound of 10,000 nodes per query. Whether a control is disabled and which form owns it is decided once per page in one pass over the tree (the first `disabled()` or `has_form_owner()` call, charged once to the page's 4,000,000-step budget) and each later call is a table read that costs 1; ownership follows the parser's form association, and `form=X` names the first element with that id only if it is a form. A page with more than 10,000 such elements that hold the probe, where the executable one comes after the 10,000th, is not judged and nothing is reported: the active-check API has no coverage channel, and a bound is never a finding. Every `script` the API returns is read for a code context; a page whose scripts exhaust the page's work budget is not judged. At most 4 reflection contexts per point and 400,000 lexer steps per script are tried; past them nothing is proven. |
| Second-order read-back (`scan start --stored`, bn-3bhm) | A stored check's run reads back at most 8 pages (`READBACK_PER_RUN`) and a scan at most 256 (`READBACK_PER_SCAN`, shared by every run). The pages are the same-origin redirect target of the run's submissions, then the in-scope GET HTML pages that history knows for the origin, newest first: at most 64 per origin (`MAX_KNOWN`) from the newest 512 listed. A target that carries the run's marker is never read (it is percent-decoded at most 4 times; one still changing then counts as carrying it), and only a whole `200` answer counts as read. A read-back that would carry a URL or method override header (`X-Original-URL`, `X-HTTP-Method-Override`, `X-Forwarded-Prefix` and the like, from the captured request or the named session) is not sent: the page is unread (`readback-override-header`) and the run unevaluated. One `ctx:readback` names at most 16 submissions and one run makes at most 64 markers. A page that a cap, a refusal or a challenge leaves unread, or a run that reads no page whole, makes the run unevaluated (`unread` in its `endpoint_tests` row, and coverage `unfinished` for `--baseline`), never a clean negative. |
| Active checks and their bounds | An active check has no coverage channel beyond the second-order `unread` count (above), so each of its bounds only ever ends in no finding, never in one. `exposed.files` judges a text file (`.env` and the like) only when the whole body fits the 16 KiB head it reads and has at most 400 lines (a longer one is not reported), and stops after 8 reports per run. `sqli.*`, `ssti.arith`, `xxe.inband`, `traversal.file` and `cmdi.time` read the first part of a body for their signature and skip a response the send cut (`truncated`). `redirect.open` and `crlf.header` read a `Location` or meta refresh of at most 2,048 bytes. `host.header` and `cors.reflect` judge nothing from a body the read cut that lacks their marker. `xss.stored` and `ssti.stored` search the whole read-back page the context read (at most 1 MiB); a page cut there counts as unread. |
| Challenged hosts a job did not clear (`challenged_not_cleared`, bn-1atnd) | A job keeps at most 4,096 hosts with a reason each, and at most 3 MiB in all: each host name counts twice (it is stored twice) and each reason counts at its length, or at 512 bytes until a failed solve replaces it, so the replacement always fits. A host that would pass either limit is counted as omitted, not kept. A reason is read as free text (`Redactor::text`, see below), then cut to 512 bytes (one over 2 KiB is withheld whole). The omitted count (`challenged_not_cleared_omitted`) counts distinct hosts, not requests: a host seen twice after the table is full counts once. At most 4,096 omitted hosts are told apart, so past that the count stops there and is a lower bound. The per-host `clearance_solve_errors` messages (at most 100) are read and cut to 512 bytes the same way. A scan report lists the first 50 hosts. |
| Free text redaction (`Redactor::text`, bn-1atnd) | Free text (an error message, a note, a log line, a reason) is masked as written and also read in each view a consumer may decode it to: percent encoding (and `+`), HTML character references and `\u` escapes to ASCII, composed, at most 4 rounds. So `password%3Dx`, `password%253Dx`, `%70assword=x`, `password\u003dx` and `password&#61;x` are caught. The text is scrubbed as written first. When it decodes to something different, that result is decoded and scrubbed again, and if this masks anything the whole text is masked, not part of it: a decoded view has no offset map back to the text as written, and the rule never looks at what the secret is. So a text that holds an encoded secret beside a plain one, or a plain secret beside an unrelated encoding that hides nothing, may be masked whole where the plain one alone would be masked in place. Every caller of `Redactor::text` gets this (finding and lead text, export errors, the TUI log view, API message records, job reasons and solve errors). A text that needs more than 4 rounds is masked whole. |
| Lead rules | A lead rule reads at most 64 parameters of 512 bytes each, 4 leads per flow and rule, and the first 64 KiB or 256 KiB of a body. A lead is a hint, never a finding: a bound only means fewer leads. `lead.csrf` says that something is missing, so it is raised only when the whole request body was read. Of an upload only the names of its fields count; of any other body any mention in its first 64 KiB, and of a form the names of the fields behind that. The last field of a form body that was cut is not read. |
| Passive bounds, by check | Each bound of a passive check ends in coverage (`health.coverage`) and never in a finding or a clean pass, or the check looks at everything within the HTML or JSON API's own bound. Read cuts (1 MiB body, 512 KiB for `csrf.form-no-token`, 256 KiB for the JWT checks) note `read-cut`; the engine's `checks.passive-body` note `body-cut-by-engine`, and so does an empty body the engine cut (an interrupted answer; only an empty complete body is a clean nothing); a body that exists but is not handed over (`body_state` `not_read`, `streamed`, `too_large` or `pending`) notes `body-unread` in every check that reads that body; a flow judged before it ended notes `body-open` for each check that wanted the rest; parser stops note `parser-cut`, `forms-truncated`, `parse-failed`, `parser-budget`, `select-failed` or `meta-select`; counts note `form-cap`, `field-cap`, `meta-bound`, `node-bound`, `cookie-cap`, `cookie-name-cap`, `cookie-header-cap`, `cache-control-cap`, `policy-cap`, `match-cap`, `match-at-cut`, `request-unread`, `forward-token-cap`, `suppression-bound`, `stale-cookie-state`, `cookie-order-unknown`, `cookie-bound`, `cookie-unproven`, `store-unavailable`, `report-cap` (secret and cookie checks), `scan-bound`, `candidate-bound`, `*-token-cap`, `candidate-cap`, `cookie-line-cap`, `token-size`, `claim-budget` (200 nested claims) and `claim-depth` (4 levels). |
| Anti-cache and anti-compression | `teapot guide rules` gives a live three-rule workflow: remove request `If-None-Match` and `If-Modified-Since`, and set request `Accept-Encoding: identity`. Toggle both anti-cache rules, and the anti-compression rule, separately with `teapot rules toggle NAME`. There is no single combined switch. These edits apply only to in-scope requests. |
| HTTP/2 concurrent release | A successful race submits all held terminal frames in one plaintext transport write on one fresh HTTPS HTTP/2 connection. Syscall counts, TLS record boundaries, TCP segmentation and NIC packet boundaries are outside the guarantee. The serialized protocol name `http2-single-packet` is retained for compatibility. See [the HTTP/2 race qualification](../notes/m6-exit.md#http2-race-qualification). |
| Token decode | `teapot token decode` reads a signed JWT only, and never checks its signature: the output says UNVERIFIED. It refuses text over 64 KiB, anything but three segments (an encrypted JWT has five), and a segment that decodes to more than 16 KiB, and a header with `crit` or with `b64` other than `true` (JWS extensions it does not implement, refused as `unsupported-header` rather than misread), and a header or claims with a key twice at any depth (parsers disagree on which key wins, so no value is shown; refused as `duplicate-key`, the reason `token edit` and `token sign` give) or nested past 32 levels (`bad-token`), by the same bounded reader. Every other reader of a JWT's header or claims uses it too (bn-1yzh): `teapot decode --as jwt` fails with the same reason and words (exit 1), and detection without `--as` lists no JWT and warns why; `flows show` lists such a header or cookie token in `refused_jwts` with its reason and a `jwt-refused` warning, never decoded and never dropped; a value that is such a token gives no nested insertion point and the request's points carry the note of the token reader's word (`jwt-refused-duplicate-key` or `jwt-refused-too-deep`, shown in a scan plan's notes), and `fuzz start` says it in a warning and in place of a bare "matches no point" for an `--at` into the token; `authz compare` and `scan start --checks authz.idor` take no identity value from it (above); `t.util.jwt.parse` raises, and `t.util.jwt.find` lists the token with the word, which the bundled `jwt.*` passive checks record as coverage and `lead.jwt` raises as a lead. What may be a token is decided in one place (bn-1u5ys): three dot-separated base64url segments, each with at most two `=` of padding, that the shared reader accepts or refuses, found wherever they stand with no `eyJ` prefix assumed (a header with JSON white space before its `{`, padded segments and a padded signature are tokens too). `token select`, `flows show`'s header and cookie listing, body sniffing, the `jwt.*` passive checks and `lead.jwt` (through `t.util.jwt.find`) all use it. `t.util.jwt.find` reads every view of the one token search the token commands use (bn-h6veh): a token as written, then one behind percent, base64 or JSON escapes, composed, at most 8 steps and 4 MiB decoded, listed after the others with `encoded = true` and `start`/`stop` the exact bytes of the text that hold it (a percent or JSON escape whole, base64 by whole groups of four characters), each copy once: two copies of one token are two entries, the same copy reached by two paths of decoding is one (review cr-1ys756); a part past those bounds sets `cut`. So the `jwt.*` passive checks and `lead.jwt` judge a token in base64 or behind a JSON escape too, in a body field (at the field whose value holds it), a Set-Cookie, a cookie or a Bearer header. The passive checks read at most 64 candidate windows (every decoded view counts) and 3 tokens per source, 4096 bytes a token, and say a bound reached as coverage (`candidate-cap`, a decoding bound too, `token-size`); `lead.jwt` reads the first 3 tokens of a body and 2 of a header or cookie. The record redactor finds a JWT by the same search (bn-1d8ix), not by an `eyJ` pattern: a token's shape as written (a header and claims that each start, decoded, as a JSON object does, `{"` or `{}`, white space allowed), masked from its header to the end of its signature, and a token behind percent, base64 or JSON escapes, masked with the word, value or quoted string it is in, and so is a part that holds any of the signature of a token found behind an encoding, whatever its length (a line break inside a base64 run can split a signature from its header and claims; each token is mapped to the bytes it was decoded from; bn-1e7gs); a text it cannot read whole, or with more than 4,096 tokens, or that still holds a token once masked, is masked whole. It decodes at most 8 steps and four times the text's length (at least 4 MiB). `flows show` lists a header or cookie token found by that search too, anywhere in the value and behind an encoding (at `<place>, encoded`), at most 8 a message and 8 KiB a value, with a `jwt-search-cut` warning when it stops at a bound. Detection without `--as` warns for such a token in any layer (base64 of a JWT), not only the outermost, and `decode --as jwt` gives `token decode`'s reason (`duplicate-key`, or `bad-token` for nesting too deep). One word for every consumer, the reader's (bn-1u5ys). The refusal is only made for a whole token (every segment decodes, both parts are complete JSON objects); anything else that fails earlier is not a token, as before. With `--from`, it lists at most 32 tokens of a flow and searches the first 1 MiB of each body; a flow with more than 32 tokens (a token refused for a duplicate key or depth counts) is refused whole as `token-search-incomplete`, with or without `--occurrence N`, for the text of every other token is withheld from the output and a longer list cannot be kept (the same for `token edit`, `sign` and `crack`); when it cannot check every token (a longer body, a body cut when captured or still encoded, a flow still open, a token refused for a duplicate key or depth), it takes none without `--occurrence N`; a flow whose only token is refused fails with that refusal's reason, and a refused token is never listed as a candidate or dropped without a gap in `search_gaps`. Its text is still withheld from the output like any other token of the flow. Any name, key or `typ` with a dot between base64url characters, or with a `%` or `\` escape, is shown as withheld, host names too, and so is one in which the search `token attack` uses finds a token in any view it reads (base64 and JSON escapes too). The chosen token's header and claims are shown as decoded, except a string or key that holds the text of another token of the flow, or its signature, in any of those views, or that the search cannot read whole. To list tokens, each field is read in every view the search reads (bn-1d8ix): percent, base64 and JSON escapes, composed, at most 8 steps and 4 MiB decoded a message; a part still decoding after that makes the search incomplete. A token only a decoded view shows (behind base64 or a JSON escape, or percent past 4 rounds) is listed after every other, at `<place>, encoded`, once a copy: a copy is the bytes that hold it (a percent or JSON escape whole, base64 by whole groups of four) and its text, so the same token in base64 in two query fields, twice under one name, in two cookies or beside a copy written as it is, is two candidates (`flows show` lists each too), and a copy is named by the `name=value` pair or JSON key whose value holds those bytes (bn-h6veh, review cr-1ys756). The numbers a version before bn-1d8ix gave still name the same tokens; such a token is a candidate, counts toward the 32, and its text is withheld from a chosen token's claims as another candidate's. A token nested in another token's own text is that token's content and is not listed (as before). A token glued to other decoded bytes (base64 that does not start where the token does) is not listed, though the guard and the display still find it. It does not list a token in a WebSocket message. The display (`withhold_text`) is given the chosen token by `token attack` and `--apply`, so it withholds a copy of the token's signature on its own, as written or behind an encoding, as well as any token. The forgery checks are `teapot token attack` (`bn-3dik`). See `teapot guide tokens`. |
| Token edit and sign | `teapot token edit` and `teapot token sign` take a token as `token decode` does. An edit names a member by a JSON Pointer and gives a JSON value; it refuses a token whose header or claims hold a key twice, nesting past 32 levels, more than 64 changes, more than 16 KiB of new values, a part over 16 KiB and a token over 64 KiB. A header with `crit` or `b64` other than `true`, given or made by an edit, is refused as `token decode` refuses it. An edited token keeps its old signature and says UNVERIFIED; when its header and claims come out as the same bytes it says the token is unchanged. `sign` signs HS256, HS384, HS512 (an HMAC secret's text), RS256 to PS512 (an RSA key of 2048 to 4096 bits, PEM PKCS#8 or PKCS#1) and ES256, ES384 (PEM PKCS#8 only: a SEC1 `EC PRIVATE KEY` must be converted). It refuses `none`, ES512, ES256K and EdDSA, an encrypted key, and a key of the wrong kind for the algorithm: no key material is an HMAC secret (PEM anywhere in the text, an OpenSSH, RFC 4716 or PuTTY key line, a secret containing `{` together with `kty` in any case or a JSON `\u` escape, anywhere in the text (a textual rule, not a JSON parse, so a JWK is caught wherever its brace is), or exactly one DER `SEQUENCE` or SSH key blob, raw or base64, and base64 that decodes to text the JWK rule refuses). A signed token says SIGNED WITH YOUR KEY, which says nothing about what a server accepts. Without `--apply` nothing is sent. |
| Token apply | `teapot token edit --apply FLOW` and `teapot token sign --apply FLOW` take the token from that flow, make the new one, and replay the flow once with the new token in place of the old, to the flow's own endpoint. TOKEN text, or a `--from` that names another flow, is refused. A flow with several tokens needs `--occurrence N`. The token must be in a header value or the request target as its exact text, once; the rest of the request is then searched for another copy, and its signature on its own, by `token attack`'s search, with the same codecs and bounds (percent, JSON and base64 decoded until nothing changes, at most 8 steps and 4 MiB decoded; nothing outside that set, such as hex or compression, is decoded), and refused the same way (`token-in-body`, `token-elsewhere`, `token-unchecked-part`, past a bound too), and the new token's `jku` and `x5u` are checked against the scope at the plan and again at the send (`key-url-off-scope`, or `inherited-key-url-off-scope` for one kept from the old token). Only that token's bytes change: the rest of the request is sent as recorded, with no session and no redirect followed. The old token, the new token and the key are held by the masker before any output, and no output shows a token. `--plan` names the destination, the token's place and the changed fields, and sends nothing; without `--yes` nothing is sent. The send is one unit of a `token-apply` job (scope, the pass, the window, stop) and makes a child flow of the original, which is not changed. The result is `sent` with the status (exit 0; teapot does not judge it), `inconclusive` (a challenge, an unknown outcome, or a stop after the send; exit 3) or blocked (nothing sent: off scope, a spent pass, a stop; exit 4 with the reason). The key is never stored. |
| Token crack | `teapot token crack` takes a token as `token decode` does and tries the words of one local file you name (`--wordlist`) as its HMAC secret, offline: nothing is downloaded or sent. Only HS256, HS384 and HS512: `none`, RS*, PS*, ES* and any other `alg` are refused as `alg-not-hmac`, and a signature of the wrong size as `signature-size`. The file is streamed through a 64 KiB buffer, one word per line: the `\n` and one `\r` before it are dropped and nothing else is trimmed; a word may be any bytes. A blank line is skipped (the empty secret is not tried) and a line over 1024 bytes is skipped and counted, never cut. Bounds: `--max-words` (default 50,000,000, at most 1,000,000,000), `--max-bytes` (default 1 GiB, at most 64 GiB) and `--max-time` (default 600 s, at most a day); the first reached stops the run, and the output names it and the first line not tried. Each read asks for no more than `--max-bytes` leaves, so no byte past it is read: a list exactly that long ends as stopped, and a line the cap cuts is not tried. The list's bytes are held only in the command's own 64 KiB read buffer and line buffer, which are zeroed when the run ends, however it ends. One thread, in file order: the first match by line number is reported. A FIFO, a device or a file inside a project's `.teapot/` directory is refused. No word tried is printed, logged or audited; the secret found is printed only with `--show-secret`, else the output gives its line and size. |
| Token attack | `teapot token attack FLOW` sends a fixed list of 13 forgeries in place of one recorded flow's token, to that flow's own endpoint, and reports which the endpoint accepts. The cases are `alg` `none` in four spellings, the signature removed, key confusion (the server's public key as an HMAC secret, as given and with a newline), `kid` path traversal to an empty file and an empty `kid`, an expired `exp`, and `jwk`, `jku` and `x5u` headers. A case that needs material you did not give is skipped and named: `--public-key` (the server's public key, PEM; never fetched), `--key` (the token's own key, to re-sign an expired `exp`), `--own-key` (your RSA or EC private key, for `jwk`, `jku` and `x5u`), `--jku` and `--x5u` (a URL you host). teapot never fetches a `jku` or `x5u` URL and starts no service. Every `jku` and `x5u` of every token sent is checked against the scope when the plan is made and again just before its send, read as a verifier reads the header (JSON escapes undone): one the token's own header names that is not in scope (or is not a string) refuses the run (`inherited-key-url-off-scope`, naming the field, never the URL); one in a case, its own or kept from the token, blocks that case, which is never sent. You must give an oracle: `--accept-status`, `--accept-body`, `--accept-header`, or `--oracle reference` (the status class of the flow's own answer). There is no guess. Before any case, three control sets are sent 3 times each: the token as recorded, the token with its signature changed, and a non-token (random base64url of the token's length, with no dots). The token as recorded must pass the oracle each time and the non-token must fail it each time. When the changed signature also fails each time, the cases run. When it passes each time, the endpoint does not check signatures: that is one finding, `signature-not-verified`, with the control flows as evidence, and no case is sent (none would prove more). Anything else is inconclusive (exit 3) with the reason and no case is sent: the oracle cannot tell an accepted token from a rejected one. So an endpoint that takes any text at all, or ignores the token, is inconclusive, not a finding. The token must be in a header value or the request target as its exact text, and every such copy is replaced. The request is then searched again, by the one search `token edit --apply` and `token sign --apply` use too, for the token's text and for its signature on its own when that is at least 16 characters (a copy whose header or claims were encoded again still carries it). It reads every header name and value, the path, the query and the body (its content coding undone, its first 1 MiB), and decodes each by a closed set of codecs, again on what each makes, in any order, until none changes anything: percent-decoding; JSON (each string or key written between two quotes, wherever it is in the text, that holds an escape and no raw control byte gives its unescaped text: a text that is JSON whole is read the same as one after a word, among other text, or in a `name=value` value); and base64 (either alphabet, padding optional, tab, line feed, vertical tab, form feed, carriage return and space inside a run skipped, a run at least as long without them as the base64 form of the shortest part looked for). Percent-decoding never splits a field at those bytes, so no codec joins across a byte another stops at. Nothing else is decoded (hex, compression, encryption, a custom encoding): no search can find a token behind an arbitrary transformation, so this one names its set and fails closed at its bounds. A copy found is refused (`token-in-body`, or `token-elsewhere` naming the part), and so is a part the search cannot read whole (`token-unchecked-part`: JSON that does not parse, a flow still open, more than 32 tokens, a part still decoding after 8 steps, or more than 4 MiB of decoded bytes for the request (4 times the 1 MiB body cap, so a body under the cap is always decoded one layer whole)). The request goes as recorded: no session, no redirect followed, one request per send, a GET or HEAD unless `--methods all`. Each send is one unit of the job (scope, the pass, the window, stop). A stop or a spent pass ends the run, and every case not sent is inconclusive. The token (its text, and its claims and signature on their own, so a copy with its dots encoded is masked too) and every key are registered with the log and store masker as soon as the token is taken, before any output (`--plan` and a refusal too), and every forged token before the plan is shown; for the engine's life: a flow captured later that carries the same token is stored with it masked. The masker masks the longest value first, so a forged token that holds the original's claims is masked whole. Every field shown that comes from the request or a key URL (the method, the path, the location, a key URL, a finding's endpoint) has each part that holds a token, in any view the search reads, shown as `(token)`: a part is shown as written or not at all, so a token inside a base64 text takes its whole part, a part that holds any of the signature of a token found in the field, whatever its length, is shown as `(token)` too (a line break inside a base64 run can split a signature from its header and claims; each token is mapped to the bytes it was decoded from; bn-1e7gs), and a field with a token written across parts, with more than 4,096 tokens, or past the work meter of its length, is withheld whole. A key the masker cannot hold whole (shorter than 16 characters, or broken by spaces into shorter runs) is refused. Each accepted case is a finding with its flow and the controls as evidence. `--plan` lists the cases and the sends, and sends nothing. |
| Remote attach (`--remote DEST`) | teapot runs `ssh -T -- DEST teapot engine pipe [--project <DIR>]` with the `ssh` on `PATH`, so your ssh config, keys and known hosts apply. There is no option for another ssh program or for weaker host-key checks. DEST uses ASCII letters, digits and `. _ - @ : [ ] %` only and does not start with `-`; an `ssh://` URI is refused, so put a port or any other option under a Host alias in `~/.ssh/config`. It attaches to an engine that already runs on DEST (`ssh DEST teapot proxy start --detach`) and never opens a project or starts an engine here: `proxy start`, `demo`, `run`, `browser` with `--pass` or `--enforce`, and the TUI's `--pass`, `--enforce` and `--tour` are refused. `--project` names the directory on DEST: absolute, with ASCII letters, digits, blanks and `/ . _ - + @ % , : =` only, so that every remote shell (sh, bash, zsh, fish) reads it the same. A file argument the engine reads (a path, `--body @FILE`, `--set LOCATION=@FILE`) names a file on DEST and must be absolute; standard input (`-`) and the inputs teapot reads itself (`flows replay --request`, `intercept queue resume --request` and `--response`, the `@FILE` values of `sessions create` and the token commands, `decode` and `encode`) are read here. Both teapots must speak the same control protocol. A CLI command makes one ssh connection (a script command's name makes two: the lookup and the call). A TUI attach logs in once, and no `ControlMaster` setup is needed: its first connection starts an OpenSSH master (`ControlMaster=yes`, `ControlPersist=30`) on a socket in a new directory, mode 0700, under the runtime directory (`$XDG_RUNTIME_DIR/teapot/ssh-<8 hex>/m`), and its event stream runs through that master as a session of its own, with all of `teapot engine pipe`'s checks. Short calls (the status poll every 2 s, the other pollers, a view's reads, a `:` call) run on sessions the TUI keeps idle between calls: at most 6, each reused only after a call that succeeded and only while it is still open, closed after 20 s idle and when the TUI quits. An attach is bound to the canonical project root its first session found; every later session names it absolutely (`--project ROOT`). A session is kept only when its `teapot engine pipe` says, in its welcome, that before each request it finds the project and discovers its engine again from that absolute path, and that all it finds is what it reached (it answers `wrong-engine`, or the discovery's error, if not); a pipe says so only for an absolute `--project`, and with an older teapot on DEST each call opens its own session. A new session opens through the master with the same checks. teapot gives these as `-o` options, so the ssh config cannot change them. Only the first connection can prompt (a password, a key passphrase, a new host key), before the TUI takes the terminal; later ones run with `SSH_ASKPASS=false` and `ProxyCommand=false`, so they never prompt and never log in. When the master ends (the network dropped, it was killed), the TUI says so (`remote-master-gone`) and does not log in again: quit and attach again. The server's `MaxSessions` (10 by default) limits how many sessions one login carries, so the TUI keeps at most 8 open at once, kept ones included: a stream that finds all 8 taken closes a kept one, and a connection waits for a session to end, and a session counts until its ssh has exited by itself (teapot never kills one). When sshd refuses a session (a `MaxSessions` below 10), the TUI says so once (`remote-session-refused`) and opens no more: raise `MaxSessions` and attach again. Every ssh teapot runs gets `-o LogLevel=ERROR` (your ssh config's `LogLevel` cannot raise it) and writes its own log with `-E /proc/<teapot pid>/fd/<n>`, a pipe of teapot's that ssh opens by that name (ssh closes every descriptor it inherits above standard error, and teapot gives no ssh, wrapper or master a descriptor it inherited itself); teapot reads the pipe until it ends and keeps its last 16 KiB, so the log never reaches a disk. So `--remote` needs Linux `/proc`, with no `hidepid` restriction on your own processes: teapot checks once, before the first ssh, and otherwise fails with `ssh-failed` and says so. teapot reads why ssh failed (a refused session, a host key, a login) from that log only. What the remote side writes on standard error is shown as its words and never taken for ssh's. The TUI over `--remote` needs `XDG_RUNTIME_DIR` and uses no other place for the socket. Every directory above the runtime directory, from `/`, must be one no other user can change a name in, as OpenSSH checks a safe path: a real directory (not a link), owned by root or you, and writable by neither group nor others unless it is sticky (like `/tmp`) and the next directory is yours. The runtime directory must be yours and writable by nobody else, and the socket path may use only ASCII letters, digits and `/ . _ -` and must leave room for the 17 bytes ssh adds while it makes the socket (at most 90 bytes on Linux). The whole path is checked at attach and again before each later connection; otherwise the TUI refuses before ssh starts, with the fix. The shared ssh connection trusts processes that run as you, as the rest of teapot does: such a process can already read your ssh keys and agent, the engine socket and the project store. Quitting ends the master (`ssh -O exit`) and removes its directory, on every way out; a teapot killed before that leaves the master for 30 s after its last session. `proxy stop` returns when the remote engine accepts the stop and does not wait for it to be gone. Every command teapot prints, under `--remote` or not (fix lines, `next` hints, reproduction and export commands, the `ca` steps, the hints of leads and scope entries), is written with one shell quoting that sh, bash, zsh and fish read alike (`teapot_api::shell::word`); a source test fails on any other quoting helper. A command the remote engine sends, in any frame (a refusal of the connection and an error read after a failed write included), is rebuilt from its words with `--remote DEST [--project DIR]`; prose after it is dropped, a command teapot cannot split is not printed, and a fix that is no `teapot` command is shown as the remote's words, not as a command. Text ssh or the remote side writes on standard error, and any other text of the remote shown in a message, is quoted and escaped, a backtick written `\u{60}` so it never reads as a command; a `Fix:` line from there is never used. A command teapot builds here that already holds `--project` gets no `--remote`. See `teapot guide remote`. |
| Engine log | A detached engine (`proxy start --detach`, `demo --detach`) writes one file, `engine-<pid>-<nonce>.log` in `$XDG_STATE_HOME/teapot/logs/`, mode 0600, and only its logger writes it: every line is escaped and masked of registered secrets, and cut to the cap. `teapot proxy status` gives its path. A file holds at most `[log] max-file-kib` (10 MiB by default, 1 KiB at least) and rotates to `.1` to `.N`, `[log] keep-files` rotated files (3 by default, 1 at least), so one engine's log takes at most 40 MiB by default. What teapot prints while the engine starts goes to a capture file that the start reads and removes. The engine masks each line before it leaves its process (bn-4u95v): its standard output and error pass through one masking thread, which escapes control characters and masks the secrets the engine registered (the process that starts it does not know them); a line over 1 MiB is withheld, and a line still in flight when the engine is killed is lost, never written unmasked. A secret the engine wrote before it registered it cannot be masked. An engine under playpen masks the result it leaves for its launcher the same way. A failed start shows the last lines of the capture, at most 8 KiB after each line is masked again with the starter's own secrets (a longer line is left out; this limits only what is shown: the engine's own refusal, the last thing it said, is read whole up to 64 KiB whatever it said before, and past that it is withheld with its exit code and class kept); once started, the engine's standard error is `/dev/null`. A program the engine starts gets none of the engine's markers (`TEAPOT_ENGINE_LOG`, `TEAPOT_DETACHED`, `TEAPOT_ENGINE_INSTANCE`, `TEAPOT_STARTED_BY_TUI`), so a teapot among them runs as itself. A line that cannot be written is dropped and counted (`health.log.file.dropped_lines` in `proxy status`); the engine goes on, and a rotation that fails never lets the file pass its cap. Each engine holds a lock (`engine-<pid>-<nonce>.lock`) for as long as it lives; a set of files whose lock is not held is dead, and so is a set with no lock (older builds). The 5 newest dead sets are kept, each within the bound above. A detached start, a detached start that fails (the starter prunes once it has seen the engine exit, after the engine's lock is released, so the failed set counts with the others) and a detached engine that stops cleanly remove the older ones, so the bound holds after each of them. Only a crash of an engine that was already running, or starts that overlap in time (each prunes before the others' sets are dead), can leave extra dead sets, until the next start or stop. A start that ends while its engine still lives (it succeeded, or was cancelled) prunes nothing; the engine's own stop does. Only exact names of regular files are removed, never a link. A request that waits more than 30 s for a turn on a host logs one warning with the job, the kind of turn and the cause, and one line when the wait ends; the host is in the log only at `debug`. A foreground engine keeps one `<project-id>.log` under the same bound. See [troubleshooting](troubleshooting.md). |
| Out-of-band interaction server (`teapot oob serve`) | Self-hosted only; there is no default public server. HTTP interactions with the label in the first path segment, and a pinned HTTPS API, ship (`bn-gwy8`). With `--domain`, label host names, an authoritative-only DNS listener, an HTTPS interaction listener with a certificate you supply (no automatic certificates) and the NS delegation check ship (`bn-bze7`). The engine binding ships too: one server per project, `teapot oob status` (with the delegation check), `mint`, `poll`, `show` and `export` (`bn-a4rr`). The blind checks `ssrf.oob`, `xxe.oob`, `cmdi.oob` and `ssti.oob` ship (`bn-283t`, `bn-76hd`): a finding needs an interaction from outside the excluded set (the address the server saw the mint come from, and the networks of `oob.excluded-sources`, at most 64, kept with each label when it is minted), not certainly before the first recorded send that carried the label and within `--oob-window` of it (default 60 s, at most 86400 s; a send's write is timed twice (`bn-2xo4j`): a callback is before the send only when it is before the write began (read before the first byte), and the window opens when the write finished (after the last byte), so a slow write does not use it up; a send that lacks either time, such as one through the impersonating transport, makes no finding: `write-unknown`, `bn-bpe4`; a send recorded before store v23 takes its finish as its begin, the bound it was judged by before), with the clock difference bounded by the mint's four times (`bn-9ys7f`: the server's arrival and answer times take its own work out, so the bounds differ by the network part of the mint's round trip), at a point whose path-fetch control label nothing called by the time its window closed. Every payload carries the control in the same part of the request (an extra query parameter, form field, JSON key, XML comment, multipart part, cookie or header) and in the query; each point costs one control request more than its payloads. A point in a path segment has its control only in the query, so a path that fetches URLs only from the path is not detected. A point whose part of the request has no place for the control (a JSON value in no object, a non-strict multipart body, a coded body) is not tested and is counted (`oob-uncontrolled`). A point is decided only once its window has closed and the server's storage delay (its read timeout, or its HTTPS handshake and idle timeouts, plus 2 s: 12 s or 42 s by default) has passed, by a collection that listed every interaction: until then it is pending, so a finding comes at least the window plus the delay after the first send, often at a later `teapot oob poll`. At its end the scan waits until every point can be decided, at most `--oob-wait` (default: the window, the delay and 5 s, at most 300 s: 77 s with the defaults), and stops once they can. A scan that ends with a point not decided yet, whether or not a callback came (a short `--oob-wait`, or a window past about 280 s), is incomplete (`oob-pending`): `--wait` fails its `incomplete` gate, and the poll that later decides the point does not make the scan complete. A target on teapot's own host or behind its NAT calls back from teapot's egress address: its callbacks are `source-excluded`, shown as inconclusive and never findings, so blind checks cannot decide there. Only a verified source is excluded: a DNS query over UDP (whose source anyone can forge) that claims an excluded address is judged as from elsewhere, and its finding says the source is a claim (`bn-9ys7f`). A path that fetches the URLs it sees makes the point `path-fetch`, also inconclusive. An interaction less than one mint round trip (less the server's work on the mint) before the first recorded send counts as after it. Many callbacks for one label are one finding: it counts them all and keeps the first 8, each at most 4096 bytes (`bn-bpe4`). A control called after its point's finding was recorded marks the finding doubtful (`doubt: control-late`) and changes nothing else: the finding stays, and still fails `--fail-on`. The scourge ADR's session drift control (SSRF-06: an identity probe before and after, which must match) is not made: teapot has no identity probe, a request whose answer names the principal the server sees; a session's logged-out rule says logged in or not, not who. A send that carried the label and was not recorded (no flow kept) leaves its run unevaluated, and its callbacks cannot become findings. `ssti.oob` covers only Smarty `{fetch}` and Edge Side Includes. `--oob-wait` is at most 300 s; later callbacks are judged by `teapot oob poll`. `poll` keeps no cursor: it pages through the window from its start (at most 1000 pages of 100) each time. The engine's client does not go through an upstream proxy. 256 connections, a 32 KiB head, a 64 KiB body, 10 s per request, 1000 interactions per label and a 1 GiB store by default (`--max-store`); past a limit a request is cut or refused and counted, never evicted. See [Out-of-band server](oob.md). |

## Engagement enforcement and accounting

- The application gate applies to Teapot traffic. Packet-level enforcement
  requires compatible Playpen on Linux. It needs working unprivileged user
  namespaces, `nft` and `pasta`. Teapot requires Playpen's `pass-broker-v1`
  capability and matching Hallpass revision. Use `teapot doctor` and
  `teapot pass show` to check the enforcement state. For an enforceable attached
  pass, the TUI starts a detached engine under Playpen when an engine is absent.
  The TUI connects from the host. The change was exercised on Linux with
  Playpen 0.2.0 at `46dd53c` (`bn-qfk4`). The M0 and M5 runs used their
  own test setups.
  See [M0 spikes](../notes/m0-spikes.md),
  [M5 browser results](../notes/m5-exit.md#8-browser-tests),
  [Browser tests](../notes/browser-tests.md) and
  [Plan §9.5](../notes/plan.md#95-engagement-rules-hallpass).
- Enforcement under a real Playpen is not tested by `just check` or by CI
  (`bn-2g72`). Hosted runners have no Playpen. The tests that need one are
  named `real_playpen_*` and are ignored, so an ordinary run reports them as
  skipped, never as passed. `just enforce-tests` runs them, one at a time,
  against the pinned Playpen build in `scripts/enforce-tests.sh` (0.2.0,
  `998eefb`). It builds the pin once into `target/playpen/`. It fails, and
  names the reason, when the machine has no user namespaces or Playpen's
  `doctor` fails. Each test also fails when it runs without Playpen. A guard test in
  `just check` keeps every ignored Playpen test under the name rule. The
  lead runs `just enforce-tests` before a release and after a change to
  enforcement code. These behaviours are tested only there:
  - a clean enforced run: the exposed control socket (0700 directory, 0600
    socket) serves a CLI and a TUI from outside, traffic reaches the listed
    origin, SIGTERM stops the engine cleanly, and Playpen reports no drops;
  - a connect the pass allows and `--only` does not is `egress-blocked`
    and is in the drop list;
  - a revoked pass stops the engine (exit 4, `pass-stopped-run`);
  - at the end of the window, Teapot stops itself 2 s before Playpen's timer
    (exit 4, `pass-window-ended`);
  - a crashed engine is reported (exit 2) and leaves no socket or lock;
  - a real Hallpass spend through Playpen's broker writes the host ledger
    and witness;
  - a TUI-started enforced engine spends through the broker, and quitting
    the TUI, revoking the pass or narrowing it each stop the engine;
  - a host client completes the socket handshake with an engine inside
    `playpen run --expose`.
- The real Chromium under Playpen (`real_chromium_under_playpen`) runs only
  in `just browser-tests` on a machine with Playpen. The hosted nightly has
  no Playpen and reports that test as "cannot run here". `just check` tests
  `teapot proxy start --enforce` against a fake Playpen, the launcher's
  version and doctor checks, and Teapot's own gate. It does not test the
  sandbox itself.
- Playpen cannot enforce a pass containing a loopback destination. Use
  `teapot demo` for local practice, or `--no-enforce` for an explicitly
  unenforced local run. Use a separately hosted, authorized target when
  packet enforcement is required. `bn-2803` (`8e476952`) added the explicit
  refusal and diagnostic. The M4 and M5 exit runs on loopback were unenforced.
- An enforced proxy's TCP listener is inside the network namespace. Use
  the engine-launched browser there. An outside CLI/TUI can use the exposed
  control socket, but `teapot run` launched from outside is refused. DNS
  inside the namespace uses pinned names. `teapot hosts list` and `teapot
  pass check` help diagnose missing pins or address grants. Use a short,
  private runtime directory if the Linux control socket path exceeds 107
  bytes. See [Plan §9.5](../notes/plan.md#95-engagement-rules-hallpass) and
  [M4 performance](../notes/m4-perf.md).
- Name restrictions belong to Teapot's gate. A Hallpass grant requires an
  address even when names are listed, and a shared or changing CDN can make
  the address grant too broad or stale. Use the authorized origin address
  with exact permitted names where possible. When using an upstream proxy,
  Playpen can see only its address. Pass windows depend on the system clock
  and widening a pass requires an engine restart. See `teapot pass show` and
  [Hallpass integration](../notes/hallpass-api.md).
- Hallpass spends require ledger and witness I/O. Teapot-generated requests
  and relayed requests whose destination changed draw `requests` units in
  blocks (`bn-ppz`). Unchanged client traffic and content-only edits spend no
  unit. If the pass sets no `requests` counter, nothing is spent. A clean stop
  saves unused units for a later
  engine bound to the same pass (`bn-isq4`). A forced kill can lose units
  still in hand. Check available units with `teapot pass show`. A request
  with an unknown outcome may already have acted. Check capture and
  application state before deciding to repeat it. Early Hallpass 0.1 risks
  are superseded by the pinned 0.2.0 snapshot (`bn-rf42`, `1aacf20b`) with
  witness verification and explicit handling of embedded IPv4 forms.
  Under enforcement, Playpen's host broker verifies the ledger and writes
  the ledger and witness. The
  [Playpen spend test](../crates/teapot/tests/cli/enforce_spend.rs)
  exercises this path (`bn-qfk4`); `just enforce-tests` runs it. hallpass comes from crates.io at
  exactly 0.2.0 (`bn-2pp`). See
  [Hallpass integration](../notes/hallpass-api.md).

## Browser crawl, sessions and challenges

- Browser crawl explores one interaction deep. It caps each page at 16
  states, 100 actions and 120 seconds, and leaves pages that never go quiet
  at `[crawl] quiet-max`. It dismisses dialogs, denies downloads and
  permissions, closes new windows and bypasses service workers. Explore
  multi-step wizards, drag-and-drop, canvas paths and other missed actions
  manually through the authorized proxy. Seed authenticated areas from a
  known signed-in page. A page reliant on a refused off-scope subresource
  may fail to render, and the job stops at its refusal cap. Read the job's
  refusal list and use HTTP crawl for pages that need no JavaScript. See
  `teapot crawl start --help`, `bn-11yf` and
  [Plan §9.1](../notes/plan.md#91-crawler).
- Browser crawl uses named session cookies or origin-bound headers and
  stops at logout. Refresh the identity and restart the crawl, or use HTTP
  crawl with a login macro (`bn-1lsm`). Header sessions fixed the M4
  cookie-only limit (`bn-3pp4`, `b45c51a6`). Browser-flow session attribution
  was fixed in `bn-y140` (`a39438b1`). See [M4 exit §8–10](../notes/m4-exit.md#8-left-out-of-m4-and-where-it-went)
  and `teapot crawl start --help`.
- Chromium's flags and background traffic vary by build. Teapot refuses a
  browser whose sandbox it cannot verify and rejects likely browser-owned
  traffic at the proxy (`bn-1hox`, `1361b668`). Teapot alone cannot police
  connections that bypass the proxy, including browser UDP. Use a compatible
  Playpen setup when the engagement requires independent egress controls.
  Teapot watches the browser's renderers while it runs and closes the
  listener as soon as one shows without its sandbox filter (`bn-3a3c`). Content
  Chromium already holds (buffered or cached) can still reach a renderer
  started after the last reading without crossing the proxy, within the
  25 ms watch interval. Chromium's spare renderer is switched off: its
  replacement started during most navigations and closed the listener while
  the page loaded (`bn-3v94`). Chromium's built-in extensions with a
  background worker are switched off too: from Chromium 159 two of them
  start their own renderers just after launch, during the crawl's first
  page (`bn-32r3`). While the listener is closed, the browser's
  requests are refused. A crawl page that ran while it closed (a new
  renderer not yet verified, or a watcher slowed by load) is not retried:
  its navigation's requests, a redirect's earlier hops included, may have
  reached the target before the cut, and a reload would send them again.
  It is reported instead: counted in `failed` and `cut.sandbox_pages` (the
  total), and listed in `browser.sandbox_cut` with the gate generation and
  whether the job sent a request while it ran (`may_have_sent`). The list
  holds the first 50; `browser.sandbox_cut_omitted` counts the rest. Its
  URLs are recorded whole and then cut, as every recorded URL in the
  report is. Run the crawl again to cover such a page.
  The listener also closes as each browser session ends. A request it cuts
  is tagged `browser-sandbox-unverified`. When the upstream connection had
  taken some of its bytes, the flow ends `interrupted`: they may have reached
  the target (`bn-4ouw`). The tag is the same for every cause. The engine
  log names the cause of each close and the gate generation it ends: the
  session's end at `info`; a renderer not verified (its PID), a stale watcher
  heartbeat (its measured age) or a failed watcher at `warn` (`bn-gwd3`).
  The flow's error names the cause too: a session's end reads "the browser is
  ending", not a sandbox failure. This holds for a request that waits for
  its answer, or for more of its body, when the listener closes, over HTTP/1
  or HTTP/2: its connection ends at once with nothing more sent, and the flow
  ends then. It is not left `live` until the next engine start (`bn-23vf`).
  Browser profiles and crash reports are redirected to a private temporary
  profile (`bn-1a5`), and stale profiles are swept on startup
  (`bn-19s7`, `f4bdffae`).
  See [Browser tests](../notes/browser-tests.md) and [Plan §12](../notes/plan.md#12-risks).
- Challenge detection and the optional switch to the browser-profile
  transport are available (`bn-1mm9`, `17a07ae7` and `bn-1mm4`, `044fd6c9`).
  A challenge can still block the work. Scan, fuzz, and HTTP crawl jobs permit
  one contained browser solve per host and one retry by default when Chromium
  is available; `[challenge] solve = true` is the default. Use `--no-solve` on
  those commands or set `[challenge] solve = false` to disable them.
  Macro replay is separately opt-in with
  `teapot flows replay --macro NAME --step N --solve`; `--headed` shows that
  solve browser for operator interaction and is paired with `--solve`. Plain
  flow replay and `doctor --target` never solve. The job solver handles
  supported JavaScript clearance challenges only: it does not solve image
  CAPTCHAs or guarantee success. Use manual authorized clearance or ask the
  target owner to allowlist the test source when needed. A solve has its own
  budget: 64 browser requests (the challenged page included) and 90 seconds.
  When the job's blocked answers reach `[challenge] host-limit` while a solve
  runs, the host is stopped for the job's work, but not for that solve
  (`bn-14ag`): its browser's requests to the host it solves, and its one
  retry, still go. Teapot knows them by the job's running solve, never by
  host, header or URL; every other rule (scope, pass, per-host limit, stop,
  the job's budgets) still applies. So a count stop is passed by at most one
  solve's budget and one retry. A host stopped after a challenged retry gets
  none. Diagnostic or solver
  success gives no guarantee that later traffic will pass. Manual clearance
  is scoped to its exact host and bound to its recorded identity, which
  includes the TLS ALPN offer it was earned with (`bn-inr9`). The
  earlier manual-only limit was lifted for eligible jobs by `bn-33km`
  (`15bbbe59`). The M5 browser run predates this solver. See
  `teapot guide bot-protection` and [Bot protection](bot-protection.md).
- `authz compare` flags matching responses from a non-reference identity for
  review. Shared data can legitimately read `same`, including on public
  endpoints. Inspect the response diff and the application's access policy
  before reporting a defect. Baseline variation is handled by `bn-bwr2`
  (`97e2b88a`). Each session's own identity (user name, e-mail, long user
  id) is masked first (`bn-28z2`). A page that differs only in whose name
  it shows is `own-data`, not `same`. Masking alone makes `own-data` a
  hint for review, never a pass: equal answers around each viewer's name
  do not prove the rest is the viewer's own (a `{"viewer": ...}` envelope
  or a "Signed in as" banner around another user's data reads the same
  way). So such an `own-data` cell is surprising like `same` (reason
  `own-data`, kept under `authz matrix --surprising`, a finding of the
  scan's `authz.idor` like `same`) and never a control. Only structured
  owner evidence clears a cell as `own-data` (`bn-2xgm`): every answer
  is whole JSON with no object that names one member twice, at any depth
  (a parser keeps one of the two but both were delivered: the reason
  `duplicate-member`); exactly one JSON object (on every side; a record object
  inside an array qualifies, an array never does, a root array included:
  a members or viewers list names who may see the data, not whose it is,
  the reason `owner-not-object`) outside a top-level envelope key
  (`user`, `viewer`, `me`, `session`, `account`, `currentuser`,
  `loggedinuser`, `principal`, `whoami`) has fields whose whole value is
  the candidate's own *declared* identity value in its answer and the
  reference's own declared value at the same path in every reference
  answer (a derived value, from a token, the login macro or a "who am I"
  answer, is what the target can set: it never proves an owner, the
  reason `identity-derived`); every leaf whose whole value is an
  identity value, outside the envelope, is under that object, on every
  side read on its own (a second owner only the references hold, an
  extra identity leaf only the candidate holds or one it lacks: the
  reason `identity-outside-owner`); and at least two protected fields changed
  between the reference and the candidate. Protected fields are the JSON
  leaves strictly outside both the envelope and the owner object (every
  leaf under the owner object, not only its identity fields, is the
  owner's: a display name, a greeting or a nested profile beside the
  e-mail never counts), present on every side (a leaf one side has and
  another lacks is never a change), no identity value on any side,
  not named as ids or clocks, not a flag on any
  side that has them (a reference string the candidate answers as `true`
  or `null` is no change), not read as a time or a date in any answer
  (each answer's own `Date` header, the target's text, decides which
  epoch-shaped numbers are times, so such a leaf is never evidence), and
  the same in every reference answer, compared raw with identities
  masked: a change is a raw difference, never one that normalisation
  made. Each of these facts is read on every side at the masked path: a
  key masked as an identity can be a reserved envelope key (a declared
  identity `user`) or a volatile name on one side only, and a leaf that
  any side disqualifies is never an owner field nor a protected change.
  A flag is a
  boolean, a null, or a leaf named (or under a key named) as a role, a
  permission or a flag (`role`, `permissions`, `access`, `scope`, an
  `is_`, `has_` or `can_` prefix, a name ending in `enabled`): what an
  application varies per viewer around the same data. One changed field
  is too few (`few-changes`). An owner object at the document root
  leaves no leaf outside it, so it gives no evidence (`owner-is-root`). Then the cell is `own-data` with the
  reason `owner-evidence`, is not surprising (`authz matrix` marks it
  `Oe`), is no finding and is no control. The compare's row (`owner`)
  and the scan's finding detail (each cell's `owner`, and `owner_gap`)
  show the owner object's path, its following fields' paths and the
  counts of protected fields compared and changed, never a value and
  never a key (a key is the target's text whatever its shape, all letters
  too: a path shows only the structure, every object key as `[key]`, an
  identity key as `["{identity}"]`, and array indices as they are, so
  `$.data.tenants["a@b.test"].owner` is shown as
  `$[key][key][key][key]`; what a field means is told by the counts); the
  store keeps only the reason. Anything else gives no evidence, and the
  cell keeps its class and its review signal, with the reason why
  (`owner.reason`): `identity-truncated`, `identity-partial`,
  `ambiguous`, `cut-body`, `not-json`, `unparseable`, `too-large` (more
  than 50,000 leaves, or the step budget), `unmasked` (one reference
  answer), `crossed-identity`, `no-owner-path`, `several-owner-paths`
  (fields of two objects follow the identity, also two items of a list),
  `envelope-only`, `identity-derived`, `protected-unchanged` (the same
  data seen by two viewers), `few-changes`, `owner-not-object`,
  `owner-is-root`, `duplicate-member`, `identity-outside-owner` or
  `container-collision` (on some side, two objects or
  arrays, or one and a leaf, reach one path once identity values in keys
  are masked, as `{"alice": {...}, "alice@x.test": {...}}` does: that
  path names no one container, so the whole document gives no evidence,
  whatever path the owner would have been). Owner evidence only clears; a cell that would be `different`
  is not looked at. A resource id bound to the viewer by its own earlier
  traffic is not used as evidence yet. The scan masks identities as the compare
  does, from each named session's declared identity and the values
  derived from what the project holds (token claims, the login macro's
  literals, stored "who am I" answers); it sends no extra request for
  them. A cell is `own-data` only when the two
  answers are byte for byte identical apart from each user's own
  *declared* values:
  the session's `identity` list (`sessions set NAME --identity
  NAME,EMAIL,ID`), and nothing else. Values the target can set or shape
  (JWT claims of any cookie or header, "who am I" answers, the literal
  user-name fields of the login macro, which can come from a captured
  login form with a hidden or script-made field) never prove `own-data`;
  they still flag a leak. A session with nothing declared never gets
  `own-data`: such a cell keeps its class with the reason
  `identity-undeclared`, and the compare says once per session what to
  declare. When the login macro sends a literal user-name field whose
  value the session keeps, the notice names the field
  (`` the login macro sends a user-name field `username` ``), never its
  value: at most four names, then `and N more` (`many` past 999).
  `own-data` rows are stored with the reason `declared-identity`; every
  `own-data` row, with it or without it (an older run), reads as written
  and is surprising; no stored class is ever rebuilt from a similarity. A
  value both users share (a tenant, a company name) is not masked for this and must
  sit in the same place in both answers. Anything else that differs (a
  timestamp, a request id, an id or shared value moved to another field)
  leaves the ordinary `same` or `different`. One user's identity in another's
  answer is still `same` (or `different`) with the reason
  `other-identity`, and is surprising whatever its class: `authz matrix`
  marks it `L` and keeps it under `--surprising`. This is looked for
  whatever the status and the class: a 500 that holds another user's
  identity is `different` with `other-identity`, and a 401, 403, 404,
  redirect or logged-out answer that does is `denied` with the reason
  `other-identity` (the denial's own reason gives way). In the scan, such
  a cell is an `authz.idor` finding whatever its class, anonymous
  included. A value one session
  declared and the other only derived counts as the declaring session's.
  Each comparison replaces the values with one sentinel that no compared
  answer holds. A byte form that stands for values of both sessions
  without being one value both have (one's e-mail `a@b.test`, also
  matched as `a%40b.test`, and the other's literal value `a%40b.test`)
  is ambiguous: its match is neither session's, gives no
  `other-identity` on its own, and makes the check partial. The derived values come from the session's JWT claims
  (decoded, never verified; a token whose header or claims have a key
  twice, or nest past 32 levels, gives no value at all, never the first
  or the last of two, makes the session's identity partial, and the
  compare and `scan start --checks authz.idor` say so in an
  `identity-token-refused` warning with the token reader's word, such as
  `jwt-refused-duplicate-key`; a scan also lists the session in its
  `identity_refused`) and its own "who am I" answers (`/me`,
  `/whoami`, `/userinfo`, `/profile`); a session with no value at all is
  judged as before. A binary answer is not masked: a binary second or
  further owner sample is left out of the identity check (it never turns
  the check off), and a binary owner reference or candidate answer makes
  the check partial (or `other-identity` when the other
  session's value is in a text answer). An incomplete mask
  (a cap; the comparison's step budget, which each answer's one identity
  scan is charged to, running out; an answer past the 1 MiB read, or not captured or decoded whole;
  answers that hold every sentinel tried) decides nothing, and so does a
  session identity that was cut while it was made. Every bound that
  stops reading a possible source makes the identity truncated (the
  value not read may be the one that names the user): a usable value
  past the 16 a session keeps (its declared values first, and they
  always survive); a token over the 16 KiB decode limit; an object
  past the third level of a token, a "who am I" answer or a login
  macro's JSON body that holds an identity-named value the session
  does not already have (arrays are not read at any depth); a "who am
  I" answer cut at 64 KiB, not captured whole or unreadable; a ninth
  "who am I" answer that names a new value (answers that only repeat
  known values do not count), or answers past 1 MiB read; and a window
  of the session's newest 500 2xx JSON flows that is full, so older
  answers were not looked at. A duplicate or an unusable value never
  does. Every cell with a truncated session, as reference or as
  candidate, is partial. A session's identity also follows the session
  during a run. The session registry gives each session its own token
  version count and keeps a history of its last 32 token versions: every
  change in memory (a learned `Set-Cookie` or cookie removal, a login run
  again, a write, a read back from the store) that changes the session's
  token-bearing header or cookie values appends them, under the same
  lock as the change. After each send as the session, and before a
  flow's cells are judged, every version past the one last read is read
  and the identity is the union of all of them, so a token that one
  send learned and another replaced before the read is still in it, and
  a leak of any of them is caught. The count goes on across a removal
  and a read back, and never gives a version twice. Removing a session
  (`sessions remove`, or a read back that finds its row deleted) purges
  its token values from the history, each zeroed in memory as it is
  dropped, and keeps only the count: a reader that had not read every
  version before the removal is truncated, also once the same name is
  made again. A version the
  history dropped before it was read (more than 32 changes between two
  reads) makes the identity truncated; a session not in memory makes its
  cells partial. Partial is a flag beside the class and the reason
  (`identity_partial` in `authz compare` rows and in the stored result,
  schema version 12), never in their place: a 403, redirect, logged-out
  or challenged answer whose pass was cut keeps its own reason, and the
  scan's controls and findings follow the class and the reason alone.
  The flag only adds a review signal: such a cell is surprising (`authz
  matrix` marks it `I` and keeps it under `--surprising`), because what
  the pass did not read may name another user, and a finding whose cell
  or control is partial carries `identity_partial` and the note
  `identity_note` in its detail, and `identity_refused` (session and the
  reader's word) when one of its sessions sent a refused token. A partial `denied` or `different` cell is
  still the scan's control, so a truncated owner identity never turns a
  finding off. A row an earlier build stored with the reason
  `identity-partial` reads as flagged. Limit: masking cannot tell whose the rest of
  a page is, which is why `own-data` without owner evidence stays
  surprising. Owner evidence trusts the target's structure: an answer
  whose owner field names the viewer's declared identity and whose other
  fields carry two or more per-viewer changes that are not named as
  flags (two free-text fields) around another user's data would be
  cleared; such a cell still shows its evidence in the row.
  See [M4 exit](../notes/m4-exit.md#8-left-out-of-m4-and-where-it-went).
- Macro correlation is heuristic and can miss values created client-side.
  Use `macros check` to review unexplained values and `macros verify` only
  where repeating the sequence is authorized and safe. The two commands
  limit total body reads to 32 MiB per invocation (`bn-2pgl`). Use a smaller
  flow set or sequence when the budget cuts the evidence. An unknown
  outcome on a state-changing request requires human reconciliation before
  a retry.
  See [Plan §9.3](../notes/plan.md#93-sessions-and-authorization) and
  [Plan §9.8](../notes/plan.md#98-macros-with-automatic-correlation).

## Lua trust and recovery

- Trusted Lua runs as local code with file and process access. User and
  bundled scripts are implicitly trusted. Project approval is local to the
  project's ID and saved digests. Older approvals remain valid when bytes
  revert. A changed file may remain active until the trust watcher observes
  it. Inspect `scripts list` and stop the engine before inspecting unfamiliar
  scripts. See `bn-1s43` and [M3 exit §8](../notes/m3-exit.md#8-residual-trust-risks-accepted-by-the-lead-2026-11-21-from-bn-1s43).
- Re-trust for a previously approved project can be scripted, and terminal
  prompts can be driven by local processes with a pseudo-terminal. `--follow`
  trusts saved project script and module changes until stop and is refused
  under the policy lock. Use pinned digest approval, review all relevant files
  and keep `--follow` for trusted development. Static inspection can miss
  dynamically registered names and module behavior. A complete printable
  diff can still be misleading. See `bn-1s43` and [M3 exit §8](../notes/m3-exit.md#8-residual-trust-risks-accepted-by-the-lead-2026-11-21-from-bn-1s43).
- The hook and check states are separate. Keep shared values in `t.store`.
  Hooks cannot send requests or call commands. `tls_connect` can observe and
  tag a connection. Use `commands list` and command help against a running
  engine for dynamic script commands. The static schema lists built-ins.
  Hook health disables a script after 20 consecutive hook failures by
  default. Script commands and jobs are outside that threshold. Passive checks
  and lead rules have their own counters. The instruction limiter applies to
  every script and adds cost to tight Lua loops. Use `teapot guide scripts` and
  `teapot guide lua-api` for state and command restrictions. See
  [Plan §8](../notes/plan.md#8-lua-scripting) and [M3 exit §7](../notes/m3-exit.md#7-decisions-the-lead-made-during-m3).
- Lua instruction counts cannot preempt a long native call or some closing
  handlers. This includes late-installed `__close` handlers, long pattern
  operations, compilation and sorting. Binary chunks through `load` and
  closing pending variables during Lua-thread recycling remain residual
  risks. Some check-thread work outside calls, resumes and compilation is
  unwatched. Prefer
  bounded inputs and Teapot's regular-expression API for matching untrusted
  text. See `bn-240q` and [M3 exit §9](../notes/m3-exit.md#9-ways-a-script-can-still-hold-a-lua-thread-past-its-limits).
- While the Lua thread is stuck or being replaced, traffic can continue
  unedited. The default watchdog bounds are 1.2 s on the hook state and 10 s
  on the check state, with a 2 s check bound after a trip. A load in flight
  can delay replacement script loading by up to 30 s. An abandoned Lua
  thread can keep a core and up to the configured state memory (256 MiB by
  default) until process exit. After three state replacements the next stuck
  state turns Lua off. Check `teapot doctor` and `teapot proxy status`, repair
  or remove the script and restart the engine if Lua has shut off. See
  `bn-240q` and [M3 exit §9](../notes/m3-exit.md#9-ways-a-script-can-still-hold-a-lua-thread-past-its-limits).

## Coverage, storage and performance

- Automated checks cover a bounded set of captured or explicitly selected
  inputs. Light and standard scan profiles can skip silent insertion points.
  Read the reported skips and treat missing findings as limited evidence.
  A first run against Juice Shop, DVWA and VAmPI found 14 of 23 issues in
  the claimed classes; the misses are listed in
  [third-party validation](validation/third-party-2026-12.md), and
  [notes/third-party-validation.md](../notes/third-party-validation.md)
  says which were fixed. Still missed: second-order answers (a payload
  whose reflection shows on another page), a SQL error whose page shows only a driver stack frame and no message
  (`sqli.driver-error` reports a tentative lead of unknown class, not a firm finding), and
  disclosure checks other than stack traces on scan answers.
  A lead is a review candidate. The cross-session lead table holds 2,000
  endpoints. Once every slot has at least two sessions, it drops subsequent
  new endpoints and counts them in `teapot leads status`. See `bn-ya5k`
  (`f970e9d9`), [Plan §12](../notes/plan.md#12-risks) and
  [M5 exit](../notes/m5-exit.md#moved-to-m6-bn-pze0).
- Active scan overlaps endpoints up to `[jobs] concurrency` (`bn-1b46`).
  Within one endpoint its requests still go in order, and every request to a
  host takes its turn in that host's lane (rate, concurrency). Capture a
  focused set of authorized flows and inspect `scan status` for progress and
  skip reasons. `bn-2ybe` (`f27d8816`) removed the fixed writer wait on each
  completed send. The HTTPS-only catalogue rows were
  covered by passive tests and excluded from the plain-HTTP M5 exit comparison.
  See [M5 exit §9](../notes/m5-exit.md#9-decisions-and-deviations-of-m5).
- On a `scan start --macro` scan every request is built again from the
  macro, and a payload goes into the new request only at the field the
  engine proves is the planned one (`bn-1899`): the same destination and
  method, the same whole raw path (every segment, past the 32 segments and
  8 KiB the inventory reads, with no normalisation) wherever no macro value
  is bound, a bound segment that holds no `.`/`..` segment, separator or
  `%` once decoded, and a point of the same id with the same raw name,
  occurrence and position.
  Otherwise the edit is refused with `endpoint-changed`, `point-missing` or
  `point-changed` and nothing is sent; a check run whose point is already
  gone in the latest build is skipped as `point-changed`. The endpoint half
  of that proof (`bn-wgw2`) holds for every build the scan sends, with no
  point to prove too: a baseline sample, a control, a reproduction of the
  whole endpoint. A build that goes to another endpoint is not sent, and the
  work it was for is skipped as `endpoint-changed`. The endpoint includes
  the wire authority, the one `Host` header that HTTP/2 sends as
  `:authority` (read by one function for both), compared without case and
  with the default port folded. A build that names another virtual host
  (a `Host` header or a `header:Host` substitution taken from a value), has
  two `Host` headers, or has one that disagrees with an absolute-form
  target is refused, and nothing, credentials included, is sent to it. A
  macro whose `Host` comes from a value is compared with the planned
  build's placeholder, so its scan is refused as `endpoint-changed`: write
  the `Host` out in the macro to scan it. An append edit is
  also refused (`value-changed`) when the macro bound a value at the point
  other than the one the check read, as with `--macro-each request` on a
  point the macro fills. A nested point whose inner name was read lossily
  or may have been cut, or whose inner XML path has an index or an
  attribute, is never carried to a new build.
- Captures, raw exports, replay material and the project database can hold
  credentials. Use redacted exports for sharing. The M5 argument-redaction
  fixes (`bn-37b2`, `bn-4j5i`, `bn-f11l`) do not scrub earlier development
  rows. Inspect historical data before sharing. Size and expansion limits
  protect against malformed or hostile content and can leave partial data.
  A body that is not whole (cut at the 20 MiB capture cap, ended early, still
  arriving, or cut by an export's read limit) can end inside a secret the
  redactor cannot match without its rest. A redacted export (the HAR, a
  redacted `curl`, `HTTPie` or raw export, `findings export --bodies`)
  therefore withholds the tail of such a body from the earliest place where
  some rule of the redactor could still match if more bytes followed, and at
  least the last 64 bytes. It looks in every form the redactor reads: the
  bytes as they are, HTML character references and form escapes decoded,
  and the percent, JSON and base64 views of the token search. The secret
  formats are judged by one automaton built from the redactor's own
  patterns. A token counts from where its shape could still complete, and
  user information from the start of the last word (only white space ends a
  word). An escape cut in two, and a tag left open, count from their first
  byte. The bytes before the tail are redacted as a body of their own. A
  body whose last word runs from its start (a form body, say) is withheld
  whole. The tail is replaced by
  `[withheld: body not whole]` and a note says why the body is not whole
  (`bn-3ds12`). `flows show` and the TUI show stored bytes as they are,
  unredacted, as they show a whole body.
  In an HTML or XML body the redactor reads each text node on its own, but
  a PEM private key is read across every part that holds text: text nodes,
  CDATA sections, scripts and other raw text, comments, PIs and attribute
  values, in document order. So a key whose lines `<br>`, `</p><p>`,
  wrapper elements, comments or CDATA sections split, or that opens or
  closes in a comment, PI or attribute, is masked from its `BEGIN` line to
  the first whole `END` line of the same label (`BEGIN RSA PRIVATE KEY`
  closes at `END RSA PRIVATE KEY` only). A whole `END` line has only white
  space between it and a line break, the edge of its part or the end of the
  text, on both sides. A part of an `END` line, another label's, one split
  across two parts, or one with anything else on its line ends nothing:
  the key then runs to the end of the body. A `BEGIN` line starts a key
  whatever is attached to it, and every `BEGIN` line starts its own, inside
  another key or not: each runs to its own label's next whole `END` line,
  and all of them are masked. A body with more than 16 key labels is
  masked whole. The markup between its lines is kept; tag and
  attribute names are written as they are (`bn-207fy`). The same closing
  rule holds in free text, headers, JSON strings and form values, where a
  key with no whole `END` line runs to the end of the text, whatever quote
  stands after it (`bn-g2eoi`). The same rule reads a PGP private key
  block (`BEGIN PGP PRIVATE KEY BLOCK`), an SSH2 key file (`---- BEGIN SSH2
  [ENCRYPTED] PRIVATE KEY ----`) and a PuTTY key file (from its
  `PuTTY-User-Key-File-N:` line to the end of its `Private-MAC:` or
  `Private-Hash:` line), each closing at its own kind's line only
  (`bn-1lrko`). Other formats are still read one node at a time:
  a secret split across nodes by markup is not matched.
  See [Capture](capture.md) and [M5 exit §9](../notes/m5-exit.md#9-decisions-and-deviations-of-m5).
- TUI updates are scheduled around input and render ticks. The flow table
  displays up to the newest 100,000 matches for the current filter. Initial
  load, tail repair, or an unsupported predicate can require a store query.
  Narrow the filter or query the store from the CLI. Use `teapot doctor` if a
  missing I/O reactor leaves the engine using higher-latency polling. See
  [M2 tick measurements](../notes/m2-tick.md), [M6 performance](../notes/m6-perf.md)
  and [M6 attach at 100,000 flows](../notes/m6-attach-100k.md).
- The TUI request editor requires a complete text request within its body
  window (1 MiB) and has no raw toggle. Use `requests send` for a new request
  from scratch, or `flows replay --request` for a larger edited request. See
  `bn-14o` and the [request editor](../crates/teapot-tui/src/overlays/request_editor.rs).
- Single-flow selector arguments accept `@last`, `@-n` and `@sel`. `@sel` also
  works in documented comma-separated flow ID lists. Repeated IDs collapse
  where the command treats the list as a set; commands whose list position
  carries meaning, such as one flow per macro step, keep repeats. `@sel` needs
  an attached client (and `--client` when more than one is attached).
- The engine's I/O worker count and listener backlog are set explicitly to
  avoid undersized runtime defaults. It checks for client disconnects while
  waiting upstream and uses idle timeouts. For slow or bursty workloads,
  read the measured bounds and the host conditions in [M6 performance](../notes/m6-perf.md).
  Deterministic labs validate their effective seed and reject interfering
  runtime overrides. See [Plan §5.4](../notes/plan.md#54-threads-and-the-async-boundary),
  [Plan §12](../notes/plan.md#12-risks) and the [lab driver](../crates/teapot-lab/src/driver.rs).
- Requests of different clients to one host share an upstream HTTP/2
  connection, and teapot bounds the response DATA it keeps for it
  (`bn-2f35r`, [Slow clients](protocols.md#slow-clients-on-a-shared-http2-connection)).
  With stream windows above about 160 KiB, clients that do not read can fill
  that bound. A client can so delay the responses of another client by 10 s at a
  time, again and again, and the response that is then ended can be the other
  client's, when that one has the most unread bytes. A client that keeps
  reading slowly can delay the others until its streams have used up their open
  windows. The window of 65535 bytes that proxied requests use is too small for
  any of this.
- The HTTP/1 parser and output escaping have fuzz and regression coverage.
  Pinned asupersync and frankentui are pre-1.0 dependencies. The pinned stable
  Rust toolchain and the pinned frankentui fork avoid relying on upstream
  release compatibility. See [Build speed](../notes/build-speed.md),
  [Licensing](licensing.md#ftui-core-fork) and [Plan §12](../notes/plan.md#12-risks).
  Redistribution is subject to the shipped third-party notices and riders.
  See [Licensing](licensing.md).

## Earlier milestone limits resolved on main

| Earlier limit or defect | Landed evidence |
| --- | --- |
| M3 Lua lacked `t.sessions`, passive and active checks, leads, findings, HTML selectors and the check templates | `bn-1vwh` in M4 and the M5 check, Lua API and template work tracked in [Plan §8](../notes/plan.md#8-lua-scripting) and [M5 exit](../notes/m5-exit.md). `bn-kmq3` (`e28c0edb`) unified the hook and check error shapes, and the per-resume instruction limit was tested in `bn-3tp9`. |
| M3 live body reads could exceed the recorded length, dynamic commands could look unknown under load, and already-queued hooks could run after health disable | `bn-35lx` (`56e4bdf8`) fixed the live-body read. `bn-mn8z` fixed discovery and `bn-2eis` (`5a21e810`) fixed queued disable. See [M3 exit §4](../notes/m3-exit.md#4-watch-items-from-the-bone-comments). |
| M3 trust confirmation could fail to identify the bytes on display | `bn-1s43` shows the digest and review details before the typed confirmation, which pins approval to those bytes. See [M3 exit §8](../notes/m3-exit.md#8-residual-trust-risks-accepted-by-the-lead-2026-11-21-from-bn-1s43). |
| M3 script listing lacked structured hooks and lint counts, and command declarations used `help` for the listed `summary` | `bn-2kig` (`35ce68c1`) added structured rows, lint counts and the command `summary` field. See [M3 exit §10](../notes/m3-exit.md#10-findings-for-m4-and-m5-planning-and-bone-texts-for-the-lead). |
| M3 lacked a dedicated stuck-compile test | `bn-a8jf` added a check-state compiler watchdog regression in the opt-in `just lua-faults-slow` suite. See [Lua fault tests](../crates/teapot-engine/tests/lab/lua_faults.rs). |
| M3 loader and tool gaps, including locked `lua eval`, challenge signatures, config key metadata and slow host/method hook filters | `bn-2mrh`, `bn-1jao`, `bn-3pxd` and `bn-2476`. The M3 CLI and TUI polish findings are tracked as `bn-20av`, `bn-2k43`, `bn-2w4y`, `bn-2m82`, `bn-2e30`, `bn-dqg3`, `bn-3gnn` and `bn-7121`. Input before the first TUI frame is intentionally discarded (`bn-2nfo`, `4f907494`), while keys buffered after a terminal capability reply are retained (`bn-32iq`, `90d574f1`). |
| M4 shape canonicalization, parameter grouping cost, repeated gate name extraction and literal macro correlation checks | `bn-iq7y`, `bn-22fg`, `bn-3dh0` and `bn-36pg`, tracked in [M4 exit §8](../notes/m4-exit.md#8-left-out-of-m4-and-where-it-went). |
| M4 job and session UI gaps and retry provenance | M5 ships the Jobs view. `bn-29ty` (`d171c0fe`) fixed the five TUI interaction issues. `bn-2p5n`, `bn-jo96`, `bn-y9m6`, `bn-y140` and `bn-wg0a` fixed the exit defects, including the wrong capture at `@last`, stale comparison reference and missing retry parent. See [M4 exit §10](../notes/m4-exit.md#10-defects-the-suites-found-and-what-happened-to-each). |
| M4 job start, challenge reporting, containment and macro replay defects | `bn-2tqj` fixed the start-row race. `bn-2iph`, `bn-2avz` and `bn-1u4m` fixed challenge reporting, in-flight work at job end and accounting on dial refusal. `bn-1cnz` reduced Chromium autofill noise. `bn-25pv` fixed custom header correlation and `bn-slr6` fixed the macro confirmation command. See [M4 exit §10](../notes/m4-exit.md#10-defects-the-suites-found-and-what-happened-to-each). |
| M5 reporting, budget and job lifetime gaps | Named bounded check errors landed in `bn-14rc` (`fdd8bdb4`). Passive execution timing excludes queue wait (`bn-9o6r`, `a21da189`). `bn-1tot` standardized caller/wait behavior (`f970e9d9`). Macro finding reproduction refreshes values within bounds (`bn-11tu`, `5e5510bb`). Test engines use an isolated Hallpass witness (`bn-1bnr`, `c7177832`). |
| M5 diagnostic leakage, Findings and Leads presentation, and help gaps | `bn-2abf` removed regex pattern disclosure. `bn-2tkf` and `bn-nqg1` landed in `1efe0bdf`. `bn-314i` addressed the scan help gaps. The serial lab build and virtual-time/real-thread test handoff were addressed by `bn-9ipr` and `bn-3u59`. See [M5 exit follow-ups](../notes/m5-exit.md#moved-to-m6-bn-pze0). |
| M5 catalogue identity, XXE re-verification, and point writer behavior | `bn-1w1t`, `bn-3v5w`, `bn-ldf6`, `bn-1hr5` (`374065e1`), `bn-2gvy` (`13288ee9`) and `bn-2j4o` (`20870278`). |
| M2 and M4 attach cap and foreground engine after TUI exit | Detached TUI engine lifecycle landed in `bn-2ws0` (`b5e85a57`). The 10,000-row attach cap was raised to 100,000, with follow-up validation in `909d2ab5`. Repeated decoded-window work was reduced in `bn-2oa9` (`8ef75414`). See [M6 performance](../notes/m6-perf.md). |

## Outside the first release

- Teapot is a CLI and TUI. Use `--json`, `schema` and `guide` for automation.
  A web or graphical frontend, an MCP server, transparent, WireGuard and
  local-capture modes, mobile or thick-client tooling, token randomness
  analysis and Burp-format imports are outside the v1 scope. Use explicit
  proxy settings and HAR for supported capture interchange. See
  [Plan §2 and §3](../notes/plan.md#2-what-teapot-is).
- Release 1.1 (`bn-373d`) shipped as 0.2.0: API import, inference and
  diff, hidden-parameter discovery, the JWT workbench, CI baselines, remote
  attach over SSH (`teapot guide remote`) and phone setup by QR
  (`teapot guide phone`). See [CHANGELOG](../CHANGELOG.md),
  [M6.5 exit](../notes/m6-5-exit.md) and [Plan §11](../notes/plan.md#11-milestones).
- M7 tracks the impersonate backend's last work (`bn-3v5y`, moved from
  release 1.1; request bodies, HTTP/2, concurrency and streamed response
  bodies are done, `bn-1x3zm`, `bn-2xtfq`, `bn-8og9q`, `bn-10k0i`)
  and the rest of the
  out-of-band interaction service (its HTTP,
  HTTPS and DNS listeners, its API, the engine binding and the blind
  checks ship, see [Out-of-band server](oob.md)), request
  smuggling and cache-poisoning tooling, running HTTP-only Nuclei templates
  (`teapot templates list` shows which ones will be supported; none can be run
  yet), and the
  SAML and OAuth workbench. Further out are deeper browser exploration,
  server-side replay, and automatic certificates and SMTP for that service.
  See [Plan §11](../notes/plan.md#11-milestones).
