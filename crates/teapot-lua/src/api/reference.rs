//! The Lua API reference, as data: one [`ApiEntry`] per field.
//!
//! Fields of `t` and of flow objects. The code's own table, so it cannot drift from what is
//! installed: `scripts check` (bn-26nu) suggests the nearest name for an
//! unknown `t.` field from it, `teapot guide lua-api` (bn-61zf) prints it,
//! and a test (bn-61zf) checks that every installed field has an entry.
//!
//! Owner: bn-3pqx (the type and the not-yet entries). Each API bone adds
//! the entries of its fields under its slot in [`REFERENCE`].

/// Where a field works.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Availability {
    /// In both states.
    Both,
    /// Only in the check state; in a hook it raises
    /// [`crate::error::NOT_IN_HOOK`].
    CheckOnly,
    /// Only in hooks (flow objects handed to a hook).
    HookOnly,
    /// Not in this version: raises [`crate::error::NOT_AVAILABLE`]. The
    /// text is the milestone that brings it.
    Later(&'static str),
}

/// One field of the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiEntry {
    /// The full name as a script writes it (`t.http.send`, `flow:tag`).
    pub name: &'static str,
    /// Where it works.
    pub availability: Availability,
    /// How it is called (`t.http.send{method, url, headers, body, follow, timeout}`).
    pub signature: &'static str,
    /// One line: what it does.
    pub summary: &'static str,
}

/// Every documented field. One slot per bone.
pub const REFERENCE: &[ApiEntry] = &[
    // bn-3pqx: the APIs of later milestones.
    // M5 (notes/m5-layout.md): each bone deletes only its own entry and keeps
    // the comment line above it, so the two deletions never touch.
    // bn-2324: the "later" t.check.
    // bn-3jf5: the "later" t.lead and t.findings.
    // (bn-3jf5: t.lead and t.findings are real now, rows at the end. No later
    // API is left: `t.later` is a reserved name that keeps the not-available
    // path, the lint's finding and the guide's `later` rows tested.)
    ApiEntry {
        name: "t.later",
        availability: Availability::Later("a later version"),
        signature: "t.later",
        summary: "A reserved name, not an API: it raises not-available in every state. It exists so that the way a script meets an API of a later version of teapot stays defined and tested.",
    },
    // M3 (notes/m3-layout.md): each bone adds its entries under its own slot.
    // bn-1px3: flow, flow.request, flow.response (read).
    crate::flow::read::entry(
        "flow",
        "flow",
        "The flow a hook or check is handed: a read-only snapshot of the record and its bodies.",
    ),
    crate::flow::read::entry(
        "flow.id",
        "flow.id",
        "The flow's number (integer), as in `teapot flows show <id>`.",
    ),
    crate::flow::read::entry(
        "flow.origin",
        "flow.origin",
        "What produced the flow: proxy, replay, crawl, ... (string).",
    ),
    crate::flow::read::entry(
        "flow.state",
        "flow.state",
        "Where the flow is in its life: live, intercepted, complete, error, ... (string).",
    ),
    crate::flow::read::entry(
        "flow.parent",
        "flow.parent",
        "The flow this one was derived from (a replay's original), or nil.",
    ),
    crate::flow::read::entry(
        "flow.tags",
        "flow.tags",
        "The tags so far, sorted, as an array of strings (a fresh table each time).",
    ),
    crate::flow::read::entry(
        "flow.note",
        "flow.note",
        "The note so far (string), or nil. Assignable in a hook (`flow.note = text`, 64 KiB at most; the last one wins).",
    ),
    crate::flow::read::entry(
        "flow.session",
        "flow.session",
        "The session name the flow carries, or nil.",
    ),
    crate::flow::read::entry(
        "flow.in_scope",
        "flow.in_scope",
        "True when the request is in the confirmed scope.",
    ),
    crate::flow::read::entry(
        "flow.noise",
        "flow.noise",
        "The flow's noise class: none, static, telemetry or browser (string), as `noise:` matches it.",
    ),
    crate::flow::read::entry(
        "flow.error",
        "flow.error",
        "Why the flow ended in error or malformed (string), or nil.",
    ),
    crate::flow::read::entry(
        "flow.timing",
        "flow.timing.request.start, flow.timing.response.headers_done",
        "Table with `request` and (when a response arrived) `response`, each holding RFC 3339 `start`, `headers_done`, `body_done` (a key is absent when it never happened).",
    ),
    crate::flow::read::entry(
        "flow.request",
        "flow.request",
        "The request as received (userdata). A script never sees the identity a clearance supplied: for a request sent under a clearance (a stored flow in t.flows, ctx.flow or a passive check, or a job listener's request in a response, flow_error or websocket_message hook) Cookie, User-Agent and Sec-CH-UA* are withheld, so a script cannot send that identity again.",
    ),
    crate::flow::read::entry(
        "flow.response",
        "flow.response",
        "The response as received (userdata), or nil when none has arrived.",
    ),
    crate::flow::read::entry(
        "flow.request.method",
        "flow.request.method",
        "The method, case kept (byte string); nil when the request line did not parse. Assignable in a request hook.",
    ),
    crate::flow::read::entry(
        "flow.request.target",
        "flow.request.target",
        "The request target exactly as sent: /a?b, an absolute URL, host:port or * (byte string). Assignable in a request hook; an absolute URL naming another host moves the request.",
    ),
    crate::flow::read::entry(
        "flow.request.scheme",
        "flow.request.scheme",
        "The upstream scheme, http or https; nil when never determined. Assignable in a request hook: a destination change (one pass unit).",
    ),
    crate::flow::read::entry(
        "flow.request.host",
        "flow.request.host",
        "The upstream host (string, no brackets for IPv6); nil when never determined. Assignable in a request hook: a destination change (one pass unit); Host follows.",
    ),
    crate::flow::read::entry(
        "flow.request.port",
        "flow.request.port",
        "The upstream port (integer); nil when never determined. Assignable in a request hook: a destination change (one pass unit).",
    ),
    crate::flow::read::entry(
        "flow.request.path",
        "flow.request.path",
        "The path of the target, without query or fragment (byte string); nil for a CONNECT. Assignable in a request hook (starts with /; the query is kept).",
    ),
    crate::flow::read::entry(
        "flow.request.query",
        "flow.request.query",
        "The query string after the first `?`, undecoded; nil when the target has none, empty for a bare `?`. Assignable in a request hook; nil removes it.",
    ),
    crate::flow::read::entry(
        "flow.request.url",
        "flow.request.url",
        "scheme://host[:port]path[?query], the default port left out (byte string). Assignable in a request hook: path, query and a destination change at once.",
    ),
    crate::flow::read::entry(
        "flow.request:query_pairs",
        "flow.request:query_pairs()",
        "The query as an array of {name, value} tables, percent-decoded, in order, duplicates kept.",
    ),
    crate::flow::read::entry(
        "flow.request.version",
        "flow.request.version",
        "The HTTP version text as sent, for example `HTTP/1.1`.",
    ),
    crate::flow::read::entry(
        "flow.request.headers",
        "flow.request.headers",
        "Parsed header names and values as byte strings in wire order, with casing and duplicates kept. HTTP/1 values exclude leading and trailing spaces and tabs.",
    ),
    crate::flow::read::entry(
        "flow.request.trailers",
        "flow.request.trailers",
        "The trailer list (same type as headers); nil when there was no trailer section.",
    ),
    crate::flow::read::entry(
        "flow.request.body",
        "flow.request.body",
        "The body with content-coding removed, as a binary-safe Lua string; nil (never \"\") when it is not available, see body_state.",
    ),
    crate::flow::read::entry(
        "flow.request.raw_body",
        "flow.request.raw_body",
        "The body bytes as they were on the wire (before content-coding was removed); nil when not available.",
    ),
    crate::flow::read::entry(
        "flow.request.body_state",
        "flow.request.body_state",
        "none, buffered, not_read (a headers hook: there every body reader raises \"body not read yet\", naming the body hook to use), streamed, too_large, or pending (a flow in progress whose message has not ended: a passive check is run again on the flow once it has): why a body is or is not available.",
    ),
    crate::flow::read::entry(
        "flow.request.body_complete",
        "flow.request.body_complete",
        "For a buffered body: false when it was truncated or interrupted (see flow.response.body_complete). Nil otherwise.",
    ),
    crate::flow::read::entry(
        "flow.request.timing",
        "flow.request.timing",
        "Table with RFC 3339 `start`, `headers_done`, `body_done` (a key is absent when it never happened).",
    ),
    crate::flow::read::entry(
        "flow.request:text",
        "flow.request:text()",
        "The body as UTF-8 text (or Latin-1 when the Content-Type says so). Returns nil and a reason when there is no body, it is not valid in its charset, or the charset is not supported.",
    ),
    crate::flow::read::entry(
        "flow.request:json",
        "flow.request:json()",
        "Parses the body as JSON. Returns the value, or nil and an error string. JSON null is mlua's null sentinel.",
    ),
    crate::flow::read::entry(
        "flow.request:form",
        "flow.request:form()",
        "Parses the body as urlencoded form data into an array of {name, value} tables, in order. Returns nil and a reason for multipart or other content types, or no body.",
    ),
    crate::flow::read::entry(
        "flow.request.headers:get",
        "flow.request.headers:get(name)",
        "The first value of the header `name` (ASCII case-insensitive; byte string), or nil.",
    ),
    crate::flow::read::entry(
        "flow.request.headers:get_all",
        "flow.request.headers:get_all(name)",
        "Every value of the header `name`, in order, as an array.",
    ),
    crate::flow::read::entry(
        "flow.request.headers:has",
        "flow.request.headers:has(name)",
        "True when a header `name` exists.",
    ),
    crate::flow::read::entry(
        "flow.request.headers:count",
        "flow.request.headers:count(name)",
        "How many headers are named `name`.",
    ),
    crate::flow::read::entry(
        "flow.request.headers:names",
        "flow.request.headers:names()",
        "The distinct header names (case-insensitive), first spelling, in first-seen order.",
    ),
    crate::flow::read::entry(
        "flow.request.headers:iter",
        "flow.request.headers:iter()",
        "Iterator over every header, in wire order, duplicates included: `for name, value in h:iter() do`. `pairs(h)` and `#h` work too.",
    ),
    crate::flow::read::entry(
        "flow.response.status",
        "flow.response.status",
        "The status code (integer); nil when the status line did not parse. Assignable in a response hook.",
    ),
    crate::flow::read::entry(
        "flow.response.reason",
        "flow.response.reason",
        "The reason phrase as sent (byte string, may be empty). Assignable in a response hook.",
    ),
    crate::flow::read::entry(
        "flow.response.version",
        "flow.response.version",
        "The HTTP version text as sent, for example `HTTP/1.1`.",
    ),
    crate::flow::read::entry(
        "flow.response.headers",
        "flow.response.headers",
        "Parsed header names and values as byte strings in wire order, with casing and duplicates kept. HTTP/1 values exclude leading and trailing spaces and tabs.",
    ),
    crate::flow::read::entry(
        "flow.response.trailers",
        "flow.response.trailers",
        "The trailer list (same type as headers); nil when there was no trailer section.",
    ),
    crate::flow::read::entry(
        "flow.response.body",
        "flow.response.body",
        "The body with content-coding removed, as a binary-safe Lua string; nil (never \"\") when it is not available, see body_state.",
    ),
    crate::flow::read::entry(
        "flow.response.raw_body",
        "flow.response.raw_body",
        "The body bytes as they were on the wire (before content-coding was removed); nil when not available.",
    ),
    crate::flow::read::entry(
        "flow.response.body_state",
        "flow.response.body_state",
        "none, buffered, not_read (a headers hook: there every body reader raises \"body not read yet\", naming the body hook to use), streamed, too_large, or pending (a flow in progress whose message has not ended: a passive check is run again on the flow once it has): why a body is or is not available.",
    ),
    crate::flow::read::entry(
        "flow.response.body_complete",
        "flow.response.body_complete",
        "For a buffered body: false when it was truncated or interrupted. Nil otherwise. Such a body may end in the middle of a word, so a match that ends at its last byte may be the start of something else: skip it with if resp.body_complete == false and m.stop == #resp.body then return end (m from t.util.re.match).",
    ),
    crate::flow::read::entry(
        "flow.response.headers_done",
        "flow.response.headers_done",
        "When the response head was complete, RFC 3339; nil when it is not known. The same time as timing.headers_done, but a passive check may read it on a flow still in progress without being run again.",
    ),
    crate::flow::read::entry(
        "flow.response.timing",
        "flow.response.timing",
        "Table with RFC 3339 `start`, `headers_done`, `body_done` (a key is absent when it never happened).",
    ),
    crate::flow::read::entry(
        "flow.response:text",
        "flow.response:text()",
        "The body as UTF-8 text (or Latin-1 when the Content-Type says so). Returns nil and a reason when there is no body, it is not valid in its charset, or the charset is not supported.",
    ),
    crate::flow::read::entry(
        "flow.response:json",
        "flow.response:json()",
        "Parses the body as JSON. Returns the value, or nil and an error string. JSON null is mlua's null sentinel.",
    ),
    crate::flow::read::entry(
        "flow.response:form",
        "flow.response:form()",
        "Parses the body as urlencoded form data into an array of {name, value} tables, in order. Returns nil and a reason for multipart or other content types, or no body.",
    ),
    crate::flow::read::entry(
        "flow.response.headers:get",
        "flow.response.headers:get(name)",
        "The first value of the header `name` (ASCII case-insensitive; byte string), or nil.",
    ),
    crate::flow::read::entry(
        "flow.response.headers:get_all",
        "flow.response.headers:get_all(name)",
        "Every value of the header `name`, in order, as an array.",
    ),
    crate::flow::read::entry(
        "flow.response.headers:has",
        "flow.response.headers:has(name)",
        "True when a header `name` exists.",
    ),
    crate::flow::read::entry(
        "flow.response.headers:count",
        "flow.response.headers:count(name)",
        "How many headers are named `name`.",
    ),
    crate::flow::read::entry(
        "flow.response.headers:names",
        "flow.response.headers:names()",
        "The distinct header names (case-insensitive), first spelling, in first-seen order.",
    ),
    crate::flow::read::entry(
        "flow.response.headers:iter",
        "flow.response.headers:iter()",
        "Iterator over every header, in wire order, duplicates included: `for name, value in h:iter() do`. `pairs(h)` and `#h` work too.",
    ),
    // bn-1plx: flow edits, flow:tag, flow.note = text, flow:drop, flow:respond, flow:intercept.
    ApiEntry {
        name: "flow:tag",
        availability: Availability::HookOnly,
        signature: "flow:tag(name)",
        summary: "Adds a tag to the flow (1 to 64 bytes of letters, digits and _ - . : / @ + =; at most 32 per call).",
    },
    ApiEntry {
        name: "flow:drop",
        availability: Availability::HookOnly,
        signature: "flow:drop()",
        summary: "Drops the flow: a request gets the same local 502 as an intercept drop and nothing is sent; a response closes both connections.",
    },
    ApiEntry {
        name: "flow:respond",
        availability: Availability::HookOnly,
        signature: "flow:respond{status, reason, headers, body}",
        summary: "Answers from teapot: nothing is sent upstream (in a response hook, replaces the server's answer). status 200 to 599, default 200.",
    },
    ApiEntry {
        name: "flow:intercept",
        availability: Availability::HookOnly,
        signature: "flow:intercept()",
        summary: "Pauses the flow in the intercept queue.",
    },
    ApiEntry {
        name: "flow.request.headers:set",
        availability: Availability::HookOnly,
        signature: "flow.request.headers:set(name, value)",
        summary: "In a request hook: the first header `name` keeps its place and casing and takes `value`; the later ones go; appended when absent.",
    },
    ApiEntry {
        name: "flow.request.headers:add",
        availability: Availability::HookOnly,
        signature: "flow.request.headers:add(name, value)",
        summary: "In a request hook: appends a header; duplicates are kept.",
    },
    ApiEntry {
        name: "flow.request.headers:remove",
        availability: Availability::HookOnly,
        signature: "flow.request.headers:remove(name)",
        summary: "In a request hook: removes every header `name`; returns how many.",
    },
    ApiEntry {
        name: "flow.request:set_body",
        availability: Availability::HookOnly,
        signature: "flow.request:set_body(bytes)",
        summary: "In a request hook: replaces the body (sent as given; Content-Encoding removed, Content-Length corrected).",
    },
    ApiEntry {
        name: "flow.request:set_json",
        availability: Availability::HookOnly,
        signature: "flow.request:set_json(value)",
        summary: "In a request hook: the body becomes compact JSON of value (t.util.json.null is null); Content-Type added when absent.",
    },
    ApiEntry {
        name: "flow.request:set_form",
        availability: Availability::HookOnly,
        signature: "flow.request:set_form(pairs)",
        summary: "In a request hook: the body becomes a urlencoded form of { {name, value}, ... } in order, or {name = value} sorted by name.",
    },
    ApiEntry {
        name: "flow.response.headers:set",
        availability: Availability::HookOnly,
        signature: "flow.response.headers:set(name, value)",
        summary: "In a response hook: the first header `name` keeps its place and casing and takes `value`; the later ones go; appended when absent.",
    },
    ApiEntry {
        name: "flow.response.headers:add",
        availability: Availability::HookOnly,
        signature: "flow.response.headers:add(name, value)",
        summary: "In a response hook: appends a header; duplicates are kept.",
    },
    ApiEntry {
        name: "flow.response.headers:remove",
        availability: Availability::HookOnly,
        signature: "flow.response.headers:remove(name)",
        summary: "In a response hook: removes every header `name`; returns how many.",
    },
    ApiEntry {
        name: "flow.response:set_body",
        availability: Availability::HookOnly,
        signature: "flow.response:set_body(bytes)",
        summary: "In a response hook: replaces the body (sent as given; Content-Encoding removed, Content-Length corrected).",
    },
    ApiEntry {
        name: "flow.response:set_json",
        availability: Availability::HookOnly,
        signature: "flow.response:set_json(value)",
        summary: "In a response hook: the body becomes compact JSON of value (t.util.json.null is null); Content-Type added when absent.",
    },
    ApiEntry {
        name: "flow.response:set_form",
        availability: Availability::HookOnly,
        signature: "flow.response:set_form(pairs)",
        summary: "In a response hook: the body becomes a urlencoded form of { {name, value}, ... } in order, or {name = value} sorted by name.",
    },
    // bn-s57n: flow:stream.
    ApiEntry {
        name: "flow:stream",
        availability: Availability::HookOnly,
        signature: "flow:stream()",
        summary: "In a request_headers or response_headers hook: the message's body is streamed instead of buffered, so the request or response hooks do not run on it and the flow is tagged script-streamed:<script> (and body-stages-skipped when a body stage wanted it). Header edits still apply. Raises in a body hook; flow:intercept() raises in a headers hook.",
    },
    // bn-2430: t.on.
    crate::api::on::REFERENCE,
    // bn-2nel: the start, stop, websocket_message, flow_error and tls_connect hook arguments.
    ApiEntry {
        name: "hook:websocket_message",
        availability: Availability::Both,
        signature: "t.on(\"websocket_message\", [{filter = \"...\"},] function(flow) ... end)",
        summary: "Runs in the WebSocket relay for each whole text or binary message, before it is forwarded; `flow` is the upgrade flow and `flow.message` the message. It may set the payload (`flow.message.payload = ...`, sent only while the flow is in scope), drop it (`flow:drop()`), tag and note. Frame order is kept; edits and drops are tagged on the flow (script-ws-edited, script-ws-dropped); a message over the capture cap is not held and its hooks do not run (script-ws-skipped). A compressed message is seen inflated; one that cannot be read, or bytes that break the protocol, close the connection when a hook covers them (websocket-closed-unread). So does a server whose 101 is not a valid WebSocket handshake (websocket-closed-handshake). A hook that a reload adds gets every message that begins after it, on open connections too; scope is asked for each message, and the tags are those from when the connection opened.",
    },
    ApiEntry {
        name: "hook:flow_error",
        availability: Availability::Both,
        signature: "t.on(\"flow_error\", [{filter = \"...\"},] function(flow) ... end)",
        summary: "Runs when an exchange of the proxy ends in the error state; `flow` is read-only and `flow.error` says why. A notification: the engine does not wait for it.",
    },
    ApiEntry {
        name: "hook:tls_connect",
        availability: Availability::Both,
        signature: "t.on(\"tls_connect\", [{filter = \"...\"},] function(flow) ... end)",
        summary: "Runs after an intercepted CONNECT's client TLS handshake and the gate's name check, before the first request; `flow.request` is the CONNECT request (`method` \"CONNECT\", `host`, `port`), `flow.in_scope` the scope's answer for it. It may only tag (every flow of the connection gets the tags); it cannot change the connection or what is intercepted.",
    },
    ApiEntry {
        name: "hook:start",
        availability: Availability::Both,
        signature: "t.on(\"start\", function(info) ... end)",
        summary: "Runs once in each state when the script's revision becomes live (every load or reload runs the script's top level again: a new revision), with `info.role` \"hook\" or \"check\". It cannot wait; `t.store` and `t.log` act for the script. A failure is logged and counted; the script stays loaded.",
    },
    ApiEntry {
        name: "hook:stop",
        availability: Availability::Both,
        signature: "t.on(\"stop\", function(info) ... end)",
        summary: "Runs once in each state when the script's revision leaves: replaced or dropped by a reload, disabled, or at engine stop (all stop hooks get 1 s in all there). `info.role` as for start.",
    },
    crate::flow::read::entry(
        "flow.message",
        "flow.message",
        "In a websocket_message hook, the message: `direction` (client_to_server, server_to_client), `type` (text, binary), `seq`, `length`, `payload` and `text` (the bytes); nil in every other hook. Assignable there: `flow.message.payload = bytes` (or `.text`, the same) replaces the payload, 16 MiB at most, same opcode (a text message needs valid UTF-8); it is sent in the message's place only while the flow is in the confirmed scope (a content edit), else the original goes on, tagged script-ws-refused.",
    ),
    // bn-6keo: t.command.
    crate::api::command::REFERENCE,
    // bn-125r: t.cmd.
    ApiEntry {
        name: "t.cmd",
        availability: Availability::CheckOnly,
        signature: "local result = t.cmd(name, args)",
        summary: "Calls any teapot command by its dotted name (\"flows.replay\", a script command) with its arguments by field name ({flow = \"12\"}, as `teapot schema` lists them) and waits for it inside a command: returns the command's result (a streaming command's is {items, cut, result}, at most 1,000 items). It runs through the same registry, policy lock and audit as the CLI, as the client script:<name> with no terminal: level 2 needs yes = true in args, level 3 is always refused, the policy lock applies, a script command called this way runs one level deeper (at most 8). Never from a script: scripts.trust in every form, re-trust included, rules.approve and browser.approve (a person's approval), scripts.new (a script must not plant scripts), ca.install (the system's trust stores), scope.add (widens the scope a person set), lua.eval and scripts.run (code not loaded and trusted as a script), browser, clients.attach and proxy.start (a person's terminal or desktop), proxy.setup (a listener on a network address a person confirms), proxy.qr (the secret setup URL, for a person to scan); `-` for standard input is refused, give the text. A refusal or failure raises {code, reason, message, fix} (pcall catches it); in a hook it raises an error.",
    },
    // bn-33ca: t.http.send.
    ApiEntry {
        name: "t.http.send",
        availability: Availability::CheckOnly,
        signature: "local response, id, sent = t.http.send{method, url, headers, body, follow, timeout, session}",
        summary: "Sends a request through teapot's replay client (origin `script`; scope, pass, window, stop; one request unit per request and per redirect hop) and waits for it inside a command: returns the response object and the new flow's id. `session = \"<name>\"` sends as a session exactly as `teapot requests send --session` does (its cookies by cookie matching, its extra headers only to its origins on every hop; the flow's session is that session; an unknown or paused session raises session-unknown or session-paused); `session = \"anon\"` sends no Cookie, no Authorization and none of any session's headers. With a session the third value is {session = name, withheld = {header names the origin rule left off}}, else nil. A script cannot set a session's cookies or headers. A refusal or a send cut short raises {code, reason, message, fix}; in a hook it raises an error.",
    },
    // bn-3adi: t.http.send_all.
    ApiEntry {
        name: "t.http.send_all",
        availability: Availability::CheckOnly,
        signature: "local results = t.http.send_all(requests, {concurrency = n})",
        summary: "Sends a list of t.http.send request tables (at most 1,000) in one wait, at most `concurrency` in flight (default 10, 1 to 50), each exactly as t.http.send (scope, pass, window, stop, one unit each). Returns a list in request order: {response = <response>, id = <flow id or nil>} or {error = {code, reason, message, fix}}; a refused or failed send never fails the batch, and a stop or cancel returns what finished with the rest as errors. A bad request table raises naming its position; in a hook it raises an error.",
    },
    // bn-2ps4: t.flows.list, t.flows.get.
    ApiEntry {
        name: "t.flows.list",
        availability: Availability::CheckOnly,
        signature: "t.flows.list(filter, {limit = 1000, after = cursor})",
        summary: "flows matching a `teapot flows list` filter, newest first, as a list (#, map, filter, each) of flow objects without bodies; at most 10,000 (default 1,000); list.cut says more matched, list.next continues it",
    },
    ApiEntry {
        name: "t.flows.get",
        availability: Availability::CheckOnly,
        signature: "t.flows.get(id)",
        summary: "the flow with this number as a flow object with its bodies; raises no-such-flow when there is none",
    },
    // bn-1gbx: t.store, t.log, t.scope.
    crate::api::store::REFERENCE[0],
    crate::api::store::REFERENCE[1],
    crate::api::store::REFERENCE[2],
    crate::api::store::REFERENCE[3],
    crate::api::log::REFERENCE[0],
    crate::api::log::REFERENCE[1],
    crate::api::log::REFERENCE[2],
    crate::api::log::REFERENCE[3],
    crate::api::scope::REFERENCE[0],
    crate::api::scope::REFERENCE[1],
    // bn-4z0j: t.util.
    ApiEntry {
        name: "t.util.base64.encode",
        availability: Availability::Both,
        signature: "t.util.base64.encode(s)",
        summary: "encode the bytes of s as base64; raises past the 20 MB limit",
    },
    ApiEntry {
        name: "t.util.base64.decode",
        availability: Availability::Both,
        signature: "t.util.base64.decode(s)",
        summary: "decode base64 text to bytes; raises on malformed input or past the limits of teapot decode",
    },
    ApiEntry {
        name: "t.util.base64url.encode",
        availability: Availability::Both,
        signature: "t.util.base64url.encode(s)",
        summary: "encode the bytes of s as base64url; raises past the 20 MB limit",
    },
    ApiEntry {
        name: "t.util.base64url.decode",
        availability: Availability::Both,
        signature: "t.util.base64url.decode(s)",
        summary: "decode base64url text to bytes; raises on malformed input or past the limits of teapot decode",
    },
    ApiEntry {
        name: "t.util.hex.encode",
        availability: Availability::Both,
        signature: "t.util.hex.encode(s)",
        summary: "encode the bytes of s as hex; raises past the 20 MB limit",
    },
    ApiEntry {
        name: "t.util.hex.decode",
        availability: Availability::Both,
        signature: "t.util.hex.decode(s)",
        summary: "decode hex text to bytes; raises on malformed input or past the limits of teapot decode",
    },
    ApiEntry {
        name: "t.util.url.encode",
        availability: Availability::Both,
        signature: "t.util.url.encode(s)",
        summary: "encode the bytes of s as url; raises past the 20 MB limit",
    },
    ApiEntry {
        name: "t.util.url.decode",
        availability: Availability::Both,
        signature: "t.util.url.decode(s)",
        summary: "decode url text to bytes; raises on malformed input or past the limits of teapot decode",
    },
    ApiEntry {
        name: "t.util.html.encode",
        availability: Availability::Both,
        signature: "t.util.html.encode(s)",
        summary: "encode the bytes of s as html; raises past the 20 MB limit",
    },
    ApiEntry {
        name: "t.util.html.decode",
        availability: Availability::Both,
        signature: "t.util.html.decode(s)",
        summary: "decode html text to bytes; raises on malformed input or past the limits of teapot decode",
    },
    ApiEntry {
        name: "t.util.sha1",
        availability: Availability::Both,
        signature: "t.util.sha1(data, raw)",
        summary: "sha1 of data as lowercase hex, or raw bytes when raw is true",
    },
    ApiEntry {
        name: "t.util.sha256",
        availability: Availability::Both,
        signature: "t.util.sha256(data, raw)",
        summary: "sha256 of data as lowercase hex, or raw bytes when raw is true",
    },
    ApiEntry {
        name: "t.util.md5",
        availability: Availability::Both,
        signature: "t.util.md5(data, raw)",
        summary: "md5 of data as lowercase hex, or raw bytes when raw is true",
    },
    ApiEntry {
        name: "t.util.hmac",
        availability: Availability::Both,
        signature: "t.util.hmac(alg, key, data, raw)",
        summary: "HMAC of data; alg is \"sha1\", \"sha256\" or \"md5\"; hex, or raw bytes when raw is true",
    },
    ApiEntry {
        name: "t.util.jwt.find",
        availability: Availability::Both,
        signature: "t.util.jwt.find(text, limits)",
        summary: "list, cut, long: every JWT inside text the token reader accepts or refuses, wherever it stands (no eyJ prefix assumed), as written and behind percent, base64 and JSON escapes, composed (the one token search: at most 8 decoding steps and 4 MiB decoded); each {start, stop, text, encoded, token} with token as t.util.jwt.parse gives it, or {refused, said} with the reader's word (jwt-refused-duplicate-key, jwt-refused-too-deep) and sentence; the tokens as written come first, in text order, with start and stop their own bytes; a token found only behind an encoding has encoded = true and start and stop the exact bytes of the text that hold it (a percent or JSON escape whole, base64 by whole groups of four characters), each copy once; limits {max (16, at most 64), tries (64, at most 1024, every view counts), token (4096 bytes, at most 65536)}; cut when a bound left text unread (a decoding bound too), long when a token was too long to read",
    },
    ApiEntry {
        name: "t.util.jwt.parse",
        availability: Availability::Both,
        signature: "t.util.jwt.parse(token)",
        summary: "header, payload, alg, typ, exp and signature_len of a JWT; structure only, nothing is verified; raises for a header or claims with a key twice or nested past 32 levels, as token decode refuses them",
    },
    ApiEntry {
        name: "t.util.re.find",
        availability: Availability::Both,
        signature: "t.util.re.find(pattern, s, init)",
        summary: "start, stop (1-based, inclusive) of the first match, or nil; linear-time regex, size-limited. A dot or a class like [^<] matches a character, never a byte that is not UTF-8; begin the pattern with (?-u) to match bytes, as in a page of another charset",
    },
    ApiEntry {
        name: "t.util.re.match",
        availability: Availability::Both,
        signature: "t.util.re.match(pattern, s, init)",
        summary: "match table (m[0], groups, m.named, m.start, m.stop) or nil",
    },
    ApiEntry {
        name: "t.util.re.gmatch",
        availability: Availability::Both,
        signature: "t.util.re.gmatch(pattern, s)",
        summary: "iterator of match tables",
    },
    ApiEntry {
        name: "t.util.re.gsub",
        availability: Availability::Both,
        signature: "t.util.re.gsub(pattern, s, repl, max)",
        summary: "replace matches; repl is a $1-template string, a function or a table; returns string and count",
    },
    ApiEntry {
        name: "t.util.json.encode",
        availability: Availability::Both,
        signature: "t.util.json.encode(value)",
        summary: "compact JSON text of a Lua value; raises on cycles, functions and non-UTF-8 strings",
    },
    ApiEntry {
        name: "t.util.json.decode",
        availability: Availability::Both,
        signature: "t.util.json.decode(text)",
        summary: "Lua value of JSON text; null is t.util.json.null; raises on malformed input",
    },
    ApiEntry {
        name: "t.util.json.null",
        availability: Availability::Both,
        signature: "t.util.json.null",
        summary: "the value JSON null decodes to and encodes from",
    },
    // M4 (notes/m4-layout.md): each bone adds its rows directly under its own slot.
    // bn-1vwh: t.sessions (and the M3 "later" row of t.sessions above goes).
    crate::api::sessions::REFERENCE[0],
    crate::api::sessions::REFERENCE[1],
    crate::api::sessions::REFERENCE[2],
    // bn-1jao: t.challenge.signature.
    crate::api::challenge::REFERENCE,
    // M5 (notes/m5-layout.md): each bone adds its rows directly under its own
    // slot and removes its M3 "later" row above.
    // bn-kmq3: the one error shape and its reasons (`crate::error::REFERENCE`).
    crate::error::REFERENCE[0],
    crate::error::REFERENCE[1],
    crate::error::REFERENCE[2],
    crate::error::REFERENCE[3],
    crate::error::REFERENCE[4],
    crate::error::REFERENCE[5],
    crate::error::REFERENCE[6],
    crate::error::REFERENCE[7],
    crate::error::REFERENCE[8],
    crate::error::REFERENCE[9],
    crate::error::REFERENCE[10],
    crate::error::REFERENCE[11],
    crate::error::REFERENCE[12],
    crate::error::REFERENCE[13],
    crate::error::REFERENCE[14],
    crate::error::REFERENCE[15],
    crate::error::REFERENCE[16],
    // bn-2324: t.check.passive, t.check.active.
    crate::api::check::REFERENCE[0],
    crate::api::check::REFERENCE[1],
    // bn-2hj1: the active check's ctx (bn-bgg0 adds ctx:timing to its rows).
    crate::api::check_ctx::REFERENCE[0],
    crate::api::check_ctx::REFERENCE[1],
    crate::api::check_ctx::REFERENCE[2],
    crate::api::check_ctx::REFERENCE[3],
    crate::api::check_ctx::REFERENCE[4],
    crate::api::check_ctx::REFERENCE[5],
    crate::api::check_ctx::REFERENCE[6],
    crate::api::check_ctx::REFERENCE[7],
    crate::api::check_ctx::REFERENCE[8],
    // bn-3bhm: ctx:marker and ctx:readback.
    crate::api::check_ctx::REFERENCE[9],
    crate::api::check_ctx::REFERENCE[10],
    // bn-283t: ctx:oob.
    crate::api::check_ctx::REFERENCE[11],
    // bn-3jf5: t.lead, t.findings.list, t.findings.get.
    crate::api::lead::REFERENCE[0],
    crate::api::findings::REFERENCE[0],
    crate::api::findings::REFERENCE[1],
    // bn-hpz2: t.html.parse and the document's methods.
    crate::api::html::REFERENCE[0],
    crate::api::html::REFERENCE[1],
    crate::api::html::REFERENCE[2],
    crate::api::html::REFERENCE[3],
    crate::api::html::REFERENCE[4],
    crate::api::html::REFERENCE[5],
    crate::api::html::REFERENCE[6],
    crate::api::html::REFERENCE[7],
    crate::api::html::REFERENCE[8],
    crate::api::html::REFERENCE[9],
    crate::api::html::REFERENCE[10],
    crate::api::html::REFERENCE[11],
    crate::api::html::REFERENCE[12],
    crate::api::html::REFERENCE[13],
    crate::api::html::REFERENCE[14],
];

/// The entry named `name`.
#[must_use]
pub fn entry(name: &str) -> Option<&'static ApiEntry> {
    REFERENCE.iter().find(|e| e.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_the_not_yet_apis_are_listed() {
        let mut names: Vec<&str> = REFERENCE.iter().map(|e| e.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), REFERENCE.len());
        for name in super::super::NOT_YET {
            let entry = entry(&format!("t.{name}")).expect("listed");
            assert!(matches!(entry.availability, Availability::Later(_)));
        }
    }

    #[test]
    fn the_aggregate_holds_every_member_of_every_modules_reference() {
        let names: Vec<&str> = REFERENCE.iter().map(|e| e.name).collect();
        let modules: [(&str, &[ApiEntry]); 9] = [
            ("html", &crate::api::html::REFERENCE),
            ("store", &crate::api::store::REFERENCE),
            ("log", &crate::api::log::REFERENCE),
            ("scope", &crate::api::scope::REFERENCE),
            ("findings", &crate::api::findings::REFERENCE),
            ("check", &crate::api::check::REFERENCE),
            ("check_ctx", &crate::api::check_ctx::REFERENCE),
            ("lead", &crate::api::lead::REFERENCE),
            ("sessions", crate::api::sessions::REFERENCE),
        ];
        for (module, entries) in modules {
            for entry in entries {
                assert!(names.contains(&entry.name), "{module}: {}", entry.name);
            }
        }
    }

    /// Every name installed on `t`, walked from the real tables of each state.
    fn installed(role: crate::api::Role) -> Vec<String> {
        fn walk(path: &str, table: &mlua::Table, out: &mut Vec<String>) {
            for pair in table.pairs::<mlua::Value, mlua::Value>() {
                let (key, value) = pair.expect("a pair");
                let mlua::Value::String(key) = key else {
                    continue;
                };
                let name = format!("{path}.{}", key.to_str().expect("a UTF-8 key"));
                match value {
                    mlua::Value::Table(inner) => {
                        out.push(name.clone());
                        walk(&name, &inner, out);
                    }
                    _ => out.push(name),
                }
            }
        }
        let lua = mlua::Lua::new();
        let t = crate::api::module(&lua, role).expect("module");
        let mut out = Vec::new();
        walk("t", &t, &mut out);
        out
    }

    /// The reverse of "a documented field exists" (bn-1px3, bn-61zf): a field
    /// that is installed has a row, so that `teapot guide lua-api` and
    /// `scripts check` cannot miss it.
    #[test]
    fn every_installed_field_of_t_has_a_row() {
        use crate::api::Role;
        let mut missing = Vec::new();
        for role in [Role::Hook, Role::Check, Role::Lint] {
            for name in installed(role) {
                let prefix = format!("{name}.");
                let documented = REFERENCE
                    .iter()
                    .any(|e| e.name == name || e.name.starts_with(&prefix));
                if !documented {
                    missing.push(format!("{name} ({})", role.as_str()));
                }
            }
        }
        assert!(
            missing.is_empty(),
            "installed but not in REFERENCE: {missing:?}"
        );
    }

    /// The same for the members of flow objects: every getter, setter and
    /// method the `UserData` impls register has a row whose last word is its
    /// name (a name is one word on a flow, message or header list, so the
    /// check is by the last word; the forward check, row to field, is in
    /// `flow/read.rs` and `flow/edit.rs`).
    #[test]
    fn every_member_of_a_flow_object_has_a_row() {
        let sources = [
            include_str!("../flow/read.rs"),
            include_str!("../flow/edit.rs"),
            include_str!("../flow/message.rs"),
        ];
        let call = regex::Regex::new(
            r#"add_(?:field_method_get|field_method_set|method)\(\s*"([a-z_]+)""#,
        )
        .expect("a regex");
        let mut names: std::collections::BTreeSet<String> =
            ["payload", "text"].map(str::to_owned).into();
        for source in sources {
            // Test modules register throwaway members; only the code above counts.
            let code = source.split("#[cfg(test)]").next().unwrap_or(source);
            for found in call.captures_iter(code) {
                names.insert(found[1].to_owned());
            }
        }
        assert!(names.len() > 40, "the scan found only {}", names.len());
        let mut documented: std::collections::BTreeSet<&str> = REFERENCE
            .iter()
            .filter(|e| e.name == "flow" || e.name.starts_with("flow"))
            .filter_map(|e| e.name.rsplit(['.', ':']).next())
            .collect();
        // The members of `flow.message` are described inside its one row (the
        // object exists only in a websocket_message hook, so a row of its own
        // per member could not be checked the way the others are).
        let message = entry("flow.message").expect("a row").summary;
        for member in ["direction", "type", "seq", "length", "payload", "text"] {
            assert!(message.contains(member), "flow.message row lacks {member}");
            documented.insert(member);
        }
        let missing: Vec<&String> = names
            .iter()
            .filter(|n| !documented.contains(n.as_str()))
            .collect();
        assert!(
            missing.is_empty(),
            "registered but not in REFERENCE: {missing:?}"
        );
    }
}
