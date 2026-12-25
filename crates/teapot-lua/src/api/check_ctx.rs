//! The active check's `ctx` (plan 8.2, 9.2; m5-plan-fixes fix 14).
//!
//! A scan calls an active check's `run(ctx)` once per selected endpoint and
//! insertion point, as a [`crate::ops::JobKind::Active`] job of the check
//! state ([`ActiveCall`]). `ctx` is:
//!
//! | Member | What |
//! |---|---|
//! | `ctx.check` | the check's id |
//! | `ctx.macro` | true when the endpoint is a macro step (`scan start --macro`): every send is built from a fresh run of the macro, and an edit is written only at the field the engine proves is the run's point (bn-1899) |
//! | `ctx.point` | the point under test: `id`, `location`, `name`, `class`, `value` (the original, decoded), `present`, `file`, `encoding` (a nested point's chain), `probe` (the probe stage's result, or nil); `nil` for a run with no point |
//! | `ctx.point:with(payload, {jwt = false, document = false, append = false})` | the point with `payload` written in: an edit for `ctx:send` (nothing is sent yet); `document = true` replaces an XML point's whole document; `append = true` writes `payload` after the point's value, which goes exactly as captured (bn-10kc) |
//! | `ctx.flow` | the endpoint's base flow, read only (as `t.flows.get` gives it: its request as a replay starts from it, bn-gg6g) |
//! | `ctx:send(edit)` | sends the edit through the scan job: a response object (below) |
//! | `ctx:baseline()` | the point's baseline: the scan's, or the unmodified request sent `baselines` times |
//! | `ctx:differs(a, b)` | is response `b` different from `a` (a baseline or a response)? Baseline-aware ([`teapot_core::baseline`]), runs here, sends nothing |
//! | `ctx:report{title?, severity?, confidence, evidence = {...}, detail}` | a finding, through the engine's findings recorder |
//! | `ctx:timing{control = p0, delays = {{p1, s1}, {p2, s2}}}` | confirms a suspected delay alone on the host's exclusive timing lane (below) |
//! | `ctx:marker()` | bn-3bhm: a new marker, unique to this run and call (`tps` and lower-case letters only) |
//! | `ctx:readback{r1, r2, ...}` | bn-3bhm: a second-order check reads back the pages that may show what its submissions `r1, r2, ...` stored (below) |
//! | `ctx:oob()` | bn-283t: a blind check's out-of-band label and the callback names that carry it (below) |
//!
//! # `ctx:send` (yields [`CheckOp::Send`])
//!
//! The engine (`teapot_engine::lua::ops::check`) writes the payload at the
//! run's point with `teapot_core::points::write` (always from the original
//! request, so no send moves another point), admits it in the scan job
//! (`JobRef::admit`: budget, lane, stop, window), and sends it through the
//! session sender (`ctx.sessions`) with origin `scan` and the job's id; no
//! other sender, gate check or limiter. The answer is a **response
//! object** ([`CheckResponse`]):
//!
//! | Field | What |
//! |---|---|
//! | `class` | `answered`, `blocked` (a challenge or `egress-blocked`: not an answer), `unknown` (written, no whole answer; never sent again) or `refused` (not sent) |
//! | `status`, `headers` (lower-case name to value), `r:header(name)`, `r:header_all(name)` | the response head: the first field of a name, or with `header_all` every one, in order (at most [`MAX_HEADERS`] fields, values cut at [`MAX_HEADER_VALUE`] bytes) |
//! | `body`, `length`, `truncated` | the decoded body text, at most [`MAX_BODY`] bytes; the bytes the peer sent; true when cut |
//! | `time_ms` | time to the answer, on the engine's clock |
//! | `blocked`, `challenge` | true for `blocked`; the vendor and signature (`cloudflare/cloudflare-mitigated`) or `egress-blocked` |
//! | `flow` | the stored flow's id (evidence for `ctx:report`) |
//! | `refused`, `message` | for `refused`: the reason word and why (no value) |
//!
//! A refusal that ends nothing comes back as data and costs no unit:
//! `out-of-scope` and the gate's other words, `host-blocked`, a write the
//! point cannot take (`unwritable-bytes`, `read-only`, ... from
//! `teapot_core::points::write::SkipReason`), and `payload-ceiling` (the
//! run already sent the `payloads` its registration declares for this
//! profile). A **job that ended** raises instead: `{reason = "budget"}`
//! (its request or time budget), `"stopped"`, `"pass-stop"`,
//! `"refused-limit"`: nothing more can be sent, so the check's run ends
//! unless it catches it; a second send after that ends the run at once.
//!
//! A `blocked` response never reaches `ctx:differs` as content: comparing
//! it gives `false` and class `blocked`, so a challenge is never a finding.
//!
//! # `ctx:baseline()` (yields [`CheckOp::Baseline`])
//!
//! A baseline object: `samples`, `statuses`, `blocked`, `notes`,
//! `median_ms`, `flows`. The scan's baseline for the endpoint when it gave
//! one; else the unmodified request sent the registration's `baselines`
//! times (each admitted and counted like a send); with neither it raises
//! `no-baseline`.
//!
//! # `ctx:differs(a, b)`
//!
//! `different, verdict`: `different` is true only when `b` is Different
//! from `a` outside what varies on its own; `verdict` is `{class =
//! "same"|"different"|"blocked"|"not-sent", similarity, changes = {region,
//! ...}, more, notes}` (region names, never values). Bounded by the
//! baseline module's linear work on at most [`MAX_BODY`] bytes a side.
//!
//! # `ctx:report{...}` (yields [`CheckOp::Report`])
//!
//! `confidence` (`tentative`, `firm`, `certain`) is required; `title` and
//! `severity` replace the registration's for this finding; `point` is a
//! name (printable ASCII, at most [`MAX_POINT_NAME`] bytes) that makes this
//! finding's point id `<point id>#<name>`, so that one run can report several
//! things at one endpoint and point (the names of found files) as separate
//! findings, each with its own retest; `detail` is a
//! string or a table (at most [`MAX_DETAIL`] bytes of JSON); `evidence` is a
//! list of response objects (role `evidence`), baseline objects (their
//! samples, role `baseline`) or `{response, role = "control"}` tables, at
//! most [`MAX_EVIDENCE`]: only flows this run sent are kept. The engine's
//! recorder fingerprints (check id, endpoint shape, point id), redacts and
//! stores it; the result is `{finding = id, new = bool}`. A recorder
//! refusal raises with its word (`invalid`, `job-not-recorded`,
//! `writer-gone`, `writer-busy`, `store`); more than
//! [`MAX_REPORTS`] in one run raises `report-limit`.
//!
//! # `ctx:timing{...}` (yields [`CheckOp::Timing`]; bn-bgg0)
//!
//! `ctx:timing{ control = p0, delays = { {p1, s1}, {p2, s2} } }`: `p0` is a
//! payload that asks for no delay, `p1` and `p2` ask the target for `s1`
//! and `s2` seconds (two different numbers above 0 and at most
//! [`MAX_TIMING_DELAY`]); each payload is a string or a
//! `ctx.point:with(...)` edit. The registration must say `timing = true`.
//! The engine (`teapot_engine::scan::timing`) takes the host's exclusive
//! timing lane, measures the host's latency with the control, sends the
//! control and the two delays in a seeded random order, repeats that
//! round, and confirms only when every delay exceeds the controls' median
//! by its asked delay minus a tolerance scaled to the host's own spread
//! (at least a quarter of the shorter delay) and the two order correctly. It returns a table:
//!
//! | Field | What |
//! |---|---|
//! | `confirmed` | true only for verdict `confirmed` |
//! | `verdict` | `confirmed`, `not-confirmed`, `inconclusive`, `refused`, or `not-suspected` (a fast screen) |
//! | `reason` | why not confirmed (a word), or nil |
//! | `message` | the verdict in words, with the numbers |
//! | `confidence` | `firm`, or `tentative` when relayed traffic shared the host; nil unless confirmed |
//! | `detail` | the numbers the verdict used (latency median and spread, tolerance, every round): a plain table for `ctx:report`'s `detail` |
//! | `evidence` | the measured responses, controls as `{r, role = "control"}`: for `ctx:report`'s `evidence` |
//!
//! bn-36jp: with `screen = true`, the engine first sends the first delay
//! once on the held lane. An answer in less than half that delay is not a
//! suspect: the lane is let go at once and the verdict is `not-suspected`
//! (nothing measured, no timing allowance spent). A slower answer goes
//! straight on into the measurement, the lane still held. The screen is a
//! payload send (it counts against the check's `payloads`, the planner's
//! payload stage), so a check can screen every point without sending a
//! delay outside the lane: no request that asks for a delay overlaps
//! another to the host.
//!
//! Every probe is admitted in the scan job and sent through the session
//! sender as `ctx:send` is, never retried, and counted against the run's
//! timing allowance ([`TIMING_PROBES`], the planner's timing stage): a
//! measurement that does not fit is refused `payload-ceiling` before
//! anything is sent. Refusals are data (`verdict = "refused"`); a job that
//! ended raises as `ctx:send` does.
//!
//! # `ctx:marker()` (bn-3bhm)
//!
//! A string no page holds by chance: `tps`, ten random lower-case letters
//! drawn by the engine for this run ([`ActiveCall::nonce`]), and a count of
//! the run's calls written in letters (`a`, `b`, ...). So each marker names
//! one (endpoint, point, check, attempt), and a page that shows it shows
//! that one submission. Only letters: a marker next to a number never runs
//! into it. Sends nothing.
//!
//! # `ctx:readback{r1, r2, ...}` (yields [`CheckOp::Readback`]; bn-3bhm)
//!
//! Only for a check that declares `stored = true`, and once per run. The
//! list holds the response objects of the run's submissions (at most
//! [`MAX_READBACK_FROM`]). The engine (`teapot_engine::lua::ops::check`)
//! chooses the pages: first the target of each submission's redirect
//! (same origin only), then the GET pages of the endpoint's origin that
//! history knows, at most `teapot_core::scan::READBACK_PER_RUN` a run and
//! `teapot_core::scan::READBACK_PER_SCAN` a scan, never one whose target
//! carries the run's marker (decoded until it stops changing, failing
//! closed). Each is a fresh GET with no payload in the submissions' scope:
//! every header of the endpoint request but the body and framing ones,
//! `If-*` and `Range` (`READBACK_DROP`), and of the page's only `Accept`
//! and `Accept-Language`; sent like `ctx:send` (the scan's budget, scope,
//! pass and session). A read-back that, after the session is applied,
//! would carry a URL or method override (`X-Original-URL`,
//! `X-HTTP-Method-Override`, `X-Forwarded-Prefix` and the like,
//! `READBACK_REFUSE`) is not sent: such a header can route the GET to
//! another page or have it handled as a POST, and can also carry the
//! submission's scope, so it can be neither kept nor stripped. The page is
//! unread (`readback-override-header` in `unread_reasons`) and the run
//! unevaluated. Only a whole `200` answer is read and listed. It returns a
//! table:
//!
//! | Field | What |
//! |---|---|
//! | `pages` | `{ {path = "/board", response = r}, ... }` in the order read: `path` is the page's path without its query, `response` a response object |
//! | `read` | pages read with a whole answer |
//! | `unread` | pages known and not read (a cap, a refusal, a challenge, no whole answer): the run is then unevaluated, never a clean negative; so is a run that read no page whole, even with none to read |
//! | `cap` | the most pages one run reads |
//! | `refused`, `message` | why nothing was read: `readback-not-declared`, `readback-once`, `macro-target` |
//! | `unread_reasons` | why pages are unread, `reason: words` each once: `readback-override-header` names a URL or method override the request would have carried; `readback-needs-csrf-refresh`, `readback-logged-out` and `readback-challenged` name the helper (CSRF fetch, login, solve) a read-back never runs (a run with one is unevaluated) |
//!
//! A job that ended raises as `ctx:send` does.
//!
//! # `ctx:oob()` (yields [`CheckOp::Oob`]; bn-283t)
//!
//! Only for a check that declares `oob = true`. The engine
//! (`teapot_engine::lua::ops::check`) mints one label for the run on the
//! project's `[oob]` server, through the engine binding (`teapot oob mint`'s
//! path: the pinned client, the pass gate before every dial), and records it
//! with the scan's job, the check, the endpoint's flow and the point, the
//! address the server saw the request come from (teapot's own egress) and
//! the two clocks of the mint. A second call in the run gives the same
//! label: one label per point, check and job. It returns a table:
//!
//! | Field | What |
//! |---|---|
//! | `label` | the label: 26 lower-case base32 characters |
//! | `http` | `http://<server>/<label>/`: a URL a target fetches |
//! | `host` | `http://<label>.<domain>/` when the server has a domain, else nil |
//! | `https` | the same over HTTPS when the server serves it, else nil |
//! | `dns` | `<label>.<domain>` when the server answers DNS, else nil |
//! | `refused`, `message` | why there is no label: `oob-not-declared`, `oob-not-configured` (no `[oob]`), or the binding's word (`oob-unreachable`, `oob-pin-mismatch`, `oob-credential-refused`, a pass refusal, `oob-no-egress` for a server that does not say where the call came from); nothing is sent and the run is recorded unevaluated |
//!
//! After the first refusal in a scan, every later call refuses at once
//! with the same word, so an unreachable server is asked once.
//!
//! A `ctx:send` whose payload holds the label (in any case) is recorded as
//! a send that carried it, with its flow and when it started. The check
//! itself reports nothing: the scan matches interactions to the label at
//! its end, and a later `teapot oob poll` matches the late ones.
//!
//! bn-76hd: the engine also mints the point's control label and writes its
//! callback names into every send that carries the label, in the same part
//! of the request as the point (a query parameter, form field, JSON key,
//! XML comment, multipart part, cookie or header no application acts on)
//! and in the query; before the run's first such send it also sends the
//! endpoint's request as captured with the control written the same way
//! (`teapot_engine::oob_blind`, "Sends"). The check does nothing for it;
//! that request counts against no `payloads` ceiling. If the control cannot
//! be written or sent, the payload is refused (`oob-control-unsent`).
//!
//! # Credentials
//!
//! Nothing here logs or formats a value: `Debug` of [`PointEdit`],
//! [`CheckResponse`] and [`ActiveCall`] shows sizes and ids only. A check
//! passes names, not values, in a report's detail (the recorder redacts by
//! format only).
//!
//! Owner: bn-2hj1, then bn-bgg0 (`ctx:timing`, sequential edit). M5,
//! notes/m5-layout.md.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use mlua::serde::SerializeOptions;
use mlua::{
    AnyUserData, Function, Lua, LuaSerdeExt, MetaMethod, MultiValue, Table, UserData,
    UserDataFields, UserDataMethods, Value,
};
use teapot_core::baseline::{Baseline, Class, Sample};
use teapot_core::findings::{Confidence, EvidenceRole, Severity};
use teapot_core::flow::{FlowId, Headers};
use teapot_core::points::Point;

use crate::api::reference::{ApiEntry, Availability};
use crate::check::yielding;
use crate::error::raised;
use crate::handoff::FlowSnapshot;
use crate::ops::{OpError, OpRequest, OpValue};

/// Most decoded body bytes a response object holds (and `ctx:differs`
/// compares); the rest is cut and `truncated` is true.
pub const MAX_BODY: usize = 1024 * 1024;

/// Most header fields a response object holds.
pub const MAX_HEADERS: usize = 100;

/// Most bytes of one header value a response object holds.
pub const MAX_HEADER_VALUE: usize = 8 * 1024;

/// Most evidence entries one `ctx:report` takes.
pub const MAX_EVIDENCE: usize = 64;

/// Most bytes of a report's `detail`, as JSON.
pub const MAX_DETAIL: usize = 64 * 1024;

/// Most `ctx:report` calls one run makes.
pub const MAX_REPORTS: u32 = 16;

/// Most changed regions `ctx:differs` lists.
const MAX_CHANGES_LISTED: usize = 64;

/// The keys of `ctx:report{...}`.
pub const REPORT_KEYS: &[&str] = &[
    "title",
    "severity",
    "confidence",
    "detail",
    "evidence",
    "point",
];

/// bn-bgg0: the longest delay `ctx:timing` may ask a target for (the
/// testbed's sleepers cut at the same 10 s).
pub const MAX_TIMING_DELAY: Duration = Duration::from_secs(10);

/// bn-bgg0: the most requests one run's `ctx:timing` calls send together.
///
/// One measurement: three latency controls, two rounds of a control and
/// two delays, and one repeated round. The planner counts it for a check
/// that declares `timing = true` (`CheckReg::spec`).
pub const TIMING_PROBES: u32 = 12;

/// bn-bgg0: the keys of `ctx:timing{...}`.
pub const TIMING_KEYS: &[&str] = &["control", "delays", "screen"];

/// bn-3bhm: the most submissions one `ctx:readback` names.
pub const MAX_READBACK_FROM: usize = 16;

/// bn-3bhm: the random letters of a run's markers ([`ActiveCall::nonce`]).
pub const NONCE_LETTERS: usize = 10;

/// bn-3bhm: the most markers one run makes (`ctx:marker`).
pub const MAX_MARKERS: u32 = 64;

/// The named registry slot of the shared methods table.
const METHODS: &str = "teapot.check_ctx.methods";

/// The reference rows of the active ctx (`api/reference.rs`, slot bn-2hj1).
pub const REFERENCE: [ApiEntry; 12] = [
    ApiEntry {
        name: "ctx.point",
        availability: Availability::CheckOnly,
        signature: "ctx.point.id, .location, .name, .class, .value, .present, .file, .encoding, .probe",
        summary: "The insertion point an active check's run(ctx) tests (a scan calls run once per endpoint and point): its stable id (p1:query:id), location, name, class (query, body, path, cookie, header, ambient), the original value (decoded), present (false for a configured header the request lacks), file (a multipart file name), encoding (a nested point's chain, outermost first) and probe (what the scan's probe stage saw, or nil). nil for a run with no point.",
    },
    ApiEntry {
        name: "ctx.point:with",
        availability: Availability::CheckOnly,
        signature: "local edit = ctx.point:with(payload, {jwt = false, document = false, append = false})",
        summary: "The point with payload (a string of bytes, at most 4 MiB) written in, for ctx:send: nothing is sent yet. The bytes go in as given with only the escaping the location needs; jwt = true writes inside a JWT payload (read-only otherwise); document = true replaces the whole request body and is accepted only at an XML point; append = true writes payload after the point's value, and the value goes exactly as captured (a query's %2B, a path segment's %2F stay so), where joining value .. payload would write the decoded value back and can change it. An empty payload with append = true is the request as captured. On a macro scan (ctx.macro is true) every send is built from a fresh run of the macro: an edit is written only where the engine proves the fresh request's point is this one (same endpoint, raw name, occurrence and position), else it is refused (endpoint-changed, point-missing, point-changed), and an append edit is refused when the macro bound a value there other than ctx.point.value (value-changed).",
    },
    ApiEntry {
        name: "ctx.flow",
        availability: Availability::CheckOnly,
        signature: "ctx.flow",
        summary: "The endpoint's base flow, read only (the object t.flows.get gives): its request is the one every ctx:send starts from, so a flow sent under a clearance shows no Cookie, User-Agent or Sec-CH-UA*.",
    },
    ApiEntry {
        name: "ctx.check",
        availability: Availability::CheckOnly,
        signature: "ctx.check",
        summary: "The id of the check being run.",
    },
    ApiEntry {
        name: "ctx:send",
        availability: Availability::CheckOnly,
        signature: "local r = ctx:send(ctx.point:with(payload))",
        summary: "Send the edit through the scan job (its request budget, the per-host lane, the stop and the window, then the session sender, the gate and the allocator; origin scan, the job's id on the flow). Returns a response object: r.class (answered, blocked, unknown, refused), r.status, r.headers (lower-case name to value), r:header(name) (the first field of that name), r:header_all(name) (every one, as an array), r.body (decoded text, at most 1 MiB), r.length, r.truncated, r.time_ms, r.blocked and r.challenge (a challenge or egress-blocked: never an answer to compare), r.flow, r.refused and r.message. A refusal that ends nothing is data and costs no unit: out-of-scope and the gate's words, host-blocked, a write the point cannot take (unwritable-bytes, read-only, ...), payload-ceiling (past the registration's payloads). A job that ended raises {reason = budget, stopped, pass-stop or refused-limit}.",
    },
    ApiEntry {
        name: "ctx:baseline",
        availability: Availability::CheckOnly,
        signature: "local base = ctx:baseline()",
        summary: "The point's baseline: the scan's, or the unmodified request sent the registration's baselines times (each admitted and counted like a send); raises no-baseline with neither. Fields: samples, statuses, blocked, notes, median_ms, flows. Use it as the first argument of ctx:differs and as evidence (role baseline).",
    },
    ApiEntry {
        name: "ctx:differs",
        availability: Availability::CheckOnly,
        signature: "local different, verdict = ctx:differs(base_or_response, response)",
        summary: "Baseline-aware comparison in the check state (sends nothing): different is true only when the response changed outside what varies on its own; verdict = {class = same, different, blocked or not-sent, similarity, changes = {region names}, more, notes}. A blocked response or baseline (a challenge) is never different.",
    },
    ApiEntry {
        name: "ctx:report",
        availability: Availability::CheckOnly,
        signature: "ctx:report{ confidence = \"firm\", title = \"...\", severity = \"high\", evidence = {base, r}, detail = {payload = \"...\"} }",
        summary: "Record a finding for this check, endpoint and point (one finding per check, endpoint shape and point id; a later report merges). confidence (tentative, firm, certain) is required; title and severity replace the registration's; point is a name that is added to the point id, for a run that reports several things at one point (printable ASCII, at most 128 bytes); detail is a string or table (at most 64 KiB as JSON; pass names, not credential values); evidence lists response objects (role evidence), baseline objects (role baseline) or {response, role = \"control\"} tables, at most 64, flows of this run only. Returns {finding = id, new = bool}; a recorder refusal raises its word; more than 16 reports in one run raises report-limit.",
    },
    ApiEntry {
        name: "ctx:timing",
        availability: Availability::CheckOnly,
        signature: "local t = ctx:timing{ control = \"1\", delays = { {\"1 AND SLEEP(3)\", 3}, {\"1 AND SLEEP(6)\", 6} }, screen = true }",
        summary: "Confirm a suspected delay alone (the check declares timing = true). Payloads are strings or ctx.point:with edits; the two delays are different numbers of seconds above 0 and at most 10. The engine takes the host's exclusive timing lane (every job's other requests to the host wait), measures the host's latency with the control, sends the control and both delays in a random order, repeats the round, and confirms only when each delay exceeds the controls' median by its delay minus a tolerance scaled to the host's spread (at least a quarter of the shorter delay) and the two order correctly; a round that shared the host with relayed traffic is repeated once. Probes are never retried and count against the run's timing allowance (12 requests, the scan estimate's timing stage). screen = true sends the first delay once first, on the held lane, as a payload send (counted against payloads): an answer in less than half its delay lets the lane go at once with verdict not-suspected, a slower one goes on into the measurement with the lane still held; a check sends no delay outside the lane this way. Returns {confirmed, verdict (confirmed, not-confirmed, inconclusive, refused, not-suspected), reason, message, confidence (firm, or tentative when relayed traffic was seen), detail (the numbers: latency median and spread, tolerance, rounds), evidence (for ctx:report)}. Refusals are data (verdict refused: no-point, timing-not-declared, payload-ceiling, out-of-scope and the gate's words, host-blocked, a write the point cannot take); a job that ended raises as ctx:send does.",
    },
    ApiEntry {
        name: "ctx:marker",
        availability: Availability::CheckOnly,
        signature: "local m = ctx:marker()",
        summary: "A new marker for one submission: tps, ten random lower-case letters drawn for this run, and the call's count in letters. Unique to the endpoint, point, check and attempt, so a page that shows it shows that one submission; letters only, so it never runs into a number beside it. At most 64 a run; sends nothing.",
    },
    ApiEntry {
        name: "ctx:readback",
        availability: Availability::CheckOnly,
        signature: "local rb = ctx:readback{ r1, r2 }",
        summary: "A second-order check (stored = true) reads back, once per run, the pages that may show what its submissions r1, r2, ... stored (at most 16 named). The pages are the target of each submission's redirect on the same origin, then the GET pages of the origin that history knows, newest first, at most 8 a run and 256 a scan, never one whose target carries the run's marker (decoded until it stops changing, failing closed); each is a fresh GET with every header of the endpoint request (the submissions' scope) but the body, framing, If-* and Range ones, sent like ctx:send (the scan's budget, scope, pass and session), and only a whole 200 answer is read and listed. A read-back that would carry a URL or method override (X-Original-URL, X-HTTP-Method-Override, X-Forwarded-Prefix and the like, after the session is applied) is not sent: the header can route the GET elsewhere or make it a POST, and can carry the submission's scope, so it is neither kept nor stripped; the page is unread and the run unevaluated. Returns {pages = { {path, response}, ... }, read, unread, cap, refused, message, unread_reasons}: path is the page's path without its query; unread counts pages known and not read (a cap, a refusal, a challenge; unread_reasons says why the sender refused one or why its answer is no page: readback-override-header naming the header, readback-needs-csrf-refresh, readback-logged-out, readback-challenged; a read-back causes no other request, no CSRF fetch, login, retry or solve), and the scan records the run as unevaluated when it is not 0, or when no page was read whole. Refused (nothing read): readback-not-declared, readback-once, macro-target. A job that ended raises as ctx:send does.",
    },
    ApiEntry {
        name: "ctx:oob",
        availability: Availability::CheckOnly,
        signature: "local cb = ctx:oob()",
        summary: "A blind check (oob = true) asks for its run's out-of-band label: the engine mints one on the project's [oob] server through the engine binding (the pinned client, the pass asked before every dial) and records it with the scan's job, the check, the endpoint's flow and the point, the address the server saw the call come from (teapot's own egress) and both clocks; a second call gives the same label. Returns {label, http (a URL to fetch), host (http://<label>.<domain>/ or nil), https (or nil), dns (<label>.<domain> or nil)}, or {refused, message}: oob-not-declared, oob-not-configured, or the binding's word (oob-unreachable, oob-pin-mismatch, oob-credential-refused, a pass refusal, oob-no-egress); after one refusal in a scan the later calls refuse at once with the same word. Sends nothing to the target itself; the engine writes a second (control) label into every ctx:send that carries the label, in the same part of the request as the point and in the query, where no application acts on it, sends the endpoint's request as captured with the control before the first such send, and refuses the payload (oob-control-unsent) if it cannot. A ctx:send whose payload holds the label is recorded as a send that carried it; the check reports nothing itself: an interaction from another address than teapot's own, after the first such send and within the scan's --oob-window, becomes a finding at the first collection (the scan's end or a later teapot oob poll) after the window has closed with the control uncalled; until then it is pending.",
    },
];

// ---- The call ---------------------------------------------------------------------

/// One active call (bn-2hj1): check `check` of script `script` runs as
/// `run(ctx)` for one endpoint (its base flow) and one point.
#[derive(Clone, PartialEq, Eq)]
pub struct ActiveCall {
    /// The script that registered the check.
    pub script: String,
    /// The check's id.
    pub check: String,
    /// The endpoint's base flow, with its bodies.
    pub flow: Arc<FlowSnapshot>,
    /// The point under test; `None` for a run with no point.
    pub point: Option<Point>,
    /// What the probe stage saw at the point (bn-2x8g), as JSON.
    pub probe: Option<serde_json::Value>,
    /// bn-10kc: the endpoint is a macro step (`scan start --macro`): every
    /// send is built from a fresh run of the macro, and the engine writes an
    /// edit only at the field it proves is the run's point (bn-1899). Lua
    /// reads it as `ctx.macro`.
    pub macro_target: bool,
    /// bn-3bhm: the run's random letters for `ctx:marker` (lower-case
    /// ASCII, [`NONCE_LETTERS`] of them); empty when the engine had no
    /// random source, and `ctx:marker` then raises.
    pub nonce: String,
}

impl fmt::Debug for ActiveCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ActiveCall")
            .field("script", &self.script)
            .field("check", &self.check)
            .field("flow", &self.flow.flow.id)
            .field("point", &self.point.as_ref().map(|p| p.id.as_str()))
            .field("probe", &self.probe.is_some())
            .field("macro_target", &self.macro_target)
            .field("nonce", &self.nonce.len())
            .finish()
    }
}

/// An active check's waiting operation (`OpRequest::Check`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CheckOp {
    /// `ctx:send(edit)`.
    Send(PointEdit),
    /// `ctx:baseline()`.
    Baseline,
    /// `ctx:report{...}`.
    Report(Box<ReportRequest>),
    // bn-bgg0: `Timing(...)`: ctx:timing on the exclusive timing lane.
    /// `ctx:timing{...}`.
    Timing(Box<TimingRequest>),
    /// bn-3bhm: `ctx:readback{...}`.
    Readback(Box<ReadbackRequest>),
    /// bn-283t: `ctx:oob()`.
    Oob,
}

/// bn-3bhm: one submission a `ctx:readback` names: what the engine needs
/// of its response object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Submitted {
    /// Its flow (the engine takes only the run's own).
    pub flow: Option<FlowId>,
    /// Its status.
    pub status: Option<u16>,
    /// Its `Location` header, for a redirect.
    pub location: Option<Vec<u8>>,
}

/// bn-3bhm: `ctx:readback{...}` as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadbackRequest {
    /// The run's submissions, in the order given (at most
    /// [`MAX_READBACK_FROM`]).
    pub from: Vec<Submitted>,
}

/// bn-3bhm: one page `ctx:readback` read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadPage {
    /// Its path, without the query.
    pub path: String,
    /// The answer.
    pub response: CheckResponse,
}

/// bn-3bhm: what `ctx:readback` gives back (module doc).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ReadbackResult {
    /// The pages read, in order.
    pub pages: Vec<ReadPage>,
    /// Pages read with a whole answer.
    pub read: u32,
    /// Pages known and not read.
    pub unread: u32,
    /// The most pages one run reads.
    pub cap: u32,
    /// Why nothing was read, a word.
    pub refused: Option<String>,
    /// Why, in words.
    pub message: Option<String>,
    /// Why pages the sender refused are unread (`reason: words`, each
    /// once): `readback-override-header` names the URL or method override
    /// the request would have carried.
    pub unread_reasons: Vec<String>,
}

/// bn-bgg0: `ctx:timing{...}` as read (module doc).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimingRequest {
    /// The payload that asks for no delay.
    pub control: PointEdit,
    /// The two payloads that ask for a delay, each with the delay it asks
    /// for (above 0, at most [`MAX_TIMING_DELAY`], the two different), in
    /// the order given.
    pub delays: [(PointEdit, Duration); 2],
    /// bn-36jp: `screen = true`: on the held lane, the first delay is sent
    /// once first (a payload send, counted against the check's `payloads`);
    /// an answer in less than half its delay lets the lane go at once
    /// (verdict [`TimingResult::NOT_SUSPECTED`]), a slower one goes on into
    /// the measurement without letting the lane go.
    pub screen: bool,
}

/// bn-bgg0: what `ctx:timing` gives back (module doc).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimingResult {
    /// `confirmed`, `not-confirmed`, `inconclusive` or `refused`.
    pub verdict: String,
    /// Why not confirmed (a word), or `None`.
    pub reason: Option<String>,
    /// The verdict in words, with the numbers (no payload or value).
    pub message: String,
    /// For a confirmation: `firm`, or `tentative` when relayed traffic
    /// shared the host.
    pub confidence: Option<Confidence>,
    /// The numbers the verdict used (JSON, no payload or value).
    pub detail: serde_json::Value,
    /// The measured responses with their roles (controls `control`).
    pub evidence: Vec<(CheckResponse, EvidenceRole)>,
}

impl TimingResult {
    /// The verdict word of a confirmation.
    pub const CONFIRMED: &'static str = "confirmed";

    /// bn-36jp: the verdict word of a screen answered in less than half its
    /// delay: nothing was measured.
    pub const NOT_SUSPECTED: &'static str = "not-suspected";

    /// A measurement that was not made: `reason` is the refusal's word.
    #[must_use]
    pub fn refused(reason: impl Into<String>, message: impl Into<String>) -> Self {
        let reason = reason.into();
        Self {
            verdict: "refused".to_owned(),
            detail: serde_json::json!({ "verdict": "refused", "reason": reason }),
            reason: Some(reason),
            message: message.into(),
            confidence: None,
            evidence: Vec::new(),
        }
    }
}

/// `ctx.point:with(payload, opts)`: what to write at the run's point.
#[derive(Clone, PartialEq, Eq)]
pub struct PointEdit {
    /// The payload bytes, at most `teapot_core::points::write::MAX_PAYLOAD`.
    pub payload: Vec<u8>,
    /// Write inside a JWT payload (`Options::jwt`).
    pub jwt: bool,
    /// Replace the whole XML document instead of the selected XML leaf.
    pub document: bool,
    /// The payload goes after the point's captured value, which is written
    /// as captured (`write::write_appended`, bn-10kc).
    pub append: bool,
}

impl fmt::Debug for PointEdit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PointEdit")
            .field("payload", &format_args!("<{} bytes>", self.payload.len()))
            .field("jwt", &self.jwt)
            .field("document", &self.document)
            .field("append", &self.append)
            .finish()
    }
}

/// One flow behind a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceRef {
    /// The flow (one this run sent; the engine drops any other).
    pub flow: FlowId,
    /// What it shows.
    pub role: EvidenceRole,
}

/// `ctx:report{...}` as read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportRequest {
    /// Instead of the check's title.
    pub title: Option<String>,
    /// Instead of the check's severity.
    pub severity: Option<Severity>,
    /// How sure the check is.
    pub confidence: Confidence,
    /// What it found (JSON, at most [`MAX_DETAIL`] bytes).
    pub detail: serde_json::Value,
    /// The flows behind it, at most [`MAX_EVIDENCE`].
    pub evidence: Vec<EvidenceRef>,
    /// A name that tells this finding from the run's others at the same
    /// endpoint and point (bn-1455: the name of a found file): the finding's
    /// point id becomes `<point id>#<name>`. At most [`MAX_POINT_NAME`]
    /// printable ASCII bytes.
    pub point: Option<String>,
}

/// Longest `point` of a `ctx:report`.
pub const MAX_POINT_NAME: usize = 128;

/// What an active check's operation gave back (`OpValue::Check`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum CheckValue {
    /// `ctx:send`.
    Response(Box<CheckResponse>),
    /// `ctx:baseline`: the samples (each answered or blocked) the run sent.
    Baseline(Vec<CheckResponse>),
    /// `ctx:baseline`: the scan's baseline of the endpoint, as built.
    Given(GivenBaseline),
    /// `ctx:report`.
    Reported {
        /// The finding's number.
        finding: i64,
        /// A new finding (not a merge).
        new: bool,
    },
    /// bn-bgg0: `ctx:timing`.
    Timing(Box<TimingResult>),
    /// bn-3bhm: `ctx:readback`.
    Readback(Box<ReadbackResult>),
    /// bn-283t: `ctx:oob`.
    Oob(Box<OobResult>),
}

/// bn-283t: what `ctx:oob` gives back (module doc).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct OobResult {
    /// The label; empty when refused.
    pub label: String,
    /// `http://<server>/<label>/`.
    pub http: Option<String>,
    /// `http://<label>.<domain>/`.
    pub host: Option<String>,
    /// `https://<label>.<domain>/`.
    pub https: Option<String>,
    /// `<label>.<domain>`.
    pub dns: Option<String>,
    /// Why there is no label, a word.
    pub refused: Option<String>,
    /// Why, in words.
    pub message: Option<String>,
}

impl OobResult {
    /// A refusal: no label.
    #[must_use]
    pub fn refused(reason: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            refused: Some(reason.into()),
            message: Some(message.into()),
            ..Self::default()
        }
    }
}

/// The scan's baseline of an endpoint (the probe stage's
/// `EndpointBaseline`, bn-2x8g): `ctx:baseline()` gives it as is.
#[derive(Clone)]
pub struct GivenBaseline {
    /// The baseline (`EndpointBaseline::baseline()`).
    pub baseline: Arc<Baseline>,
    /// Its sample flows (evidence of role `baseline`).
    pub flows: Vec<FlowId>,
    /// A sample was challenged: nothing is judged against it.
    pub blocked: bool,
}

impl PartialEq for GivenBaseline {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.baseline, &other.baseline)
            && self.flows == other.flows
            && self.blocked == other.blocked
    }
}

impl Eq for GivenBaseline {}

impl fmt::Debug for GivenBaseline {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GivenBaseline")
            .field("samples", &self.baseline.samples())
            .field("flows", &self.flows)
            .field("blocked", &self.blocked)
            .finish()
    }
}

/// What became of one send.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseClass {
    /// A whole answer.
    Answered,
    /// A challenge or `egress-blocked`: not an answer to compare.
    Blocked,
    /// Written, and no whole answer came (never sent again).
    Unknown,
    /// Not sent (the reason is in [`CheckResponse::refused`]).
    Refused,
}

impl ResponseClass {
    /// The stable word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Answered => "answered",
            Self::Blocked => "blocked",
            Self::Unknown => "unknown",
            Self::Refused => "refused",
        }
    }
}

/// One response as a check sees it (module doc). Bounded: the engine cuts
/// the body to [`MAX_BODY`] and the headers to [`MAX_HEADERS`] fields of
/// [`MAX_HEADER_VALUE`] bytes before it crosses to the check thread.
#[derive(Clone, PartialEq, Eq)]
pub struct CheckResponse {
    /// What became of the send.
    pub class: ResponseClass,
    /// The status, when a head arrived.
    pub status: Option<u16>,
    /// The response headers (bounded).
    pub headers: Headers,
    /// The decoded body, at most [`MAX_BODY`] bytes.
    pub body: Vec<u8>,
    /// Body bytes the peer sent (before decoding and cutting).
    pub length: u64,
    /// The body was cut (by [`MAX_BODY`], the capture cap or decoding).
    pub truncated: bool,
    /// Time to the answer, on the engine's clock.
    pub elapsed: Duration,
    /// For [`ResponseClass::Blocked`]: `vendor/signature` or
    /// `egress-blocked`.
    pub blocked: Option<String>,
    /// The flow stored for it.
    pub flow: Option<FlowId>,
    /// For [`ResponseClass::Refused`]: the reason word.
    pub refused: Option<String>,
    /// Why, for a refusal or an unknown outcome (no value).
    pub message: Option<String>,
}

impl fmt::Debug for CheckResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CheckResponse")
            .field("class", &self.class)
            .field("status", &self.status)
            .field("headers", &self.headers.len())
            .field("body", &format_args!("<{} bytes>", self.body.len()))
            .field("length", &self.length)
            .field("truncated", &self.truncated)
            .field("elapsed", &self.elapsed)
            .field("blocked", &self.blocked)
            .field("flow", &self.flow)
            .field("refused", &self.refused)
            .finish_non_exhaustive()
    }
}

impl CheckResponse {
    /// A send that was not made: `reason` is the word, `message` why.
    #[must_use]
    pub fn refused(reason: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            class: ResponseClass::Refused,
            status: None,
            headers: Headers::new(),
            body: Vec::new(),
            length: 0,
            truncated: false,
            elapsed: Duration::ZERO,
            blocked: None,
            flow: None,
            refused: Some(reason.into()),
            message: Some(message.into()),
        }
    }

    /// The response as a baseline sample.
    #[must_use]
    pub fn sample(&self) -> Sample<'_> {
        Sample::new(self.status, &self.headers, &self.body).with_elapsed(self.elapsed)
    }

    /// The headers of `from`, bounded ([`MAX_HEADERS`] fields, values cut at
    /// [`MAX_HEADER_VALUE`] bytes).
    #[must_use]
    pub fn bounded_headers(from: &Headers) -> Headers {
        let mut out = Headers::with_capacity(from.len().min(MAX_HEADERS));
        for h in from.iter().take(MAX_HEADERS) {
            let value = h.value();
            out.push(
                h.name().to_vec(),
                value.get(..MAX_HEADER_VALUE).unwrap_or(value).to_vec(),
            );
        }
        out
    }
}

// ---- The job ----------------------------------------------------------------------

/// The function an active call's coroutine runs: `run(ctx)`.
///
/// Findings go through `ctx:report`; a plain return value (a
/// table, string, number or boolean) is the job's result, and anything else is
/// dropped. The scan ignores it but for `left_out = true` in a table: the
/// check left payloads out because the point's probe was cut short
/// (`ctx.point.probe.interrupted`), so it did not test the point in full.
///
/// # Errors
///
/// The check is not in the running set, or Lua could not allocate.
pub fn job(lua: &Lua, call: &ActiveCall) -> mlua::Result<Function> {
    const CALL: &str = "local run, ctx = ... return function() \
        local r = run(ctx) local k = type(r) \
        if k == 'table' or k == 'string' or k == 'number' or k == 'boolean' then return r end \
        return nil end";
    let run = crate::loader::check_handler(lua, &call.script, &call.check).ok_or_else(|| {
        mlua::Error::runtime(format!(
            "check {} is not registered by script {} in the running set",
            call.check,
            call.script.escape_debug()
        ))
    })?;
    let ctx = ctx_object(lua, call)?;
    lua.load(CALL)
        .set_name("=active")
        .call::<Function>((run, ctx))
}

/// The `ctx` table of `call` (module doc).
///
/// # Errors
///
/// Lua could not allocate.
pub fn ctx_object(lua: &Lua, call: &ActiveCall) -> mlua::Result<Table> {
    let ctx = lua.create_table()?;
    ctx.set("check", call.check.as_str())?;
    ctx.set("macro", call.macro_target)?;
    ctx.set("marker", marker_fn(lua, &call.nonce)?)?;
    ctx.set("flow", crate::flow::flow_object(lua, (*call.flow).clone())?)?;
    if let Some(point) = &call.point {
        ctx.set("point", point_table(lua, point, call.probe.as_ref())?)?;
    }
    let meta = lua.create_table()?;
    meta.set("__index", methods(lua)?)?;
    ctx.set_metatable(Some(meta))?;
    Ok(ctx)
}

fn point_table(lua: &Lua, point: &Point, probe: Option<&serde_json::Value>) -> mlua::Result<Table> {
    let t = lua.create_table()?;
    t.set("id", point.id.as_str())?;
    t.set("location", point.location.as_str())?;
    t.set("name", point.name.as_str())?;
    t.set("class", point.class.as_str())?;
    t.set("value", point.value.as_str())?;
    t.set("present", point.present)?;
    t.set("file", point.file)?;
    let encoding = lua.create_sequence_from(encoding_chain(point))?;
    t.set("encoding", encoding)?;
    if let Some(probe) = probe {
        t.set("probe", to_lua(lua, probe)?)?;
    }
    t.set("with", lua.create_function(with)?)?;
    Ok(t)
}

/// A nested point's encodings, outermost first.
fn encoding_chain(point: &Point) -> Vec<String> {
    use teapot_core::points::Address;
    let mut chain = Vec::new();
    let mut at = &point.address;
    while let Address::Nested {
        outer, encoding, ..
    } = at
    {
        chain.push(encoding.clone());
        at = &outer.address;
    }
    chain.reverse();
    chain
}

/// `ctx.point:with(payload, opts)` (also `ctx.point.with(payload, opts)`).
fn with(_: &Lua, args: MultiValue) -> mlua::Result<EditUd> {
    let mut args: Vec<Value> = args.into_iter().collect();
    if matches!(args.first(), Some(Value::Table(_))) {
        args.remove(0);
    }
    let mut args = args.into_iter();
    let payload = match args.next() {
        Some(Value::String(s)) => s.as_bytes().to_vec(),
        Some(Value::Integer(n)) => n.to_string().into_bytes(),
        other => {
            return Err(bad(
                "ctx.point:with",
                format!(
                    "the payload is a string, not {}",
                    other.as_ref().map_or("nothing", Value::type_name)
                ),
            ));
        }
    };
    if payload.len() > teapot_core::points::write::MAX_PAYLOAD {
        return Err(bad(
            "ctx.point:with",
            format!(
                "the payload is {} bytes; at most {}",
                payload.len(),
                teapot_core::points::write::MAX_PAYLOAD
            ),
        ));
    }
    let (jwt, document, append) = match args.next() {
        None | Some(Value::Nil) => (false, false, false),
        Some(Value::Table(opts)) => {
            for pair in opts.pairs::<Value, Value>().take(8) {
                let (key, _) = pair?;
                let ok = matches!(&key, Value::String(s) if matches!(s.as_bytes().as_ref(), b"jwt" | b"document" | b"append"));
                if !ok {
                    return Err(bad(
                        "ctx.point:with",
                        "the options table takes `jwt`, `document` and `append` only".to_owned(),
                    ));
                }
            }
            let flag = |name: &str| -> mlua::Result<bool> {
                match opts.get::<Value>(name)? {
                    Value::Nil => Ok(false),
                    Value::Boolean(b) => Ok(b),
                    other => Err(bad(
                        "ctx.point:with",
                        format!("`{name}` is true or false, not {}", other.type_name()),
                    )),
                }
            };
            let (jwt, document, append) = (flag("jwt")?, flag("document")?, flag("append")?);
            if jwt && document {
                return Err(bad(
                    "ctx.point:with",
                    "`jwt` and `document` cannot both be true".to_owned(),
                ));
            }
            if document && append {
                return Err(bad(
                    "ctx.point:with",
                    "`document` and `append` cannot both be true".to_owned(),
                ));
            }
            (jwt, document, append)
        }
        Some(other) => {
            return Err(bad(
                "ctx.point:with",
                format!("the options are a table, not {}", other.type_name()),
            ));
        }
    };
    Ok(EditUd(PointEdit {
        payload,
        jwt,
        document,
        append,
    }))
}

/// A wrong call: raised as the one error shape, reason `bad-argument`.
fn bad(api: &str, mut message: String) -> mlua::Error {
    message.insert_str(0, ": ");
    message.insert_str(0, api);
    raised(OpError {
        code: 1,
        reason: "bad-argument".to_owned(),
        message,
        fix: None,
    })
}

/// The methods every ctx shares, made once per state.
fn methods(lua: &Lua) -> mlua::Result<Table> {
    if let Ok(Some(t)) = lua.named_registry_value::<Option<Table>>(METHODS) {
        return Ok(t);
    }
    let m = lua.create_table()?;
    m.set("send", yielding(lua, "ctx:send", send_request, send_value)?)?;
    m.set(
        "baseline",
        yielding(lua, "ctx:baseline", baseline_request, baseline_value)?,
    )?;
    m.set(
        "report",
        yielding(lua, "ctx:report", report_request, report_value)?,
    )?;
    m.set("differs", lua.create_function(differs)?)?;
    // bn-bgg0: ctx:timing (a `CheckOp` variant, yielded like ctx:send).
    m.set(
        "timing",
        yielding(lua, "ctx:timing", timing_request, timing_value)?,
    )?;
    // bn-3bhm: ctx:readback (a `CheckOp` variant, yielded like ctx:send).
    m.set(
        "readback",
        yielding(lua, "ctx:readback", readback_request, readback_value)?,
    )?;
    // bn-283t: ctx:oob (a `CheckOp` variant, yielded like ctx:send).
    m.set("oob", yielding(lua, "ctx:oob", oob_request, oob_value)?)?;
    lua.set_named_registry_value(METHODS, &m)?;
    Ok(m)
}

fn unexpected(api: &str) -> mlua::Error {
    mlua::Error::runtime(format!("{api}: the engine answered with something else"))
}

fn send_request(_: &Lua, args: MultiValue) -> mlua::Result<OpRequest> {
    let edit = args.into_iter().nth(1);
    let Some(Value::UserData(ud)) = edit else {
        return Err(bad(
            "ctx:send",
            "send an edit: ctx:send(ctx.point:with(payload))".to_owned(),
        ));
    };
    let edit = ud
        .borrow::<EditUd>()
        .map_err(|_| {
            bad(
                "ctx:send",
                "send an edit: ctx:send(ctx.point:with(payload))".to_owned(),
            )
        })?
        .0
        .clone();
    Ok(OpRequest::Check(CheckOp::Send(edit)))
}

fn send_value(lua: &Lua, value: OpValue) -> mlua::Result<Value> {
    match value {
        OpValue::Check(CheckValue::Response(r)) => lua
            .create_userdata(ResponseUd(Arc::new(*r)))
            .map(Value::UserData),
        _ => Err(unexpected("ctx:send")),
    }
}

fn baseline_request(_: &Lua, _: MultiValue) -> mlua::Result<OpRequest> {
    Ok(OpRequest::Check(CheckOp::Baseline))
}

fn baseline_value(lua: &Lua, value: OpValue) -> mlua::Result<Value> {
    let ud = match value {
        OpValue::Check(CheckValue::Baseline(samples)) => BaselineUd::of(&samples)?,
        OpValue::Check(CheckValue::Given(given)) => BaselineUd {
            statuses: given.baseline.statuses().to_vec(),
            blocked: given.blocked || given.baseline.blocked().is_some(),
            flows: given.flows,
            baseline: given.baseline,
        },
        _ => return Err(unexpected("ctx:baseline")),
    };
    lua.create_userdata(ud).map(Value::UserData)
}

#[allow(
    clippy::needless_pass_by_value,
    reason = "the signature `yielding` takes for every finish"
)]
fn report_value(lua: &Lua, value: OpValue) -> mlua::Result<Value> {
    let OpValue::Check(CheckValue::Reported { finding, new }) = value else {
        return Err(unexpected("ctx:report"));
    };
    let t = lua.create_table()?;
    t.set("finding", finding)?;
    t.set("new", new)?;
    Ok(Value::Table(t))
}

// ---- ctx:timing (bn-bgg0) ---------------------------------------------------------

/// A payload of `ctx:timing`: a string, or an edit of `ctx.point:with`.
fn timing_payload(value: &Value, what: &str) -> mlua::Result<PointEdit> {
    const API: &str = "ctx:timing";
    match value {
        Value::String(s) => {
            let payload = s.as_bytes().to_vec();
            if payload.len() > teapot_core::points::write::MAX_PAYLOAD {
                return Err(bad(
                    API,
                    format!(
                        "{what} is {} bytes; at most {}",
                        payload.len(),
                        teapot_core::points::write::MAX_PAYLOAD
                    ),
                ));
            }
            Ok(PointEdit {
                payload,
                jwt: false,
                document: false,
                append: false,
            })
        }
        Value::UserData(ud) => ud.borrow::<EditUd>().map(|e| e.0.clone()).map_err(|_| {
            bad(
                API,
                format!("{what} is a string or an edit (ctx.point:with)"),
            )
        }),
        other => Err(bad(
            API,
            format!(
                "{what} is a string or an edit (ctx.point:with), not {}",
                other.type_name()
            ),
        )),
    }
}

/// One `{payload, seconds}` of `delays`.
fn timing_delay(value: &Value, n: usize) -> mlua::Result<(PointEdit, Duration)> {
    const API: &str = "ctx:timing";
    let Value::Table(t) = value else {
        return Err(bad(
            API,
            format!("delay {n} is a table {{payload, seconds}}"),
        ));
    };
    let payload = timing_payload(&t.get::<Value>(1)?, &format!("the payload of delay {n}"))?;
    let seconds = match t.get::<Value>(2)? {
        Value::Integer(i) => i32::try_from(i).map_or(f64::INFINITY, f64::from),
        Value::Number(f) => f,
        other => {
            return Err(bad(
                API,
                format!(
                    "the seconds of delay {n} are a number, not {}",
                    other.type_name()
                ),
            ));
        }
    };
    let most = MAX_TIMING_DELAY.as_secs_f64();
    if !seconds.is_finite() || seconds <= 0.0 || seconds > most {
        return Err(bad(
            API,
            format!("the seconds of delay {n} are above 0 and at most {most}"),
        ));
    }
    Ok((payload, Duration::from_secs_f64(seconds)))
}

fn timing_request(_: &Lua, args: MultiValue) -> mlua::Result<OpRequest> {
    const API: &str = "ctx:timing";
    const USAGE: &str = "takes one table: ctx:timing{ control = \"1\", delays = { {\"1 AND SLEEP(3)\", 3}, {\"1 AND SLEEP(6)\", 6} } }";
    let Some(Value::Table(opts)) = args.into_iter().nth(1) else {
        return Err(bad(API, USAGE.to_owned()));
    };
    for (n, pair) in opts.pairs::<Value, Value>().enumerate() {
        let (key, _) = pair?;
        let known = matches!(&key, Value::String(s) if TIMING_KEYS.iter().any(|k| s.as_bytes().as_ref() == k.as_bytes()));
        if n >= TIMING_KEYS.len() || !known {
            return Err(bad(
                API,
                format!("the keys are {}; {USAGE}", TIMING_KEYS.join(", ")),
            ));
        }
    }
    let control = match opts.get::<Value>("control")? {
        Value::Nil => return Err(bad(API, format!("needs `control`; {USAGE}"))),
        v => timing_payload(&v, "`control`")?,
    };
    let Value::Table(list) = opts.get::<Value>("delays")? else {
        return Err(bad(API, format!("needs `delays`, a list of two; {USAGE}")));
    };
    if list.raw_len() != 2 || list.pairs::<Value, Value>().count() != 2 {
        return Err(bad(
            API,
            format!("`delays` lists exactly two {{payload, seconds}}; {USAGE}"),
        ));
    }
    let first = timing_delay(&list.get::<Value>(1)?, 1)?;
    let second = timing_delay(&list.get::<Value>(2)?, 2)?;
    if first.1 == second.1 {
        return Err(bad(
            API,
            "the two delays ask for different numbers of seconds".to_owned(),
        ));
    }
    // bn-36jp: the optional screen.
    let screen = match opts.get::<Value>("screen")? {
        Value::Nil => false,
        Value::Boolean(b) => b,
        other => {
            return Err(bad(
                API,
                format!("`screen` is true or false, not {}", other.type_name()),
            ));
        }
    };
    Ok(OpRequest::Check(CheckOp::Timing(Box::new(TimingRequest {
        control,
        delays: [first, second],
        screen,
    }))))
}

fn timing_value(lua: &Lua, value: OpValue) -> mlua::Result<Value> {
    let OpValue::Check(CheckValue::Timing(result)) = value else {
        return Err(unexpected("ctx:timing"));
    };
    let TimingResult {
        verdict,
        reason,
        message,
        confidence,
        detail,
        evidence,
    } = *result;
    let t = lua.create_table()?;
    t.set("confirmed", verdict == TimingResult::CONFIRMED)?;
    t.set("verdict", verdict)?;
    t.set("reason", reason)?;
    t.set("message", message)?;
    t.set("confidence", confidence.map(Confidence::as_str))?;
    t.set("detail", to_lua(lua, &detail)?)?;
    let list = lua.create_table()?;
    for (response, role) in evidence {
        let ud = lua.create_userdata(ResponseUd(Arc::new(response)))?;
        if role == EvidenceRole::Evidence {
            list.push(ud)?;
        } else {
            let entry = lua.create_table()?;
            entry.push(ud)?;
            entry.set("role", role.as_str())?;
            list.push(entry)?;
        }
    }
    t.set("evidence", list)?;
    Ok(Value::Table(t))
}

fn to_lua(lua: &Lua, json: &serde_json::Value) -> mlua::Result<Value> {
    lua.to_value_with(
        json,
        SerializeOptions::new()
            .serialize_none_to_null(false)
            .serialize_unit_to_null(false),
    )
}

// ---- ctx:marker and ctx:readback (bn-3bhm) ------------------------------------------

/// `ctx:marker()` of a run whose letters are `nonce` (module doc).
fn marker_fn(lua: &Lua, nonce: &str) -> mlua::Result<Function> {
    let nonce = nonce.to_owned();
    let count = std::sync::atomic::AtomicU32::new(0);
    lua.create_function(move |_, _: MultiValue| {
        if nonce.len() != NONCE_LETTERS || !nonce.bytes().all(|b| b.is_ascii_lowercase()) {
            return Err(raised(OpError {
                code: 1,
                reason: "no-random-source".to_owned(),
                message: "ctx:marker: the engine had no random source for this run, so no marker would be unique".to_owned(),
                fix: None,
            }));
        }
        let n = count.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if n >= MAX_MARKERS {
            return Err(bad(
                "ctx:marker",
                format!("a run makes at most {MAX_MARKERS} markers"),
            ));
        }
        Ok(format!("tps{nonce}{}", letters(n)))
    })
}

/// `n` in letters: 0 is `a`, 25 `z`, 26 `ba` (base 26, `a` the zero).
fn letters(mut n: u32) -> String {
    let mut out = Vec::new();
    loop {
        out.push(b'a' + u8::try_from(n % 26).unwrap_or(0));
        n /= 26;
        if n == 0 {
            break;
        }
    }
    out.reverse();
    String::from_utf8(out).unwrap_or_default()
}

fn readback_request(_: &Lua, args: MultiValue) -> mlua::Result<OpRequest> {
    const API: &str = "ctx:readback";
    const USAGE: &str = "takes one list of the run's submissions: ctx:readback{ r1, r2 }";
    let Some(Value::Table(list)) = args.into_iter().nth(1) else {
        return Err(bad(API, USAGE.to_owned()));
    };
    let len = list.raw_len();
    if len > MAX_READBACK_FROM {
        return Err(bad(
            API,
            format!("names at most {MAX_READBACK_FROM} submissions"),
        ));
    }
    if len == 0
        || list
            .pairs::<Value, Value>()
            .take(MAX_READBACK_FROM + 1)
            .count()
            != len
    {
        return Err(bad(API, USAGE.to_owned()));
    }
    let mut from = Vec::with_capacity(len);
    for i in 1..=len {
        let r = match list.get::<Value>(i)? {
            Value::UserData(ud) => ud.borrow::<ResponseUd>().map(|r| Arc::clone(&r.0)).ok(),
            _ => None,
        };
        let Some(r) = r else {
            return Err(bad(
                API,
                format!("entry {i} is not a response object of ctx:send; {USAGE}"),
            ));
        };
        from.push(Submitted {
            flow: r.flow,
            status: r.status,
            location: r.headers.get(b"location").map(<[u8]>::to_vec),
        });
    }
    Ok(OpRequest::Check(CheckOp::Readback(Box::new(
        ReadbackRequest { from },
    ))))
}

fn readback_value(lua: &Lua, value: OpValue) -> mlua::Result<Value> {
    let OpValue::Check(CheckValue::Readback(result)) = value else {
        return Err(unexpected("ctx:readback"));
    };
    let ReadbackResult {
        pages,
        read,
        unread,
        cap,
        refused,
        message,
        unread_reasons,
    } = *result;
    let t = lua.create_table()?;
    let list = lua.create_table()?;
    for page in pages {
        let entry = lua.create_table()?;
        entry.set("path", page.path)?;
        entry.set(
            "response",
            lua.create_userdata(ResponseUd(Arc::new(page.response)))?,
        )?;
        list.push(entry)?;
    }
    t.set("pages", list)?;
    t.set("read", read)?;
    t.set("unread", unread)?;
    t.set("cap", cap)?;
    t.set("refused", refused)?;
    t.set("message", message)?;
    t.set("unread_reasons", lua.create_sequence_from(unread_reasons)?)?;
    Ok(Value::Table(t))
}

// ---- ctx:oob (bn-283t) ------------------------------------------------------------

#[allow(
    clippy::needless_pass_by_value,
    reason = "the signature `yielding` takes for every request"
)]
fn oob_request(_: &Lua, args: MultiValue) -> mlua::Result<OpRequest> {
    if args.len() > 1 {
        return Err(bad("ctx:oob", "takes no argument: ctx:oob()".to_owned()));
    }
    Ok(OpRequest::Check(CheckOp::Oob))
}

fn oob_value(lua: &Lua, value: OpValue) -> mlua::Result<Value> {
    let OpValue::Check(CheckValue::Oob(result)) = value else {
        return Err(unexpected("ctx:oob"));
    };
    let OobResult {
        label,
        http,
        host,
        https,
        dns,
        refused,
        message,
    } = *result;
    let t = lua.create_table()?;
    if refused.is_none() {
        t.set("label", label)?;
    }
    t.set("http", http)?;
    t.set("host", host)?;
    t.set("https", https)?;
    t.set("dns", dns)?;
    t.set("refused", refused)?;
    t.set("message", message)?;
    Ok(Value::Table(t))
}

// ---- ctx:report -------------------------------------------------------------------

fn report_request(lua: &Lua, args: MultiValue) -> mlua::Result<OpRequest> {
    const API: &str = "ctx:report";
    let Some(Value::Table(opts)) = args.into_iter().nth(1) else {
        return Err(bad(
            API,
            "takes one table: ctx:report{ confidence = \"firm\", evidence = {r}, detail = {...} }"
                .to_owned(),
        ));
    };
    let mut req = ReportRequest {
        title: None,
        severity: None,
        confidence: Confidence::Firm,
        detail: serde_json::Value::Null,
        evidence: Vec::new(),
        point: None,
    };
    let mut confidence = None;
    for (n, pair) in opts.pairs::<Value, Value>().enumerate() {
        if n >= REPORT_KEYS.len() {
            return Err(bad(
                API,
                format!("the table has more than {} keys", REPORT_KEYS.len()),
            ));
        }
        let (key, value) = pair?;
        let key = match key {
            Value::String(s) => s.to_string_lossy(),
            other => {
                return Err(bad(
                    API,
                    format!("keys are names, not {}", other.type_name()),
                ));
            }
        };
        match key.as_str() {
            "title" => req.title = Some(title(&value)?),
            "severity" => {
                req.severity = Some(word(&value, "severity", Severity::ALL, Severity::as_str)?);
            }
            "confidence" => {
                confidence = Some(word(
                    &value,
                    "confidence",
                    Confidence::ALL,
                    Confidence::as_str,
                )?);
            }
            "detail" => req.detail = detail(lua, value)?,
            "evidence" => req.evidence = evidence(&value)?,
            "point" => req.point = Some(point_name(&value)?),
            other => {
                let hint = teapot_core::filter::error::nearest(other, REPORT_KEYS.iter().copied())
                    .map_or_else(String::new, |k| format!(" Did you mean `{k}`?"));
                return Err(bad(
                    API,
                    format!(
                        "unknown key `{}`.{hint} Keys are: {}",
                        teapot_core::redact::cut_for_message(other, 32).escape_default(),
                        REPORT_KEYS.join(", ")
                    ),
                ));
            }
        }
    }
    let Some(confidence) = confidence else {
        return Err(bad(
            API,
            "needs `confidence`: tentative, firm or certain".to_owned(),
        ));
    };
    req.confidence = confidence;
    Ok(OpRequest::Check(CheckOp::Report(Box::new(req))))
}

fn point_name(value: &Value) -> mlua::Result<String> {
    let text = match value {
        Value::String(s) => s.to_str().ok().map(|s| s.to_string()),
        _ => None,
    };
    match text {
        Some(s)
            if !s.is_empty()
                && s.len() <= MAX_POINT_NAME
                && s.bytes().all(|b| (0x20..0x7f).contains(&b)) =>
        {
            Ok(s)
        }
        _ => Err(bad(
            "ctx:report",
            format!("`point` is a name of 1 to {MAX_POINT_NAME} printable ASCII bytes"),
        )),
    }
}

fn title(value: &Value) -> mlua::Result<String> {
    let Value::String(s) = value else {
        return Err(bad("ctx:report", "`title` is a string".to_owned()));
    };
    let s = s
        .to_str()
        .map_err(|_| bad("ctx:report", "`title` is UTF-8 text".to_owned()))?;
    if s.trim().is_empty() || s.contains(['\n', '\r']) || s.len() > crate::api::check::MAX_TITLE {
        return Err(bad(
            "ctx:report",
            format!(
                "`title` is one non-empty line of at most {} bytes",
                crate::api::check::MAX_TITLE
            ),
        ));
    }
    Ok(s.to_string())
}

fn word<T: Copy>(
    value: &Value,
    key: &str,
    all: &[T],
    name: fn(T) -> &'static str,
) -> mlua::Result<T> {
    let names = || all.iter().map(|v| name(*v)).collect::<Vec<_>>().join(", ");
    let Value::String(s) = value else {
        return Err(bad("ctx:report", format!("`{key}` is one of {}", names())));
    };
    let given = s.to_string_lossy();
    all.iter()
        .copied()
        .find(|v| name(*v) == given)
        .ok_or_else(|| bad("ctx:report", format!("`{key}` is one of {}", names())))
}

fn detail(lua: &Lua, value: Value) -> mlua::Result<serde_json::Value> {
    let json: serde_json::Value = match value {
        Value::Nil => return Ok(serde_json::Value::Null),
        Value::String(s) => serde_json::Value::String(s.to_string_lossy()),
        Value::Table(_) => lua
            .from_value(value)
            .map_err(|e| bad("ctx:report", format!("`detail` is not JSON: {e}")))?,
        other => {
            return Err(bad(
                "ctx:report",
                format!("`detail` is a string or a table, not {}", other.type_name()),
            ));
        }
    };
    let len = serde_json::to_vec(&json).map_or(usize::MAX, |v| v.len());
    if len > MAX_DETAIL {
        return Err(bad(
            "ctx:report",
            format!("`detail` is {len} bytes as JSON; at most {MAX_DETAIL}"),
        ));
    }
    Ok(json)
}

fn evidence(value: &Value) -> mlua::Result<Vec<EvidenceRef>> {
    const API: &str = "ctx:report";
    let Value::Table(list) = value else {
        return Err(bad(API, "`evidence` is a list of responses".to_owned()));
    };
    let mut out: Vec<EvidenceRef> = Vec::new();
    let push = |out: &mut Vec<EvidenceRef>, e: EvidenceRef| -> mlua::Result<()> {
        if out.len() >= MAX_EVIDENCE {
            return Err(bad(
                API,
                format!("`evidence` lists more than {MAX_EVIDENCE} flows"),
            ));
        }
        if !out.contains(&e) {
            out.push(e);
        }
        Ok(())
    };
    for item in list.sequence_values::<Value>() {
        let item = item?;
        let (ud, role) = match item {
            Value::UserData(ud) => (ud, None),
            Value::Table(t) => {
                let Value::UserData(ud) = t.get::<Value>(1)? else {
                    return Err(bad(
                        API,
                        "an evidence table is {response, role = \"control\"}".to_owned(),
                    ));
                };
                let role = match t.get::<Value>("role")? {
                    Value::Nil => None,
                    v => Some(word(&v, "role", EvidenceRole::ALL, EvidenceRole::as_str)?),
                };
                (ud, role)
            }
            other => {
                return Err(bad(
                    API,
                    format!(
                        "`evidence` holds responses and baselines, not {}",
                        other.type_name()
                    ),
                ));
            }
        };
        if let Ok(r) = ud.borrow::<ResponseUd>() {
            if let Some(flow) = r.0.flow {
                push(
                    &mut out,
                    EvidenceRef {
                        flow,
                        role: role.unwrap_or(EvidenceRole::Evidence),
                    },
                )?;
            }
        } else if let Ok(b) = ud.borrow::<BaselineUd>() {
            for flow in &b.flows {
                push(
                    &mut out,
                    EvidenceRef {
                        flow: *flow,
                        role: role.unwrap_or(EvidenceRole::Baseline),
                    },
                )?;
            }
        } else {
            return Err(bad(
                API,
                "`evidence` holds responses (ctx:send) and baselines (ctx:baseline)".to_owned(),
            ));
        }
    }
    Ok(out)
}

// ---- ctx:differs ------------------------------------------------------------------

/// What `ctx:differs` compares `b` against.
enum Reference<'a> {
    Baseline(&'a BaselineUd),
    Response(&'a CheckResponse),
}

fn differs(lua: &Lua, args: MultiValue) -> mlua::Result<(bool, Table)> {
    const API: &str = "ctx:differs";
    let mut args = args.into_iter().skip(1);
    let (Some(Value::UserData(a)), Some(Value::UserData(b))) = (args.next(), args.next()) else {
        return Err(bad(
            API,
            "compares a baseline or a response with a response: ctx:differs(base, r)".to_owned(),
        ));
    };
    let b = b.borrow::<ResponseUd>().map_err(|_| {
        bad(
            API,
            "the second argument is a response (ctx:send)".to_owned(),
        )
    })?;
    let base_ud = a.borrow::<BaselineUd>().ok();
    let resp_ud = a.borrow::<ResponseUd>().ok();
    let reference = match (&base_ud, &resp_ud) {
        (Some(base), _) => Reference::Baseline(base),
        (None, Some(r)) => Reference::Response(&r.0),
        (None, None) => {
            return Err(bad(
                API,
                "the first argument is a baseline (ctx:baseline) or a response (ctx:send)"
                    .to_owned(),
            ));
        }
    };
    let verdict = lua.create_table()?;
    let plain = |class: &str| -> mlua::Result<(bool, Table)> {
        verdict.set("class", class)?;
        verdict.set("similarity", 1.0)?;
        verdict.set("changes", lua.create_table()?)?;
        verdict.set("more", false)?;
        verdict.set("notes", lua.create_table()?)?;
        Ok((false, verdict.clone()))
    };
    let usable = |r: &CheckResponse| match r.class {
        ResponseClass::Answered => Ok(()),
        ResponseClass::Blocked => Err("blocked"),
        ResponseClass::Unknown | ResponseClass::Refused => Err("not-sent"),
    };
    if let Err(class) = usable(&b.0) {
        return plain(class);
    }
    let single;
    let baseline = match reference {
        Reference::Baseline(base) if base.blocked => return plain("blocked"),
        Reference::Baseline(base) => &*base.baseline,
        Reference::Response(r) => {
            if let Err(class) = usable(r) {
                return plain(class);
            }
            single = Baseline::of(&[r.sample()]).map_err(|e| bad(API, e.to_string()))?;
            &single
        }
    };
    let found = baseline.differs(&b.0.sample());
    let class = match &found.class {
        Class::Same => "same",
        Class::Different { .. } => "different",
        Class::Blocked { .. } => return plain("blocked"),
    };
    verdict.set("class", class)?;
    verdict.set("similarity", found.similarity)?;
    let listed = found.changes();
    let changes = lua.create_sequence_from(
        listed
            .iter()
            .take(MAX_CHANGES_LISTED)
            .map(|c| c.region.to_string()),
    )?;
    verdict.set("changes", changes)?;
    let more = matches!(found.class, Class::Different { more: true, .. })
        || listed.len() > MAX_CHANGES_LISTED;
    verdict.set("more", more)?;
    verdict.set(
        "notes",
        lua.create_sequence_from(found.notes.iter().map(|n| n.as_str()))?,
    )?;
    Ok((found.is_different(), verdict))
}

// ---- Objects ----------------------------------------------------------------------

/// `ctx.point:with(...)`.
struct EditUd(PointEdit);

impl UserData for EditUd {
    fn add_fields<F: UserDataFields<Self>>(fields: &mut F) {
        fields.add_field_method_get("length", |_, this| Ok(this.0.payload.len()));
        fields.add_field_method_get("jwt", |_, this| Ok(this.0.jwt));
        fields.add_field_method_get("document", |_, this| Ok(this.0.document));
    }

    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::ToString, |_, this, ()| {
            Ok(format!("point edit ({} bytes)", this.0.payload.len()))
        });
    }
}

/// A response object (module doc).
struct ResponseUd(Arc<CheckResponse>);

impl UserData for ResponseUd {
    fn add_fields<F: UserDataFields<Self>>(fields: &mut F) {
        fields.add_field_method_get("class", |_, this| Ok(this.0.class.as_str()));
        fields.add_field_method_get("status", |_, this| Ok(this.0.status));
        fields.add_field_method_get("headers", |lua, this| {
            let t = lua.create_table()?;
            for h in this.0.headers.iter().take(MAX_HEADERS) {
                let name = String::from_utf8_lossy(h.name()).to_ascii_lowercase();
                if t.contains_key(name.as_str())? {
                    continue;
                }
                t.set(name, lua.create_string(h.value())?)?;
            }
            Ok(t)
        });
        fields.add_field_method_get("body", |lua, this| lua.create_string(&this.0.body));
        fields.add_field_method_get("length", |_, this| Ok(this.0.length));
        fields.add_field_method_get("truncated", |_, this| Ok(this.0.truncated));
        fields.add_field_method_get("time_ms", |_, this| {
            Ok(u64::try_from(this.0.elapsed.as_millis()).unwrap_or(u64::MAX))
        });
        fields.add_field_method_get("blocked", |_, this| {
            Ok(this.0.class == ResponseClass::Blocked)
        });
        fields.add_field_method_get("challenge", |_, this| Ok(this.0.blocked.clone()));
        fields.add_field_method_get("flow", |_, this| Ok(this.0.flow.map(|f| f.0)));
        fields.add_field_method_get("refused", |_, this| Ok(this.0.refused.clone()));
        fields.add_field_method_get("message", |_, this| Ok(this.0.message.clone()));
    }

    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_method("header", |lua, this, name: mlua::LuaString| {
            let name = name.as_bytes();
            this.0
                .headers
                .get(&name)
                .map(|v| lua.create_string(v))
                .transpose()
        });
        methods.add_method("header_all", |lua, this, name: mlua::LuaString| {
            let name = name.as_bytes();
            let values = this.0.headers.get_all(&name);
            lua.create_sequence_from(
                values
                    .map(|v| lua.create_string(v))
                    .collect::<Result<Vec<_>, _>>()?,
            )
        });
        methods.add_meta_method(MetaMethod::ToString, |_, this, ()| {
            let class = this.0.class.as_str();
            Ok(this.0.status.map_or_else(
                || format!("response ({class})"),
                |s| format!("response {s} ({class})"),
            ))
        });
    }
}

/// A baseline object (module doc).
struct BaselineUd {
    baseline: Arc<Baseline>,
    flows: Vec<FlowId>,
    blocked: bool,
    statuses: Vec<Option<u16>>,
}

impl BaselineUd {
    fn of(samples: &[CheckResponse]) -> mlua::Result<Self> {
        let blocked = samples.iter().any(|s| s.class == ResponseClass::Blocked);
        let usable: Vec<&CheckResponse> = samples
            .iter()
            .filter(|s| matches!(s.class, ResponseClass::Answered | ResponseClass::Blocked))
            .take(teapot_core::baseline::MAX_SAMPLES)
            .collect();
        let refs: Vec<Sample<'_>> = usable.iter().map(|s| s.sample()).collect();
        let baseline = Baseline::of(&refs).map_err(|e| {
            raised(OpError {
                code: 1,
                reason: "no-baseline".to_owned(),
                message: format!("ctx:baseline: {e}"),
                fix: None,
            })
        })?;
        Ok(Self {
            statuses: baseline.statuses().to_vec(),
            flows: usable.iter().filter_map(|s| s.flow).collect(),
            blocked: blocked || baseline.blocked().is_some(),
            baseline: Arc::new(baseline),
        })
    }
}

impl UserData for BaselineUd {
    fn add_fields<F: UserDataFields<Self>>(fields: &mut F) {
        fields.add_field_method_get("samples", |_, this| Ok(this.baseline.samples()));
        fields.add_field_method_get("blocked", |_, this| Ok(this.blocked));
        fields.add_field_method_get("statuses", |lua, this| {
            lua.create_sequence_from(this.statuses.iter().filter_map(|s| *s))
        });
        fields.add_field_method_get("notes", |lua, this| {
            lua.create_sequence_from(
                this.baseline
                    .notes()
                    .into_iter()
                    .map(teapot_core::baseline::Note::as_str),
            )
        });
        fields.add_field_method_get("median_ms", |_, this| {
            Ok(this
                .baseline
                .timing()
                .map(|t| u64::try_from(t.median.as_millis()).unwrap_or(u64::MAX)))
        });
        fields.add_field_method_get("flows", |lua, this| {
            lua.create_sequence_from(this.flows.iter().map(|f| f.0))
        });
    }

    fn add_methods<M: UserDataMethods<Self>>(methods: &mut M) {
        methods.add_meta_method(MetaMethod::ToString, |_, this, ()| {
            Ok(format!("baseline ({} samples)", this.baseline.samples()))
        });
    }
}

/// The edit userdata's payload, for tests and the lint state.
#[must_use]
pub fn edit_of(ud: &AnyUserData) -> Option<PointEdit> {
    ud.borrow::<EditUd>().ok().map(|e| e.0.clone())
}

#[cfg(test)]
mod tests;
