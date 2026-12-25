//! `flows list|show|tail|export` arguments and results.
//!
//! Owner: bn-30v.
//!
//! The read side of flows (plan 7.1, 7.3): what an agent uses to see what
//! happened. `list`, `show` and `export` read the project's store and work
//! with or without a running engine; `tail` follows the engine's event bus and
//! needs one.
//!
//! Flows are named by a selector wherever one flow is meant: a flow ID,
//! `@last` (the newest flow), `@-n` (the n-th newest) or `@sel` (the
//! attached TUI's selection). The reply states what
//! a selector resolved to. `@sel` (the TUI's selection) is refused until the
//! TUI exists.
//!
//! # Captured data is hostile
//!
//! Every string in these results that comes from a flow (hosts, paths, header
//! names and values, bodies, error text) was written by whoever sent it.
//! JSON escaping makes it safe in `--json`; the CLI escapes terminal control
//! sequences in text and pretty output (plan 7.2). Binary bodies are never
//! put in a result unless `--binary` asks, and then only as base64.

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
pub use teapot_core::flow::ResponseRepresentation;
use teapot_core::flow::{FlowHttpVersion, FlowProtocol};

use crate::registry::{
    ArgHint, Command, CommandSpec, Example, PathForm, Redaction, Streaming, ValueHint,
};

/// Rows `flows list` returns when `--limit` is not given.
pub const DEFAULT_LIST_LIMIT: u32 = 50;
/// Most rows one `flows list` call returns.
pub const MAX_LIST_LIMIT: u32 = 1000;
/// Body bytes `flows show` returns per body when `--max-body` is not given.
pub const DEFAULT_MAX_BODY: u64 = 32 * 1024;
/// Most body bytes `flows show` returns per body.
///
/// Two bodies at this size, JSON-escaped at worst, still fit one reply frame
/// of the control socket; anything longer is for `flows export --as raw
/// --output FILE`.
pub const MAX_SHOW_BODY: u64 = 1024 * 1024;
/// Flows `flows export` takes from a filter when `--limit` is not given.
pub const DEFAULT_EXPORT_LIMIT: u32 = 100;
/// Most flows one `flows export` call writes.
pub const MAX_EXPORT_LIMIT: u32 = 1000;

/// The columns `flows list` and `flows tail` show in text, in order (plan
/// 7.3); every other field is in `--json` and can be picked with `--fields`.
///
/// `graphql?` (bn-drg4) is the GraphQL operation: a column only in a table
/// where some row has one, so a page with no GraphQL keeps the plan's row.
pub const LIST_COLUMNS: &[&str] = &[
    "id", "method", "host", "path", "graphql?", "status", "size", "type", "time", "refused",
];

/// What rows are ordered by, before the flow ID.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SortBy {
    /// Flow ID: arrival order. Stable while flows are being captured.
    #[default]
    Id,
    /// Response time (request start to response end).
    Time,
    /// Response body size.
    Size,
    /// Response status.
    Status,
}

/// Newest or oldest first.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Order {
    /// Highest key first.
    #[default]
    Newest,
    /// Lowest key first.
    Oldest,
}

const fn default_list_limit() -> u32 {
    DEFAULT_LIST_LIMIT
}

/// Arguments of `teapot flows list`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FlowsListArgs {
    /// Filter terms (`host:api.example.com status:5xx`); every term must
    /// match. No filter lists every flow. The grammar is in this command's
    /// help. The words after the command, or `--filter`, as `sitemap show`
    /// takes them.
    #[serde(default)]
    pub filter: Vec<String>,
    /// What to order by: `id`, `time`, `size` or `status` (flows in flight last).
    #[serde(default)]
    pub sort: SortBy,
    /// `newest` (default) or `oldest` first.
    #[serde(default)]
    pub order: Order,
    /// Most rows, 1 to 1000.
    #[serde(default = "default_list_limit")]
    pub limit: u32,
    /// Continue after this cursor, from the `next-page` advice of the call
    /// before (same filter, sort and order).
    #[serde(default)]
    pub after: Option<String>,
    /// Count the matching flows instead of listing them.
    #[serde(default)]
    pub count: bool,
    /// Columns to show in text (the global `--fields`); checked against the
    /// row's fields.
    #[serde(default)]
    pub fields: Vec<String>,
    /// The TUI's own lookup of the current rows of these flow IDs; not part
    /// of the command line or the published schema.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(extend("x-teapot-internal" = true))]
    pub ids: Vec<u64>,
    /// The TUI's own attach fence; not part of the command line or the
    /// published schema.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(extend("x-teapot-internal" = true))]
    pub fence: Option<String>,
}

/// Attach protocol capability probe, carried in the existing fence argument.
pub const ATTACH_CAPABILITY: &str = "teapot-attach-capability-v1";
/// Advice returned with the attach probe when batched changes are supported.
pub const ATTACH_BATCH_CAPABILITY: &str = "attach-change-batches-v1";

/// What an empty argument object deserializes to (`limit` 50, not 0): a
/// client that builds its call with `..Default::default()` sends arguments
/// the command accepts (bn-35lx: the TUI's hidden-noise count was refused
/// with `--limit must be 1 to 1000` and never shown).
impl Default for FlowsListArgs {
    fn default() -> Self {
        Self {
            filter: Vec::new(),
            sort: SortBy::default(),
            order: Order::default(),
            limit: default_list_limit(),
            after: None,
            count: false,
            fields: Vec::new(),
            ids: Vec::new(),
            fence: None,
        }
    }
}

#[cfg(test)]
mod list_args_tests {
    use super::FlowsListArgs;

    #[test]
    fn the_default_is_what_an_empty_object_deserializes_to() {
        let empty: FlowsListArgs = serde_json::from_str("{}").expect("empty args");
        assert_eq!(
            serde_json::to_value(FlowsListArgs::default()).expect("json"),
            serde_json::to_value(empty).expect("json")
        );
        assert_eq!(FlowsListArgs::default().limit, 50);
    }
}

/// One flow in a list: what `flows list` and `flows tail` print.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FlowRow {
    /// Flow ID.
    pub id: u64,
    /// Request method.
    pub method: Option<String>,
    /// Destination host.
    pub host: Option<String>,
    /// Request path, without the query.
    pub path: Option<String>,
    /// The GraphQL operation of the request body, when it is a GraphQL
    /// request: the type and name (`mutation Login`), the type alone for an
    /// unnamed operation (`query`), the name alone for a persisted query.
    /// Null for every other flow, and for a request with no stored body to
    /// read (a flow still being sent, a body over 64 KiB). Read from the
    /// stored bytes, never from the response. Filter with `graphql:`.
    #[serde(default)]
    pub graphql: Option<String>,
    /// Response status.
    pub status: Option<u16>,
    /// Response body size, display form (`1.2kb`), for the text columns.
    /// Machine readers use `length` (bytes).
    pub size: Option<String>,
    /// Short response type, display form (`json`, `html`, `png`), for the
    /// text columns. Machine readers use `content_type`.
    #[serde(rename = "type")]
    pub kind: Option<String>,
    /// Response time, display form (`83ms`, `30s`), for the text columns.
    /// Machine readers use `time_ms`.
    pub time: Option<String>,
    /// Response body size in bytes (the machine form of `size`).
    pub length: Option<u64>,
    /// Response time in milliseconds (the machine form of `time`).
    pub time_ms: Option<u64>,
    /// `live`, `complete`, `error`, `passthrough`, `malformed`,
    /// `interrupted` or `intercepted`.
    pub state: String,
    /// `http` or `https`.
    pub scheme: Option<String>,
    /// Destination port.
    pub port: Option<u16>,
    /// Request query string.
    pub query: Option<String>,
    /// Response media type, lower case.
    pub content_type: Option<String>,
    /// Request body size in bytes.
    pub request_length: Option<u64>,
    /// When the request started (RFC 3339).
    pub started_at: String,
    /// Why the flow failed.
    pub error: Option<String>,
    /// The refusal code when teapot refused to send this flow (for example
    /// `browser-own-traffic`, `address-not-listed`); null for every other
    /// flow. A refused flow has state `error`, no status and no response.
    /// Filter them with `is:refused`.
    #[serde(default)]
    pub refused: Option<String>,
    /// A WebSocket flow.
    pub websocket: bool,
    /// Recorded request protocol: `h1`, `h2`, `ws`, or null when unknown.
    #[serde(default)]
    pub proto: Option<FlowProtocol>,
    /// The flow this one was derived from (a replay).
    pub parent: Option<u64>,
    /// How the flow came to be: `proxy`, `replay`, `requests-send` and so on
    /// (the provenance origin).
    #[serde(default)]
    pub origin: String,
    /// In scope, by the same test as `in:scope` (the connection and
    /// destination, not only the Host header). Absent when no scope is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_scope: Option<bool>,
    /// The noise class given at capture: `none`, `static` (images, fonts,
    /// stylesheets, media), `telemetry` (analytics and ad beacons) or
    /// `browser` (the browser's own background services). Filter with
    /// `noise:` and `is:noise`.
    #[serde(default)]
    pub noise: teapot_core::noise::NoiseClass,
    /// True when an open lead was raised on this flow (a dismissed or
    /// promoted lead does not count), as of the read that made the row. The
    /// text columns do not show it; the TUI draws the lead marker from it.
    /// See `teapot leads list`.
    #[serde(default)]
    pub has_lead: bool,
}

impl FlowRow {
    /// True while the flow can still change: `live` or `intercepted`.
    #[must_use]
    pub fn in_flight(&self) -> bool {
        matches!(self.state.as_str(), "live" | "intercepted")
    }

    /// The row's value for `sort`: the flow ID, status, size in bytes or time
    /// in milliseconds. `None` for a final flow without the value.
    fn sort_value(&self, sort: SortBy) -> Option<u64> {
        match sort {
            SortBy::Id => Some(self.id),
            SortBy::Time => self.time_ms,
            SortBy::Size => self.length,
            SortBy::Status => self.status.map(u64::from),
        }
    }
}

/// The order of `flows list --sort SORT --order ORDER`, for rows held in
/// memory (bn-1y28): the TUI's flow table sorts with it, so the two agree.
///
/// By id, the IDs. By time, size or status: a flow in flight (`live` or
/// `intercepted`) comes after every final flow, in either order, by id (its
/// value can still change); a final flow without the value comes before every
/// one with it, oldest first, and after them newest first; equal values are
/// ordered by id. `Newest` is the whole order reversed, except that flows in
/// flight stay last. The store sorts the same way in SQL
/// (`teapot_store::query::SortKey`); a test in `teapot-engine` pins the two to
/// each other.
#[must_use]
pub fn compare_rows(sort: SortBy, order: Order, a: &FlowRow, b: &FlowRow) -> std::cmp::Ordering {
    let ascending = if sort == SortBy::Id {
        a.id.cmp(&b.id)
    } else {
        match (a.in_flight(), b.in_flight()) {
            (false, true) => return std::cmp::Ordering::Less,
            (true, false) => return std::cmp::Ordering::Greater,
            (true, true) => a.id.cmp(&b.id),
            (false, false) => a
                .sort_value(sort)
                .cmp(&b.sort_value(sort))
                .then(a.id.cmp(&b.id)),
        }
    };
    match order {
        Order::Oldest => ascending,
        Order::Newest => ascending.reverse(),
    }
}

/// How many flows match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FlowCount {
    /// Matches found: the exact count when `complete`, else a lower bound.
    pub matched: u64,
    /// No more than this many match.
    pub at_most: u64,
    /// Every candidate was checked.
    pub complete: bool,
}

/// What `flows list` returns: rows, or with `--count` the count.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(untagged)]
pub enum FlowsListed {
    /// The page of rows, in order.
    Rows(Vec<FlowRow>),
    /// `--count`.
    Count(FlowCount),
}

/// `teapot flows list`.
#[derive(Debug)]
pub struct FlowsList;

impl Command for FlowsList {
    type Args = FlowsListArgs;
    type Output = FlowsListed;
    const SPEC: CommandSpec = CommandSpec::new("flows.list", "List captured flows", "flows")
        .about(
            "Lists the project's flows, newest first, filtered by the filter language. Pages are cut by a keyset cursor: the `next-page` advice gives \
             the cursor and the command for the next page. Paging by ID (the default) \
             visits every matching flow once even while flows are being captured. With \
             `--sort time|size|status`, flows still in flight (live or intercepted) come \
             last, by ID, in either order: paging lists no flow twice and every flow \
             that did not end meanwhile once, but a flow that ends while you page moves \
             to its final place and is missed if the pages already passed it. Filters on bodies \
             and other terms the index cannot answer are checked flow by flow; that \
             work is bounded per call, and when it stops early the reply says so \
             (`scan-stopped`) with the command that continues. Text shows the columns \
             of `--fields` (default: id method host path status size type time refused); \
             --json has every field. Use `--fields id,proto` to show the protocol in text. \
             With the engine running, the list first waits \
             (at most one store batch) for what the engine has already captured, so a \
             flow whose client has its answer is there; one still in flight shows as \
             `state:live`. Read-only; works with no engine running.\n\n\
             Filter grammar: terms separated by a space must all match; `or`, `not` (or a \
             leading `-`) and parentheses combine them; a bare word or \"quoted phrase\" \
             searches the URL, headers and bodies; `field:value` tests one field; \
             `field~/regex/i` is a regular expression (`i`: ignore case). Fields: host, \
             status, method, path, url, scheme, port, type, size, req.size, res.size, time, \
             header, req.header, res.header, body, req.body, res.body, is, has, state, proto, noise, \
             tag, session, in. `host:example.com` includes its subdomains. `path:/admin` is a \
             prefix on a segment boundary (/admin, /admin/x; not /administrator) and \
             `path:/api/*` is a glob over the whole path. A URL with nothing after the \
             host has the path `/` (`*` for OPTIONS), never an empty one: write \
             `path~/^\\/$/`, not `path~/^$/`. `status:` is the HTTP status \
             (`404`, `5xx`, `>=400`), never the flow's state: use `state:` (live, \
             intercepted, complete, error, passthrough, malformed, interrupted). \
             `proto:h1` matches HTTP/1.0 and HTTP/1.1, `proto:h2` HTTP/2, and \
             `proto:ws` recorded WebSocket upgrades. Upgraded flows match `proto:ws` only. \
             `is:` takes intercepted, replay, websocket, error, refused, noise, tls, \
             challenge (a bot-protection challenge, tagged `challenge`); \
             `has:` takes finding, response, body, cookie. `tag:` takes a tag name or glob: \
             the browser's own service calls that teapot refused carry `tag:browser-own`; \
             every refused flow, with its code in the `refused` field, matches \
             `is:refused`. Sizes take kb/mb, times take ms/s (`size:>1mb time:>2s`).\n\n\
             Noise: every flow has a noise class, given when it was captured: `static` \
             (images, fonts, stylesheets and media, by content type or file extension; a \
             script is never static), `telemetry` (analytics and ad beacons), `browser` \
             (the browser's own updates, Safe Browsing, connectivity and captive-portal \
             checks), or `none`. `noise:none`, `noise:static`, `noise:telemetry`, \
             `noise:browser` and `noise:any` (every class but `none`, the same as \
             `is:noise`) filter on it; `--fields noise` shows it. This command never \
             hides noise: every flow is listed, and when some of the rows shown are \
             noise an advice line (`noise-shown`) gives how many and the command that \
             leaves them out. (The TUI hides noise by default.) Traffic to a host in \
             scope is never noise, except static assets (a stylesheet of the target \
             is `static`). The bundled list can be extended and overridden in \
             `config.toml` (`[noise] extra`, `never`; read when the engine starts). \
             An `extra` rule for the path `/` also covers a URL with nothing after the \
             host; to keep those requests visible, leave `/` out of the rule. A \
             flow captured before noise classes existed (project schema 3) has no class \
             until the engine first starts over the project: it classifies each such flow \
             once, with the `[noise]` and scope of that start, and until then the flow \
             reads as `none`. Stored classes are not recomputed when the config or scope \
             changes later.",
        )
        .args(&[
            ArgHint::positional("filter").value_name("FILTER").also_flag().redact(Redaction::Filter),
            ArgHint::flag("limit").short('n'),
            ArgHint::flag("after").value_name("CURSOR"),
        ])
        .columns(LIST_COLUMNS)
        .examples(&[
            Example::new(
                "Server errors from one API",
                "teapot flows list host:api.example.com status:5xx --limit 2",
            )
            .output(
                "412  POST  api.example.com  /v1/orders       500  1.2kb  json  83ms  -\n\
                 398  GET   api.example.com  /v1/users/17     502  0      -     30s   -\n\
                 Next: teapot flows show 412",
            ),
            Example::new("The slowest flows", "teapot flows list --sort time"),
            Example::new("Flows teapot refused to send", "teapot flows list is:refused"),
            Example::new("The browser's own refused calls", "teapot flows list tag:browser-own"),
            Example::new("Flows still in flight", "teapot flows list state:live"),
            Example::new(
                "List HTTP/2 flows and their protocol",
                "teapot flows list proto:h2 --fields id,proto,host,path",
            ),
            Example::new(
                "The first complete flow (skips error flows)",
                "teapot flows list state:complete --order oldest --limit 1",
            ),
            Example::new("How many flows logged in", "teapot flows list path:/login --count"),
            Example::new(
                "Pick the columns",
                "teapot flows list --fields id,status,path,time_ms",
            ),
        ])
        .workflow(&[
            Example::new("Find the flows", "teapot flows list status:5xx --json").output(
                r#"{"flows":[{"id":412,"method":"POST","host":"api.example.com","path":"/v1/orders","status":500,...}],"advice":[{"level":"info","type":"next-page","message":"after 412","command":"teapot flows list status:5xx --after 412"},...]}"#,
            ),
            Example::new("Look at one", "teapot flows show 412 --json"),
            Example::new("Next page", "teapot flows list status:5xx --after 412 --json"),
        ]);
}

/// Which parts of a flow `flows show` returns.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum Part {
    /// Summary, both heads and both bodies.
    #[default]
    All,
    /// Summary, the request head and body.
    Request,
    /// Summary, the response head and body.
    Response,
    /// Summary and both heads, no bodies.
    Headers,
    /// Summary and both bodies, no heads.
    Body,
}

const fn default_max_body() -> u64 {
    DEFAULT_MAX_BODY
}

/// Arguments of `teapot flows show`.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct FlowsShowArgs {
    /// The flow: an ID, `@last`, `@-n` or `@sel`.
    pub flow: String,
    /// `all` (default), `request`, `response`, `headers` or `body`.
    #[serde(default)]
    pub part: Part,
    /// Bodies as stored, without undoing their `Content-Encoding`
    /// (default: decoded). Terminal escaping is a separate matter: the
    /// global `--raw` turns it off.
    #[serde(default)]
    pub stored: bool,
    /// Most bytes of each body, up to 1048576; a longer body is cut and the
    /// reply gives the command for more.
    #[serde(default = "default_max_body")]
    pub max_body: u64,
    /// Include binary bodies, as base64 (default: described, not included).
    #[serde(default)]
    pub binary: bool,
    /// Skip this many bytes of each body (of the decoded body, unless
    /// --stored) before the first one included: read a long body a window
    /// of --max-body bytes at a time. With an offset no body is whole.
    #[serde(default)]
    pub offset: u64,
    /// Include every body as base64, text or binary, for a byte view (the
    /// TUI's hex view and long bodies). Implies --binary.
    #[serde(default)]
    pub base64: bool,
}

/// What `flows show` knows about one body, whether or not it is included.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct BodyInfo {
    /// What the bytes are: `json`, `html`, `text`, `image`, `binary`, ...
    pub kind: String,
    /// The `Content-Type` header, if any.
    pub content_type: Option<String>,
    /// Bytes captured (as stored, content coding kept).
    pub captured: u64,
    /// Bytes the peer sent, when teapot saw them all go by.
    pub observed: Option<u64>,
    /// Bytes included in the reply (of the decoded body, unless `--stored`).
    pub shown: u64,
    /// `complete`, `truncated` (the capture cap cut it), `interrupted` (it
    /// ended early), `partial` (still arriving: what was stored so far),
    /// `missing` (the request's head announces a body that is not stored, as
    /// in an import without it) or `none` (no body was captured: see
    /// `omitted`).
    pub capture: String,
    /// `as-stored`, `decoded` (with the codings, as `decoded:gzip`),
    /// `decode-stopped:<why>` or `unsupported:<why>`.
    pub decoding: String,
    /// True only when the included bytes are the whole body: captured whole,
    /// decoded whole, and not cut by `--max-body`. Never true for a body
    /// that is not included.
    pub whole: bool,
    /// The body is binary (not text in any charset).
    pub binary: bool,
    /// Why the body's bytes are not included, when they are not.
    pub omitted: Option<String>,
    /// The command that shows more of it, when there is more to see.
    pub rest: Option<crate::registry::CommandLine>,
}

/// What relationship a displayed request has to bytes on an HTTP connection.
///
/// Alternate transports may rebuild a checked request with a private HTTP
/// stack. In that case teapot retains the useful logical form but cannot
/// claim that its spelling, header order, or framing is what the peer saw.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RequestRepresentation {
    /// The producer did not provide enough evidence to classify the form.
    #[default]
    Unknown,
    /// A request form derived from the physical upstream connection rather
    /// than synthesized by an alternate transport.
    PhysicalUpstream,
    /// The authorized request used to build an alternate upstream
    /// transaction; its physical upstream representation is unavailable.
    LogicalChecked,
    /// Input assembled by a command before session and backend processing.
    CommandInput,
    /// The request as received from the downstream client.
    ClientReceived,
}

/// `flows show`: one flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct FlowDetail {
    /// Flow ID: the flow the `flow` argument named, after any selector was
    /// resolved.
    pub id: u64,
    /// The selector as given (`@last`, `@-2`, `@sel` or `@sel:<client>`),
    /// when it was not a plain ID; absent for a plain ID. With `id`, this is
    /// where a caller reads which flow a selector named. The advice says the
    /// same in words (`resolved` for `@last` and `@-n`, `selector-resolved`
    /// for `@sel`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    /// Flow state.
    pub state: String,
    /// What produced the flow (`proxy`, `replay`, ...).
    pub origin: String,
    /// HTTP version on the recorded request leg, including the handshake of
    /// a WebSocket flow, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_version: Option<FlowHttpVersion>,
    /// HTTP/2 stream ID on that leg, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub h2_stream: Option<u32>,
    /// The flow this one was derived from: the original flow of a replay,
    /// the first send of a retry, or the request that a redirect hop
    /// followed. Null when the flow was not derived from another flow, such
    /// as a captured flow or a macro step (built from its macro file).
    #[serde(default)]
    pub parent: Option<u64>,
    /// The flow that a job sent as a second try because the outcome of this
    /// flow was unknown (that flow is tagged `retry:outcome-unknown`). Null
    /// when this flow was not sent again.
    #[serde(default)]
    pub retried_as: Option<u64>,
    /// The `retried_as` link in words for text output (`sent again as flow
    /// 224 (retry:outcome-unknown)`). Null when this flow was not sent
    /// again.
    #[serde(default)]
    pub sent_again: Option<String>,
    /// Request method.
    pub method: Option<String>,
    /// The request URL.
    pub url: Option<String>,
    /// Response status.
    pub status: Option<u16>,
    /// Response reason phrase; for a flow teapot refused to send (no
    /// response), the refusal code.
    pub reason: Option<String>,
    /// The refusal code when teapot refused to send this flow; null
    /// otherwise.
    #[serde(default)]
    pub refused: Option<String>,
    /// When the request started (RFC 3339).
    pub started_at: String,
    /// Request start to response end, in milliseconds.
    pub time_ms: Option<u64>,
    /// Why the flow failed.
    pub error: Option<String>,
    /// Tags.
    pub tags: Vec<String>,
    /// The flow's note (`flows note`), when it has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// WebSocket messages captured, for a WebSocket flow.
    pub websocket_messages: Option<u64>,
    /// The request line and headers as received, one per line.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_head: Option<String>,
    /// The request body as text, when it is text and included.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body: Option<String>,
    /// The request body as base64, when binary and `--binary` was given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body_base64: Option<String>,
    /// About the request body: present whenever bodies were asked for;
    /// `captured` is 0 and `omitted` says why when there is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body_info: Option<BodyInfo>,
    /// The captured upstream status line and headers, one per line. This may
    /// be parsed/rebuilt rather than physical origin evidence; see
    /// `response_representation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_head: Option<String>,
    /// The captured upstream response body as text, when it is text and
    /// included. See `response_representation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_body: Option<String>,
    /// The captured upstream response body as base64, when binary and
    /// `--binary` was given. See `response_representation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_body_base64: Option<String>,
    /// About the captured upstream response body: present whenever bodies
    /// were asked for; `captured` is 0 and `omitted` says why when there is
    /// none. See `response_representation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_body_info: Option<BodyInfo>,
    /// Whether the `response_*` fields are physical upstream evidence or a
    /// parsed/rebuilt logical response. Missing from an older response means
    /// unknown, not physical.
    #[serde(default, skip_serializing_if = "ResponseRepresentation::is_unknown")]
    pub response_representation: ResponseRepresentation,
    /// `relayed` (from a client, changed by nothing) or `originated` (sent
    /// on teapot's account, or a relayed request teapot edited).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<String>,
    /// The captured sent request line and headers, when they differ from what
    /// the client sent (the next-hop rewrite, or an edit). This can be a
    /// logical form; see `request_sent_representation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_sent_head: Option<String>,
    /// Whether the `request_sent_*` fields describe a physical upstream request or a
    /// logical checked request whose alternate transport representation is
    /// unavailable. Missing from an older response means unknown, not
    /// physical.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_sent_representation: Option<RequestRepresentation>,
    /// The captured sent request body as text, when it differs from the
    /// client's. This can be a logical form; see
    /// `request_sent_representation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_sent_body: Option<String>,
    /// The captured sent request body as base64, when it differs from the
    /// client's and is binary with `--binary` (or with `--base64`). This can
    /// be a logical form; see `request_sent_representation`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_sent_body_base64: Option<String>,
    /// About the captured sent request body, when it differs from the
    /// client's, or when capture did not record the sent body. This can be a
    /// logical form; see `request_sent_representation`. A complete,
    /// zero-length body records removal; `unknown` with `whole: false` means
    /// the sent body is unavailable. An absent field means unchanged or
    /// bodies were not requested.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_sent_body_info: Option<BodyInfo>,
    /// The status line and headers as written to the client, when they differ
    /// from the captured upstream form (an edit).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_sent_head: Option<String>,
    /// The response body as written to the client, as text, when it differs
    /// from the captured upstream form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_sent_body: Option<String>,
    /// The response body as written to the client, as base64, when it differs
    /// from the captured upstream form and is binary with `--binary` (or with
    /// `--base64`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_sent_body_base64: Option<String>,
    /// About the response body as written to the client, when it differs from
    /// the captured upstream form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_sent_body_info: Option<BodyInfo>,
    /// When the flow looks like a login (a password-like field, or
    /// a credential field whose response sets a session cookie or returns a
    /// token), the command that shows what capturing it as a session would
    /// store. By flow ID only; no value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub login: Option<crate::registry::CommandLine>,
    /// JWTs found in the headers shown (`Authorization: Bearer`, `Cookie`,
    /// `Set-Cookie`, or a header that is one token), decoded for reading.
    /// Never verified: any party can write any claim. Only what
    /// the stored head already holds is decoded; the signature is not shown,
    /// only its size. Absent when headers were not asked for or none holds a
    /// token.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub jwts: Vec<HeaderJwt>,
    /// JWTs found in the same places whose header or claims the token
    /// reader refuses (a key twice, nesting too deep; the refusal of `token
    /// decode`): listed with the reason, never decoded, never dropped.
    /// Absent when there are none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refused_jwts: Vec<RefusedJwt>,
}

/// A JWT found in a header or cookie of a flow that is not decoded: the
/// token reader refuses its header or claims. No value of it is shown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct RefusedJwt {
    /// Where it was: `request header authorization`,
    /// `request cookie session`, `response set-cookie sid`.
    pub at: String,
    /// The reason `token decode` gives: `duplicate-key`, `too-deep`.
    pub reason: String,
    /// What is wrong, in `token decode`'s words: `the token's payload has a
    /// duplicate key in an object`.
    pub message: String,
}

/// A JWT found in a header or cookie of a flow, decoded and not verified.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct HeaderJwt {
    /// Where it was: `request header authorization`,
    /// `request cookie session`, `response set-cookie sid`.
    pub at: String,
    /// The token's header (a JSON object).
    pub header: serde_json::Value,
    /// The token's claims (a JSON object). Unverified.
    pub claims: serde_json::Value,
    /// `alg`, `typ`, expiry and the signature's size.
    pub summary: super::decode::JwtSummary,
    /// True when `exp` was past at the time the request started, false when
    /// not, null without an `exp`.
    pub expired_when_sent: Option<bool>,
    /// Always says the token is decoded, not verified.
    pub note: String,
}

#[cfg(test)]
mod flow_detail_tests {
    use serde_json::json;

    use super::{FlowDetail, ResponseRepresentation};

    #[test]
    fn old_json_without_response_representation_degrades_to_unknown() {
        let old = json!({
            "id": 7,
            "state": "complete",
            "origin": "proxy",
            "method": "GET",
            "url": "https://app.example.test/",
            "status": 200,
            "reason": "OK",
            "started_at": "2026-11-25T10:00:00Z",
            "time_ms": 4,
            "error": null,
            "tags": [],
            "websocket_messages": null
        });
        let detail: FlowDetail = serde_json::from_value(old).expect("old flows.show reply");
        assert_eq!(
            detail.response_representation,
            ResponseRepresentation::Unknown
        );
    }
}

/// The fields of [`FlowDetail`] text shows, in order; the `*_info` objects
/// are summed up in advice lines instead.
pub const SHOW_COLUMNS: &[&str] = &[
    "id",
    "selector",
    "state",
    "parent",
    "method",
    "url",
    "http_version",
    "h2_stream",
    "status",
    "reason",
    "refused",
    "time_ms",
    "error",
    "sent_again",
    "tags",
    "note",
    "request_head",
    "request_body",
    "request_body_base64",
    "request_sent_head",
    "request_sent_body",
    "request_sent_body_base64",
    "response_head",
    "response_body",
    "response_body_base64",
    "response_sent_head",
    "response_sent_body",
    "response_sent_body_base64",
];

/// `teapot flows show <flow>`.
#[derive(Debug)]
pub struct FlowsShow;

impl Command for FlowsShow {
    type Args = FlowsShowArgs;
    type Output = FlowDetail;
    const SPEC: CommandSpec = CommandSpec::new("flows.show", "Show one flow", "flow")
        .about(
            "Shows a flow's summary, heads and bodies. The summary includes the recorded \
             request's HTTP version and HTTP/2 stream ID when known. Bodies are decoded (gzip, br, \
             zstd, deflate) unless --stored, and cut at --max-body bytes: a cut, \
             capped or interrupted body is never presented as whole (`whole` is \
             false, a warning says why, and `rest` gives the command for more). \
             Binary bodies are described, not printed, unless --binary (base64). \
             `response_representation` says whether the captured response is physical \
             upstream evidence or a parsed/rebuilt logical response whose origin wire \
             form is unavailable. When teapot changed a message before passing it on (an intercept edit, a \
             rule), `request_body` is what the client sent and `request_sent_body` is the \
             captured sent form (`request_sent_representation` says whether it is physical \
             upstream request or only the logical checked request; `response_sent_body`: what the client received), and \
             a note says so; the captured sent heads (`request_sent_head`, \
             `response_sent_head`) are shown when they differ too. Captured data is escaped in text output unless the \
             global --raw is given. Read-only; works with no engine running.",
        )
        .args(&[ArgHint::positional("flow").flow().value_name("FLOW")])
        .columns(SHOW_COLUMNS)
        .examples(&[
            Example::new("One flow", "teapot flows show 412"),
            Example::new("The newest flow's response", "teapot flows show @last --part response"),
            Example::new("Headers only", "teapot flows show @-2 --part headers"),
            Example::new("More of a long body", "teapot flows show 412 --max-body 1048576"),
            Example::new("A binary body, as base64", "teapot flows show 412 --binary --json"),
            Example::new(
                "The second MiB of a long body",
                "teapot flows show 412 --part response --offset 1048576 --max-body 1048576",
            ),
        ])
        .workflow(&[
            Example::new("Find it", "teapot flows list status:5xx"),
            Example::new("Read it", "teapot flows show 412 --json").output(
                r#"{"flow":{"id":412,"state":"complete","method":"POST","url":"https://api.example.com/v1/orders","status":500,...,"response_body":"{\"error\":\"...\"}","response_body_info":{"kind":"json","whole":true,...}},"advice":[...]}"#,
            ),
            Example::new(
                "Take it elsewhere, redacted (--as curl keeps credentials)",
                "teapot flows export 412 --as har",
            ),
        ]);
}

const fn default_true() -> bool {
    true
}

/// Arguments of `teapot flows tail`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent wire flags retain their existing defaults"
)]
pub struct FlowsTailArgs {
    /// Filter terms; only finished flows that match are sent.
    #[serde(default)]
    pub filter: Vec<String>,
    /// Send the finished flows after this flow ID first (at most 1000), then
    /// the new ones. `0` replays from the first flow.
    #[serde(default)]
    pub since: Option<String>,
    /// Stop after this many flows.
    #[serde(default)]
    pub max: Option<u64>,
    /// Columns to show in text (the global `--fields`).
    #[serde(default)]
    pub fields: Vec<String>,
    /// Re-read flows a slow reader missed from the store (default on); off,
    /// only the gap is reported.
    #[serde(default = "default_true")]
    pub recover: bool,
    /// Also send an `intercept` item each time a flow is paused or leaves the
    /// intercept queue, and at the start one `held` item for each flow
    /// already paused (default off, so existing readers see only `flow` and
    /// `gap` items).
    #[serde(default)]
    pub intercept: bool,
    /// The TUI's own subscription: a ready barrier and current-row changes;
    /// not part of the command line or the published schema.
    #[serde(default)]
    #[schemars(extend("x-teapot-internal" = true))]
    pub watch_changes: bool,
    /// With `watch_changes`, `changes` items instead of single `change`
    /// items; not part of the command line or the published schema.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(extend("x-teapot-internal" = true))]
    pub batch_changes: bool,
}

/// Maximum number of flow IDs in one attach change item.
pub const MAX_CHANGE_BATCH: usize = 256;

/// One streamed item of `flows tail`. The tag is `item` (`flow`, `gap`,
/// `lead`, `advice`, or with `--intercept` also `intercept`), not `type`, because a flow
/// row has a `type` column.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(tag = "item", rename_all = "kebab-case")]
pub enum TailItem {
    /// A finished flow that matches.
    Flow(Box<FlowRow>),
    /// Flows this stream could not send: the tail fell behind the engine
    /// and the flows were not re-read. Read them with `command`.
    Gap(TailGap),
    /// The intercept queue changed (only with `--intercept`): a notice, not
    /// the queue. Read `intercept queue list` for the queue now; never
    /// carries a paused message's head or body.
    Intercept(TailIntercept),
    /// bn-2nmj: a flow's lead mark changed after its row was sent (a lead
    /// was raised on it, or dismissed or promoted). Not a row: it says only
    /// the one field, for a reader that holds the row; `flows tail` prints
    /// nothing for it in text.
    Lead(TailLead),
    /// bn-oy72: advice about a flow just sent, as a command's advice entry
    /// (`level`, `type`, `message`, `command`). Today only
    /// `session-offer`: an in-scope login or bearer token no session holds,
    /// with the command that saves it; each once per tail. Text prints it
    /// as an advice line.
    Advice(crate::registry::Advice),
    /// The subscriber is registered; snapshot pages may now begin.
    Ready { watermark: u64 },
    /// A committed change; re-read the flow to obtain its current row.
    Change { seq: u64, flow: u64 },
    /// Committed keys from the same writer event, before the next fence.
    /// Only sent when the socket client requests batched changes.
    Changes {
        seq: u64,
        #[schemars(length(min = 1, max = MAX_CHANGE_BATCH))]
        flows: Vec<u64>,
    },
    /// The writer has passed the named attach fence.
    Fence { seq: u64, token: String },
}

/// A `lead` item of `flows tail` (bn-2nmj): flow `flow` now has, or no
/// longer has, an open lead (the row's `has_lead`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TailLead {
    /// The flow.
    pub flow: u64,
    /// True when an open lead was raised on it, as of this item.
    pub has_lead: bool,
}

/// An `intercept` item of `flows tail --intercept`.
///
/// Sent when the engine's intercept queue holds a flow or lets one go. It
/// is a hint to re-read: a reader that falls behind may miss some (the
/// socket's gap frame says so), so the queue itself (`intercept queue list`)
/// is the truth. A `held` item comes after the store shows the flow in state
/// `intercepted`, so `flows show <flow>` works on it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TailIntercept {
    /// The paused flow's number in the queue (`intercept queue show <hold>`);
    /// null for `missed`.
    pub hold: Option<u64>,
    /// The stored flow, when it is captured.
    pub flow: Option<u64>,
    /// `held` (it was paused), `released` (it left the queue), or `missed`
    /// (this reader fell behind and engine events were dropped, some of which
    /// may have been queue changes: re-read the queue).
    pub change: String,
    /// For `held`: which message is paused, `request` or `response`.
    pub direction: Option<String>,
    /// For `released`: why (`forwarded`, `edited`, `dropped`, `timed-out`,
    /// `client-gone`, `ended`, `browser-sandbox-unverified`).
    pub release: Option<String>,
    /// For `held`: the paused flow's row (state `intercepted`), when it is
    /// stored and matches the tail's filter. A summary like a `flow` item's;
    /// the flow is not finished, and a `flow` item follows when it is.
    pub row: Option<Box<FlowRow>>,
}

/// A gap in `flows tail`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TailGap {
    /// Events missed.
    pub missed: u64,
    /// Lowest flow ID they were about, if any.
    pub first: Option<u64>,
    /// Highest flow ID they were about, if any.
    pub last: Option<u64>,
    /// The command that lists them.
    pub command: Option<crate::registry::CommandLine>,
    /// The filter in `command` was recorded (user information or a
    /// secret value masked): it is not the call as typed, so `command` is
    /// absent.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub command_redacted: bool,
}

/// How a `flows tail` ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct TailEnd {
    /// Flows a gap made the stream re-read from the store and send again
    /// (there is no count of flows sent: the control socket may drop an item
    /// for a slow reader and cannot say so, so such a count would be a guess;
    /// count the items you read, and use `last` to carry on).
    pub recovered: u64,
    /// Gaps reported to the client without recovery.
    pub gaps: u64,
    /// `engine-stopped`, `max-reached` or `client-gone`.
    pub ended: String,
    /// The highest flow ID seen: `--since` this to carry on.
    pub last: Option<u64>,
}

/// `teapot flows tail`.
#[derive(Debug)]
pub struct FlowsTail;

impl Command for FlowsTail {
    type Args = FlowsTailArgs;
    type Output = TailEnd;
    const SPEC: CommandSpec = CommandSpec::new(
        "flows.tail",
        "Stream flows as they finish",
        "tail",
    )
    .needs_engine(
        "follows flows as the engine captures them (flows list shows what is stored)",
    )
    .about(
        "Streams each flow when it finishes, one line (or one JSON object) per flow, \
         until the engine stops or --max flows were handed to the reader. The filter is checked \
         against the stored flow, so `flows show` works on every flow it names. A \
         reader that falls behind never slows the proxy: missed flows are re-read \
         from the store, and what cannot be re-read is reported as a `gap` item with \
         the command that lists it. With --intercept, an `intercept` item also says \
         each time a flow is paused (`change` held, with its row in state intercepted) \
         or leaves the intercept queue (`change` released): a notice to re-read \
         `intercept queue list`, never the paused message itself. Without --since the \
         tail starts at the moment it subscribes: a flow that finished just before is \
         not sent (it is in `flows list`); with --since it is replayed from the store \
         and sent once. Needs a running engine.",
    )
    .args(&[
        ArgHint::positional("filter").value_name("FILTER").redact(Redaction::Filter),
        ArgHint::flag("since").value_name("ID"),
    ])
    .columns(LIST_COLUMNS)
    .examples(&[
        Example::new("Everything, as it happens", "teapot flows tail"),
        Example::new("Only errors from one host", "teapot flows tail host:api.example.com status:5xx"),
        Example::new("Carry on after flow 412", "teapot flows tail --since 412"),
        Example::new("The next ten flows, as JSON Lines", "teapot flows tail --max 10 --json"),
        Example::new(
            "Flows, and each pause and release in the intercept queue",
            "teapot flows tail --intercept --json",
        ),
    ])
    .workflow(&[
        Example::new("Start the engine", "teapot proxy start --detach"),
        Example::new("Watch", "teapot flows tail --json").output(
            r#"{"type":"flow","id":431,"method":"GET","host":"app.example.test","path":"/","status":200,...}"#,
        ),
        Example::new("Look at one", "teapot flows show 431"),
    ]);
}

impl Streaming for FlowsTail {
    type Item = TailItem;
}

/// A format `flows export` writes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ExportFormat {
    /// HTTP Archive 1.2 (JSON), redacted by default: for sharing.
    #[default]
    Har,
    /// `curl` command lines, complete (never redacted: credentials kept):
    /// for running again.
    Curl,
    /// `HTTPie` command lines, complete (never redacted: credentials kept).
    Httpie,
    /// The captured bytes of one message, complete (never redacted).
    Raw,
}

/// Which message `--as raw` writes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ExportPart {
    /// The physically captured upstream request, else the client-received
    /// request. Refused when an alternate transport did not expose physical
    /// upstream bytes.
    #[default]
    Request,
    /// The request as the client sent it.
    RequestReceived,
    /// The physically captured upstream response. Refused when an alternate
    /// transport exposed only a parsed/rebuilt response or the stored
    /// representation is unknown.
    Response,
    /// The response as written to the client.
    ResponseSent,
}

const fn default_export_limit() -> u32 {
    DEFAULT_EXPORT_LIMIT
}

/// Arguments of `teapot flows export`.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
pub struct FlowsExportArgs {
    /// Flows: IDs, `@last`, `@-n` and `@sel`; or filter terms, which export the
    /// matching flows, newest first, at most --limit.
    #[serde(default)]
    pub flows: Vec<String>,
    /// Export every flow in the project (newest first, at most --limit)
    /// instead of naming flows or a filter.
    #[serde(default)]
    pub all: bool,
    /// `har` (default, redacted), `curl`, `httpie` or `raw` (complete).
    #[serde(rename = "as", default)]
    pub format: ExportFormat,
    /// Write to this file (created or replaced, mode 0600) instead of
    /// standard output. A relative path is relative to where you run teapot
    /// (with an engine running, the CLI makes it absolute first).
    #[serde(default)]
    pub output: Option<String>,
    /// Do not redact: the export keeps cookies, tokens and other credentials.
    #[serde(default)]
    pub no_redact: bool,
    /// HAR only: sizes and types, no bodies.
    #[serde(default)]
    pub omit_bodies: bool,
    /// Raw only: which message.
    #[serde(default)]
    pub part: ExportPart,
    /// With a filter: most flows, 1 to 1000.
    #[serde(default = "default_export_limit")]
    pub limit: u32,
}

/// What `flows export` did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExportResult {
    /// The format.
    pub format: String,
    /// The flows exported, in order.
    pub flows: Vec<u64>,
    /// Whether credentials were redacted.
    pub redacted: bool,
    /// Bytes written.
    pub bytes: u64,
    /// The file written, with `--output`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The file's mode, with `--output`: always `0600`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// The export, without `--output`, when it is UTF-8 text. Text output
    /// prints it alone, as the file would hold it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    /// The export in base64, without `--output`, when it is not UTF-8 (a raw
    /// message with a binary body).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_base64: Option<String>,
}

/// `teapot flows export`.
#[derive(Debug)]
pub struct FlowsExport;

impl Command for FlowsExport {
    type Args = FlowsExportArgs;
    type Output = ExportResult;
    const SPEC: CommandSpec = CommandSpec::new(
        "flows.export",
        "Export flows as HAR, curl, HTTPie or raw",
        "export",
    )
    .about(
        "Writes flows for use elsewhere. Redaction by format: --as har (the \
         default) is meant to be shared, so it is redacted (cookies, authorization, \
         configured sensitive fields and URL parameters, secret formats) unless \
         --no-redact; --as curl, --as httpie and --as raw are never redacted: they \
         exist to be run again, so they keep cookies, Authorization and every other \
         credential in the selected captured form (do not paste them where others \
         read). When an alternate transport rebuilt a request, HAR has a typed \
         `logical_checked` marker and every general export notes that its physical \
         upstream representation is unavailable; raw request export refuses it. A \
         parsed/rebuilt response likewise carries a typed marker and note, and raw \
         physical-origin response export refuses it. A \
         complete export says so on standard error. With --output the file is created mode \
         0600; without it, text output prints the export alone on standard output \
         (escaped when that is a terminal) and the notes on standard error. Bodies \
         longer than 20 MB are cut, and the notes say so. Read-only; works with no \
         engine running. Name the flows by ID or selector, by a filter (see `teapot flows \
         list --help` for the grammar), or `--all`. The engine is the background process \
         `teapot proxy start` runs; a relative --output is relative to where you run \
         teapot, also when the engine writes it.",
    )
    .args(&[
        ArgHint::positional("flows").flow().value_name("FLOW|FILTER").redact(Redaction::Filter),
        ArgHint::flag("output")
            .short('o')
            .value_name("FILE")
            .hint(ValueHint::FilePath)
            .path(PathForm::File),
    ])
    .document("content")
    .examples(&[
        Example::new(
            "The newest flow as a curl command (complete: keeps credentials)",
            "teapot flows export @last --as curl",
        ),
        Example::new(
            "A redacted HAR of every login flow",
            "teapot flows export path:/login --output login.har",
        ),
        Example::new("Every flow, as a redacted HAR", "teapot flows export --all -o all.har"),
        Example::new("The raw response bytes", "teapot flows export 412 --as raw --part response -o 412.http"),
        Example::new(
            "A complete HAR (credentials included)",
            "teapot flows export 412 398 --no-redact -o full.har",
        ),
    ])
    .workflow(&[
        Example::new("Find the flow", "teapot flows list path:/login"),
        Example::new("Export it", "teapot flows export 412 --as curl --json").output(
            r#"{"export":{"format":"curl","flows":[412],"redacted":false,"bytes":187,"content":"curl ..."},"advice":[{"level":"warn","type":"not-redacted",...}]}"#,
        ),
    ]);
}
