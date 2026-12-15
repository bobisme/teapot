//! The API's JSON types, versioned under `/v1` (notes/oob-layout.md,
//! section 4). The server and the engine binding (bn-a4rr) share these
//! definitions.
//!
//! Byte fields (`head`, `body`) are standard base64, because a request can
//! carry any bytes. `method`, `target` and `host` are for display: invalid
//! UTF-8 in them is replaced, and the exact bytes are in `head` and in the
//! raw export.

use serde::{Deserialize, Serialize};

/// The path prefix of every endpoint.
pub const PREFIX: &str = "/v1";

/// `POST /v1/labels`.
pub const LABELS: &str = "/v1/labels";

/// `GET /v1/interactions`.
pub const INTERACTIONS: &str = "/v1/interactions";

/// `GET /v1/health`.
pub const HEALTH: &str = "/v1/health";

/// The response header of `GET /v1/interactions/ID/raw` that carries the
/// SHA-256 of the body, in lowercase hex.
pub const RAW_SHA256_HEADER: &str = "teapot-raw-sha256";

/// Most bytes of a label's purpose.
pub const MAX_PURPOSE: usize = 128;

/// Interactions in one page when `limit` is not given.
pub const DEFAULT_PAGE: usize = 100;

/// Most interactions in one page.
pub const MAX_PAGE: usize = 1000;

/// Most bytes of an interaction's head: past it the interaction listener
/// cuts the head (`head_truncated`). `server::Limits` uses it, and a client
/// refuses a listed head longer than this.
pub const MAX_HEAD: usize = 32 * 1024;

/// Most bytes of an interaction's body on the wire: past it the listener
/// cuts the body (`body_truncated`). The stored body (chunk framing
/// removed) is never longer.
pub const MAX_BODY: usize = 64 * 1024;

/// Most raw bytes of one interaction: its head and its body on the wire.
pub const MAX_RAW: usize = MAX_HEAD + MAX_BODY;

/// The status of `POST /v1/labels` at the store cap (`--max-store`).
///
/// Like an interaction at the cap, the label is not written and the
/// refusal is counted under the `store-bytes` limit in `/v1/health`; nothing
/// is evicted. The body is always the [`Error`] with code [`STORE_FULL`].
pub const STORE_FULL_STATUS: u16 = 507;

/// The [`Error`] code of a write refused at the store cap.
pub const STORE_FULL: &str = "store-full";

/// The body of `POST /v1/labels` (it may also be empty).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MintRequest {
    /// What the label is for: at most [`MAX_PURPOSE`] bytes, kept as data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
}

/// A minted label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Minted {
    /// The label: 26 lowercase base32 characters.
    pub label: String,
    /// The purpose given, if any.
    pub purpose: Option<String>,
    /// When it was minted (RFC 3339, UTC, microseconds).
    pub created_at: String,
    /// Its callback URLs.
    pub urls: CallbackUrls,
    /// bn-283t: the address the mint request came from, as this server saw
    /// it (the IP, no port). It is the client's own egress: a blind check
    /// never counts an interaction from it as the target's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_address: Option<String>,
}

/// Where a target sends a label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallbackUrls {
    /// `http://<public-http>/<label>/`.
    pub http: String,
    /// With `--domain` (bn-bze7): `http://<label>.<domain>[:port]/`, the
    /// port of `--public-http` (else of `--http`) unless it is 80.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// With `--https` (bn-bze7): `https://<label>.<domain>[:port]/`, the
    /// port of `--https` unless it is 443.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub https: Option<String>,
    /// With `--dns` (bn-bze7): the DNS name `<label>.<domain>`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<String>,
}

/// One recorded request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Interaction {
    /// Its id (a ULID): ids sort in arrival order.
    pub id: String,
    /// The label it carried.
    pub label: String,
    /// When its first byte arrived (RFC 3339, UTC, microseconds).
    pub received_at: String,
    /// `http`, `https` (bn-bze7) or `dns` (bn-bze7).
    pub protocol: String,
    /// The sender's address and port.
    pub source: String,
    /// The listener's address and port it arrived on.
    pub local: String,
    /// The method (for display).
    pub method: String,
    /// The request target (for display).
    pub target: String,
    /// The first `Host` header (for display), if any.
    pub host: Option<String>,
    /// The head as received, base64: at most 32 KiB.
    pub head: String,
    /// The head was longer than what was kept, or never ended.
    pub head_truncated: bool,
    /// The body, chunk framing removed, base64: at most 64 KiB on the wire.
    pub body: String,
    /// The body was longer than what was kept, or its end was not found.
    pub body_truncated: bool,
    /// Bytes in the raw export.
    pub raw_len: u64,
    /// SHA-256 of the raw export, lowercase hex.
    pub raw_sha256: String,
    /// For `https` (bn-bze7): the TLS server name the client sent, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// For `dns` (bn-bze7): the question. `method`, `target`, `head` and
    /// `body` are empty; the raw export is the DNS message as received
    /// (over TCP, without its two-byte length).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsQuestion>,
    /// What the server noticed while matching (bn-bze7): the request's path
    /// carried another label than its `Host`, and it is recorded under the
    /// `Host` label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// The question of a recorded DNS query (bn-bze7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsQuestion {
    /// The query name as received, case kept, in master-file form: a `.`
    /// or `\` in a label is escaped with `\`, any byte outside `!` to `~`
    /// is `\DDD`. The exact bytes are in the raw export.
    pub name: String,
    /// The type, as a number.
    pub qtype: u16,
    /// The type's mnemonic (`A`, `AAAA`, ...; `TYPE<n>` for the others).
    pub type_name: String,
    /// The class, as a number (1 is `IN`).
    pub qclass: u16,
    /// `udp` or `tcp`.
    pub transport: String,
}

/// One page of `GET /v1/interactions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page {
    /// Oldest first.
    pub interactions: Vec<Interaction>,
    /// Pass as `after` for the next page; `None` on the last.
    pub next_after: Option<String>,
}

/// One interaction as `GET /v1/interactions` lists it (bn-qmt1).
///
/// The [`Interaction`] fields, flat, and the fields added after it. A
/// reader that knows only [`Interaction`] (the engine binding reads
/// [`Page`]) reads the same JSON and skips the added ones.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listed {
    /// The interaction.
    #[serde(flatten)]
    pub interaction: Interaction,
    /// For `https` (bn-qmt1): no request followed. The TLS handshake
    /// carried the label in its SNI (in `sni`) and the connection ended
    /// before any request: the target refused the certificate, stalled,
    /// or closed. `received_at` is when the server read the `ClientHello`;
    /// `method`, `target`, `head`, `body` and the raw export are empty.
    /// Omitted when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub no_request: bool,
    /// The source came over TCP (bn-1at0): HTTP, HTTPS, or DNS over TCP,
    /// where the connection's handshake shows the peer receives at
    /// `source`. False for DNS over UDP: a datagram's source address is a
    /// claim, not proof, since anyone can forge it. Always sent; a listing
    /// without it (an older server) reads as false.
    #[serde(default)]
    pub source_verified: bool,
}

/// One page of `GET /v1/interactions`, as the server sends it: a [`Page`]
/// whose interactions carry the [`Listed`] fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListedPage {
    /// Oldest first.
    pub interactions: Vec<Listed>,
    /// Pass as `after` for the next page; `None` on the last.
    pub next_after: Option<String>,
}

/// `GET /v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Health {
    /// The server's clock (RFC 3339, UTC, microseconds).
    pub server_time: String,
    /// When this `serve` started.
    pub started_at: String,
    /// The bound listeners.
    pub listeners: Vec<Listener>,
    /// The base of the callback URLs.
    pub public_http: String,
    /// What the operator should fix (no `--public-http`, for one).
    pub warnings: Vec<String>,
    /// The store.
    pub store: StoreUse,
    /// Every limit, its value and how often it was reached.
    pub limits: Vec<Limit>,
    /// Requests that carried no known label (kept for the operator).
    pub unmatched: Unmatched,
    /// With `--domain` (bn-bze7): the domain, its DNS listener and the
    /// delegation check.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dns: Option<DnsHealth>,
}

/// [`Delegation::status`]: the domain's NS records are exactly `--ns`.
pub const DELEGATED: &str = "delegated";

/// [`Delegation::status`]: the domain has no NS records, does not exist, or
/// has other ones than `--ns` ([`Delegation::found`]).
pub const NOT_DELEGATED: &str = "not-delegated";

/// [`Delegation::status`]: the system resolver gave no answer.
pub const UNRESOLVABLE: &str = "unresolvable";

/// The `dns` section of `GET /v1/health` (bn-bze7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsHealth {
    /// `--domain`, lowercase.
    pub domain: String,
    /// The DNS listener's bound address (UDP and TCP), with `--dns`.
    pub addr: Option<String>,
    /// Its address class.
    pub class: Option<String>,
    /// `--ns`.
    pub ns: Vec<String>,
    /// `--public-ip`.
    pub public_ip: Vec<String>,
    /// DNS queries since this `serve` started, by what became of them.
    pub queries: DnsQueries,
    /// The delegation check, with `--dns`: the last result (at most a
    /// minute old when the server could check).
    pub delegation: Option<Delegation>,
}

/// DNS queries since this `serve` started.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsQueries {
    /// Answered for a name at or under the domain.
    pub answered: u64,
    /// Answered `REFUSED`: a name outside the domain.
    pub refused: u64,
    /// Answered `FORMERR` or `NOTIMP`, or dropped as unreadable (shorter
    /// than a header, longer than 512 bytes, or a response).
    pub malformed: u64,
    /// Sent truncated over UDP (`TC`) because the answer passed twice the
    /// query or 512 bytes.
    pub truncated: u64,
    /// Bytes of every UDP datagram received (bn-1at0), dropped ones
    /// included.
    #[serde(default)]
    pub udp_bytes_in: u64,
    /// Bytes of every UDP reply sent (bn-1at0). It is at most twice
    /// `udp_bytes_in`: each reply is at most twice its query.
    #[serde(default)]
    pub udp_bytes_out: u64,
}

/// The result of the NS delegation check (bn-bze7).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Delegation {
    /// [`DELEGATED`], [`NOT_DELEGATED`] or [`UNRESOLVABLE`].
    pub status: String,
    /// When it was checked (RFC 3339, UTC, microseconds).
    pub checked_at: String,
    /// The NS names the system resolver gave, lowercase as received.
    pub found: Vec<String>,
    /// What is wrong, when the status is not [`DELEGATED`].
    pub problem: Option<String>,
    /// How to fix it.
    pub fix: Option<String>,
    /// Each `--ns` name and whether it resolves to a `--public-ip` address.
    pub ns: Vec<NsCheck>,
}

/// One `--ns` name in the delegation check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NsCheck {
    /// The name.
    pub name: String,
    /// The A and AAAA addresses the system resolver gave.
    pub addresses: Vec<String>,
    /// One of them is a `--public-ip` address.
    pub resolves_to_public_ip: bool,
    /// What is wrong, if anything.
    pub problem: Option<String>,
    /// How to fix it.
    pub fix: Option<String>,
}

/// One bound listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listener {
    /// `http` (interactions), `api`, and from bn-bze7 `https`
    /// (interactions over TLS) and `dns` (UDP and TCP on one address).
    pub role: String,
    /// The bound address and port.
    pub addr: String,
    /// `loopback`, `private`, `public` or `wildcard`.
    pub class: String,
    /// True while the listener accepts.
    pub bound: bool,
}

/// What the store holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreUse {
    /// Bytes counted against the cap.
    pub bytes: u64,
    /// The cap (`--max-store`).
    pub cap: u64,
    /// Interactions stored.
    pub interactions: u64,
    /// Labels minted.
    pub labels: u64,
    /// Store operations that failed since this `serve` started, reads and
    /// writes alike (each is also logged). An older server sends none: 0.
    #[serde(default)]
    pub errors: u64,
}

/// One limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limit {
    /// Its name.
    pub name: String,
    /// Its value (bytes, milliseconds or a count, as the name says).
    pub value: u64,
    /// How often it was reached. For `per-label` and `store-bytes` it
    /// counts since the data directory was made; for the others, since this
    /// `serve` started. `store-bytes` counts every write refused at the cap:
    /// interactions, mints and new unmatched sources. Each cause has its own
    /// entry (`teapot_oob::limits`, notes/oob-layout.md section 14).
    pub reached: u64,
}

/// Requests with no known label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unmatched {
    /// Requests since this `serve` started.
    pub requests: u64,
    /// Distinct source addresses kept (each with its first 4 KiB). Only
    /// verified sources (TCP) are kept.
    pub sources: u64,
    /// Of `requests`, those from an unverified source (DNS over UDP,
    /// bn-1at0): counted here only, never kept or counted per source.
    #[serde(default)]
    pub unverified: u64,
}

/// Every error body: a fixed code and message, never anything from the
/// request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Error {
    /// The code.
    pub error: String,
    /// What it means.
    pub message: String,
}
