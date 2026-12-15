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
}

/// Where a target sends a label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallbackUrls {
    /// `http://<public-http>/<label>/`.
    pub http: String,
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
    /// `http`.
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
}

/// One page of `GET /v1/interactions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Page {
    /// Oldest first.
    pub interactions: Vec<Interaction>,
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
}

/// One bound listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Listener {
    /// `http` (interactions) or `api`.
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
    /// interactions, mints and new unmatched sources.
    pub reached: u64,
}

/// Requests with no known label.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unmatched {
    /// Requests since this `serve` started.
    pub requests: u64,
    /// Distinct source addresses kept (each with its first 4 KiB).
    pub sources: u64,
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
