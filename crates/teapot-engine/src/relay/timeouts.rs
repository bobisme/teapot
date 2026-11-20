//! Timeouts from the `Cx` timer: header read, idle keep-alive, upstream connect,
//! upstream response head, idle timeout on every upstream body read.
//!
//! Where each one is enforced (all on asupersync's timer, so virtual in the
//! lab):
//!
//! | Timeout | From | Until | When it fires |
//! |---|---|---|---|
//! | header (`[proxy] header-timeout-secs`) | the first byte of a request (or the accept, for a connection's first request) | the end of the head | `408` if part of a head arrived, else the connection closes |
//! | idle keep-alive (`idle-timeout-secs`) | the end of the last response | the first byte of the next request | the connection closes |
//! | client body (the idle timeout) | each read of a request body | the next byte | the exchange is aborted (`408` if nothing was answered yet) |
//! | upstream connect (`upstream-connect-timeout-secs`) | the start of the connect | the connection is open | `504` |
//! | upstream response head (`upstream-response-timeout-secs`) | the request is written | the end of the final response head | `504` |
//! | upstream idle (`upstream-idle-timeout-secs`) | each read of a response body, each upstream write | the next byte | `504` before anything was answered; after that the client connection closes and the flow is `interrupted` |
//! | event stream idle (`event-stream-idle-timeout-secs`, bn-25s) | each read of a `text/event-stream` response body, in place of the upstream idle timeout | the next byte | as the upstream idle timeout; `0` means none (`super::streaming::response_body_wait`) |
//!
//! The connect timeout is the connector's (`ConnectorSettings::overall_timeout`,
//! with each attempt bounded by the smaller of it and the attempt default);
//! the rest are [`RelayTimeouts`]. A stall therefore always ends the exchange
//! by itself, with no cancel from outside (plan 5.4, spike 4).
//!
//! Owner: bn-2g9.

use std::time::Duration;

use asupersync::Cx;
use asupersync::types::Time;
use teapot_store::config::proxy::ProxySettings;

/// The longest a capture send may wait for room in the store's queue: the
/// writer's default stall limit (`[writer] stall-secs`). Past it the flow is
/// relayed uncaptured (`pipeline::capture`).
pub const DEFAULT_CAPTURE_GIVE_UP: Duration = Duration::from_secs(30);

/// The relay's own timeouts (module docs); the header and idle timeouts are
/// `dispatch::ConnSettings`'.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayTimeouts {
    /// From the request written to the final response head.
    pub upstream_response: Duration,
    /// The longest silence of an upstream: every body read and every write.
    pub upstream_idle: Duration,
    /// The longest a capture send waits for room in the store's queue.
    pub capture_give_up: Duration,
}

impl Default for RelayTimeouts {
    fn default() -> Self {
        let proxy = ProxySettings::default();
        Self {
            upstream_response: proxy.upstream_response_timeout,
            upstream_idle: proxy.upstream_idle_timeout,
            capture_give_up: DEFAULT_CAPTURE_GIVE_UP,
        }
    }
}

impl RelayTimeouts {
    /// The relay timeouts from `[proxy]`.
    #[must_use]
    pub const fn from_settings(proxy: &ProxySettings) -> Self {
        Self {
            upstream_response: proxy.upstream_response_timeout,
            upstream_idle: proxy.upstream_idle_timeout,
            capture_give_up: DEFAULT_CAPTURE_GIVE_UP,
        }
    }
}

/// What is left of `limit` counted from `since`, at `cx.now()`; `None` once
/// it has run out.
#[must_use]
pub fn remaining(cx: &Cx, since: Time, limit: Duration) -> Option<Duration> {
    let elapsed = Duration::from_nanos(cx.now().as_nanos().saturating_sub(since.as_nanos()));
    limit.checked_sub(elapsed).filter(|d| !d.is_zero())
}

/// Seconds, for messages.
#[must_use]
pub const fn secs(d: Duration) -> u64 {
    d.as_secs()
}
