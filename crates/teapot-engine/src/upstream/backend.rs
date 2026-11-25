//! bn-x7lj: Dispatch to an upstream transport after address and name admission.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, PoisonError, RwLock, Weak};

use asupersync::Cx;
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::names::canonical::WireHost;
use teapot_core::scope::HostPattern;

use super::connector::{ConnectError, Connected};

/// Why a caller needs a connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Purpose {
    /// A regular HTTP exchange.
    Http,
    /// One bounded `doctor --target` GET with an exact requested backend.
    Doctor,
    /// The existing raw replay path.
    Raw,
    /// A connection staged by the existing race path.
    Race,
    /// Retry of a failed native pooled connection.
    Retry,
    /// A transport without an HTTP request, such as a CONNECT tunnel.
    Tunnel,
}

impl fmt::Display for Purpose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Http => "HTTP",
            Self::Doctor => "doctor target diagnostic",
            Self::Raw => "raw send (--raw)",
            Self::Race => "the race",
            Self::Retry => "retrying an HTTP/1 pooled connection",
            Self::Tunnel => "a raw tunnel",
        })
    }
}

/// Project rules and exact-host runtime overrides shared by relay and replay.
#[derive(Debug, Default)]
pub struct BackendChoice {
    rules: BTreeMap<HostPattern, UpstreamBackend>,
    overrides: RwLock<BTreeMap<WireHost, UpstreamBackend>>,
    clearance_barrier: RwLock<Option<Weak<crate::clearance::EmissionBarrier>>>,
}

impl BackendChoice {
    /// Builds the selection state from validated project rules.
    #[must_use]
    pub fn new(rules: BTreeMap<HostPattern, UpstreamBackend>) -> Self {
        Self {
            rules,
            ..Self::default()
        }
    }

    /// Sets or removes a runtime override for exactly this canonical host.
    pub fn set_override(&self, host: WireHost, backend: Option<UpstreamBackend>) {
        let barrier = self
            .clearance_barrier
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(Weak::upgrade);
        let _emission = barrier
            .as_ref()
            .map(crate::clearance::EmissionBarrier::write);
        let mut overrides = self
            .overrides
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        if let Some(backend) = backend {
            overrides.insert(host, backend);
        } else {
            overrides.remove(&host);
        }
    }

    /// Changes an exact host from its live native choice to impersonate only
    /// after `authorize` succeeds. The authorization callback runs while the
    /// choice is locked and before the mutation. Its returned proof is held
    /// through the mutation, so a scope read guard can serialize a live scope
    /// decision with installing the override.
    ///
    /// Returns `Ok(false)` when the host no longer selects native.
    ///
    /// # Errors
    ///
    /// The error returned by `authorize`; no override is installed.
    pub fn impersonate_if_native<A, E>(
        &self,
        host: WireHost,
        authorize: impl FnOnce() -> Result<A, E>,
    ) -> Result<bool, E> {
        let barrier = self
            .clearance_barrier
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .and_then(Weak::upgrade);
        let _emission = barrier
            .as_ref()
            .map(crate::clearance::EmissionBarrier::write);
        let mut overrides = self
            .overrides
            .write()
            .unwrap_or_else(PoisonError::into_inner);
        let selected = overrides.get(&host).copied().unwrap_or_else(|| {
            self.rules
                .iter()
                .filter(|(pattern, _)| pattern.matches(&host))
                .max_by_key(|(pattern, _)| match pattern {
                    HostPattern::Exact(_) => usize::MAX,
                    HostPattern::SubdomainsOnly(name) | HostPattern::WithSubdomains(name) => {
                        name.as_str().len()
                    }
                    _ => 0,
                })
                .map_or(UpstreamBackend::Native, |(_, backend)| *backend)
        });
        if selected != UpstreamBackend::Native {
            return Ok(false);
        }
        let _authorization = authorize()?;
        overrides.insert(host, UpstreamBackend::Impersonate);
        drop(overrides);
        Ok(true)
    }

    /// Serialize live backend changes with any credential-bearing request
    /// currently crossing its wire boundary.
    pub(crate) fn bind_clearance_barrier(&self, barrier: &Arc<crate::clearance::EmissionBarrier>) {
        *self
            .clearance_barrier
            .write()
            .unwrap_or_else(PoisonError::into_inner) = Some(Arc::downgrade(barrier));
    }

    /// Overrides win first, then exact rules, then the most specific suffix.
    #[must_use]
    pub fn for_host(&self, host: &WireHost) -> UpstreamBackend {
        if let Some(backend) = self
            .overrides
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(host)
        {
            return *backend;
        }
        self.rules
            .iter()
            .filter(|(pattern, _)| pattern.matches(host))
            .max_by_key(|(pattern, _)| match pattern {
                HostPattern::Exact(_) => usize::MAX,
                HostPattern::SubdomainsOnly(name) | HostPattern::WithSubdomains(name) => {
                    name.as_str().len()
                }
                _ => 0,
            })
            .map_or(UpstreamBackend::Native, |(_, backend)| *backend)
    }
}

pub use super::connector::CheckedRequest;

/// Opens or obtains a transport for the admitted exchange. The returned
/// duplex stream is driven by the HTTP adapter with its existing body,
/// cancellation and response bounds.
pub trait Backend<S>: Send + Sync {
    /// Opens the stream using only the checked dial inputs.
    fn open<'a>(&'a self, cx: &'a Cx, checked: CheckedRequest<'a>) -> BackendOpen<'a, S>;
}

/// One asynchronous backend connection attempt.
pub type BackendOpen<'a, S> =
    Pin<Box<dyn Future<Output = Result<Connected<S>, ConnectError>> + Send + 'a>>;
