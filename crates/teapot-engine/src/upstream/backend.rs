//! bn-x7lj: Dispatch to an upstream transport after address and name admission.

use std::collections::BTreeMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, PoisonError, RwLock, Weak};

use asupersync::Cx;
use teapot_core::flow::FlowId;
use teapot_core::flow::connection::UpstreamBackend;
use teapot_core::names::canonical::WireHost;
use teapot_core::scope::HostPattern;
use time::OffsetDateTime;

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

/// bn-2zg9: what installed a runtime override. Only the challenge switch
/// installs one with a cause; a test's [`BackendChoice::set_override`] has
/// none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OverrideCause {
    /// The challenge vendor.
    pub vendor: String,
    /// The challenged flow, when it was recorded.
    pub flow: Option<FlowId>,
    /// When the override was installed.
    pub at: OffsetDateTime,
}

/// bn-2zg9: one exact-host runtime override. It holds for every port of the
/// host until the engine stops or an operator clears it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeOverride {
    /// The backend it selects.
    pub backend: UpstreamBackend,
    /// What installed it.
    pub cause: Option<OverrideCause>,
}

/// bn-2zg9: why a host selects its backend, for a refusal to say how to
/// leave it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteSource {
    /// No entry: native.
    Default,
    /// The `upstream.backend` entry with this key.
    Config(String),
    /// A runtime override of this engine (a challenge switch).
    Override,
    /// The caller asked for this backend itself (`doctor --target`).
    Requested,
}

/// bn-2zg9: a host and why it selects its backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    /// The host as text (a canonical name or an address).
    pub host: String,
    /// The backend selected.
    pub backend: UpstreamBackend,
    /// Why.
    pub source: RouteSource,
}

impl Route {
    /// The command that returns this host to native, as shell text
    /// (`teapot_api::shell::word` quotes each value): `upstream override
    /// clear` for a runtime override, `upstream backend unset` and a restart
    /// for a config entry. `None` when the host already selects native or
    /// the caller chose the backend.
    #[must_use]
    pub fn recovery(&self) -> Option<String> {
        if self.backend == UpstreamBackend::Native {
            return None;
        }
        match &self.source {
            RouteSource::Override => Some(format!(
                "teapot upstream override clear {}",
                teapot_api::shell::word(&self.host)
            )),
            RouteSource::Config(key) => Some(format!(
                "teapot upstream backend unset {}",
                teapot_api::shell::word(key)
            )),
            RouteSource::Default | RouteSource::Requested => None,
        }
    }

    /// [`Route::recovery`] as the fix of a command error.
    #[must_use]
    pub fn recovery_line(&self) -> Option<teapot_api::registry::CommandLine> {
        use teapot_api::registry::{ArgClass, CommandLine};
        if self.backend == UpstreamBackend::Native {
            return None;
        }
        match &self.source {
            RouteSource::Override => Some(crate::challenge::override_clear_command(&self.host)),
            RouteSource::Config(key) => Some(CommandLine::with_classed(
                "teapot upstream backend unset {}",
                &[(ArgClass::Filter, key)],
            )),
            RouteSource::Default | RouteSource::Requested => None,
        }
    }

    /// The sentence a refusal ends with: why the host uses this backend and
    /// the exact way back to native. Empty when there is none.
    #[must_use]
    pub fn hint(&self) -> String {
        let backend = self.backend;
        let host = &self.host;
        match (&self.source, self.recovery()) {
            (RouteSource::Override, Some(command)) => format!(
                "; {host} uses the {backend} backend on every port because a challenge switched it for this engine. \
                 To send it with native, run `{command}`; nothing falls back to native on its own"
            ),
            (RouteSource::Config(key), Some(command)) => format!(
                "; {host} uses the {backend} backend because config.toml sets upstream.backend for {key}. \
                 To send it with native, run `{command}` and restart the engine"
            ),
            _ => String::new(),
        }
    }
}

/// bn-2zg9: what [`BackendChoice::impersonate_if_native`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Install {
    /// The override is in place.
    Installed,
    /// The host no longer selects native: nothing changed.
    NotNative,
    /// An operator cleared this host's override: automatic switching is off
    /// for it until the engine stops.
    AutoOff,
}

/// bn-2zg9: why [`BackendChoice::clear_override`] changed nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClearRefused {
    /// config.toml selects this backend for the host, under this key: only
    /// `upstream backend unset` and a restart change it.
    Configured {
        /// The `upstream.backend` key that matches the host.
        key: String,
        /// The backend it selects.
        backend: UpstreamBackend,
    },
    /// The host has no runtime override. `already` is true when an operator
    /// cleared it before (automatic switching is off for it).
    NoOverride {
        /// An earlier clear turned automatic switching off for the host.
        already: bool,
    },
}

#[derive(Debug, Default)]
struct Runtime {
    live: BTreeMap<WireHost, RuntimeOverride>,
    /// bn-2zg9: hosts an operator cleared, with the override they had; no
    /// automatic switch reinstalls one for them while the engine runs. At
    /// most one entry per host that ever had an override, so it is bounded
    /// like the overrides.
    auto_off: BTreeMap<WireHost, ClearedOverride>,
}

/// bn-2zg9: an override an operator cleared: automatic switching is off for
/// its host until the engine stops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClearedOverride {
    /// The override that was cleared (its cause is the evidence kept).
    pub previous: RuntimeOverride,
    /// When it was cleared.
    pub at: OffsetDateTime,
}

/// Project rules and exact-host runtime overrides shared by relay and replay.
#[derive(Debug, Default)]
pub struct BackendChoice {
    rules: BTreeMap<HostPattern, UpstreamBackend>,
    overrides: RwLock<Runtime>,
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
        let host = into_exact(host);
        if let Some(backend) = backend {
            overrides.live.insert(
                host,
                RuntimeOverride {
                    backend,
                    cause: None,
                },
            );
        } else {
            overrides.live.remove(&host);
        }
    }

    /// Changes an exact host from its live native choice to impersonate only
    /// after `authorize` succeeds. The authorization callback runs while the
    /// choice is locked and before the mutation. Its returned proof is held
    /// through the mutation, so a scope read guard can serialize a live scope
    /// decision with installing the override. `cause` is kept with the
    /// override for `upstream override list`.
    ///
    /// Returns [`Install::NotNative`] when the host no longer selects native
    /// and [`Install::AutoOff`] when an operator cleared it before (bn-2zg9):
    /// the check is under the same lock as the clear, so a switch whose audit
    /// row was written before a clear never reinstalls the override.
    ///
    /// # Errors
    ///
    /// The error returned by `authorize`; no override is installed.
    pub fn impersonate_if_native<A, E>(
        &self,
        host: WireHost,
        cause: OverrideCause,
        authorize: impl FnOnce() -> Result<A, E>,
    ) -> Result<Install, E> {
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
        let host = into_exact(host);
        if overrides.auto_off.contains_key(&host) {
            return Ok(Install::AutoOff);
        }
        let selected = overrides
            .live
            .get(&host)
            .map_or_else(|| self.configured(&host).1, |o| o.backend);
        if selected != UpstreamBackend::Native {
            return Ok(Install::NotNative);
        }
        let _authorization = authorize()?;
        overrides.live.insert(
            host,
            RuntimeOverride {
                backend: UpstreamBackend::Impersonate,
                cause: Some(cause),
            },
        );
        drop(overrides);
        Ok(Install::Installed)
    }

    /// bn-2zg9: removes the runtime override of exactly `host` (every port)
    /// and turns automatic switching off for it until the engine stops, so a
    /// later challenge cannot switch it back. Serialized with credential
    /// emission like every other backend change. Returns the override it
    /// removed.
    ///
    /// # Errors
    ///
    /// [`ClearRefused::Configured`] when config.toml, not an override, selects
    /// a backend other than native for the host; [`ClearRefused::NoOverride`]
    /// when it has no override. Nothing changes.
    pub fn clear_override(
        &self,
        host: &WireHost,
        at: OffsetDateTime,
    ) -> Result<RuntimeOverride, ClearRefused> {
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
        let host = exact(host);
        if let Some(removed) = overrides.live.remove(&host) {
            overrides.auto_off.insert(
                host,
                ClearedOverride {
                    previous: removed.clone(),
                    at,
                },
            );
            return Ok(removed);
        }
        let (key, backend) = self.configured(&host);
        if backend != UpstreamBackend::Native
            && let Some(key) = key
        {
            return Err(ClearRefused::Configured { key, backend });
        }
        Err(ClearRefused::NoOverride {
            already: overrides.auto_off.contains_key(&host),
        })
    }

    /// bn-2zg9: every runtime override, in host order.
    #[must_use]
    pub fn runtime_overrides(&self) -> Vec<(WireHost, RuntimeOverride)> {
        self.overrides
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .live
            .iter()
            .map(|(host, o)| (host.clone(), o.clone()))
            .collect()
    }

    /// bn-2zg9: every host an operator cleared, in host order.
    #[must_use]
    pub fn cleared_overrides(&self) -> Vec<(WireHost, ClearedOverride)> {
        self.overrides
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .auto_off
            .iter()
            .map(|(host, o)| (host.clone(), o.clone()))
            .collect()
    }

    /// bn-1bws5: whether `host` has a runtime override in this engine now
    /// (one `teapot upstream override clear` can remove).
    #[must_use]
    pub fn has_runtime_override(&self, host: &WireHost) -> bool {
        self.overrides
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .live
            .contains_key(&exact(host))
    }

    /// bn-2zg9: whether an operator cleared `host`, so automatic switching is
    /// off for it.
    #[must_use]
    pub fn auto_switch_off(&self, host: &WireHost) -> bool {
        self.overrides
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .auto_off
            .contains_key(&exact(host))
    }

    /// The config entry that matches `host` (its key) and the backend it
    /// selects; native with no key when none does. Exact entries win, then
    /// the most specific suffix.
    fn configured(&self, host: &WireHost) -> (Option<String>, UpstreamBackend) {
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
            .map_or((None, UpstreamBackend::Native), |(pattern, backend)| {
                (Some(pattern.host_text()), *backend)
            })
    }

    /// bn-2zg9: the backend `host` selects and why: an override first, then
    /// the config entry, else native.
    #[must_use]
    pub fn route(&self, host: &WireHost) -> Route {
        let text = teapot_core::scope::entry::host_text(host);
        if let Some(o) = self
            .overrides
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .live
            .get(&exact(host))
        {
            return Route {
                host: text,
                backend: o.backend,
                source: RouteSource::Override,
            };
        }
        match self.configured(host) {
            (Some(key), backend) => Route {
                host: text,
                backend,
                source: RouteSource::Config(key),
            },
            (None, backend) => Route {
                host: text,
                backend,
                source: RouteSource::Default,
            },
        }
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
        if let Some(o) = self
            .overrides
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .live
            .get(&exact(host))
        {
            return o.backend;
        }
        self.configured(host).1
    }
}

/// An address in the one form the switch keys it by (an IPv4-mapped IPv6
/// address as IPv4), so a clear finds it however it was typed.
fn into_exact(host: WireHost) -> WireHost {
    match host {
        WireHost::Address(ip) => WireHost::Address(ip.to_canonical()),
        other => other,
    }
}

/// [`into_exact`] of a borrowed host.
fn exact(host: &WireHost) -> WireHost {
    match host {
        WireHost::Address(ip) => WireHost::Address(ip.to_canonical()),
        other => other.clone(),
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
