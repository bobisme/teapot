//! The key exchange group each site took, so that a site without those of teapot's
//! first hello costs one more round trip once, not on every connection (bn-ex1qn).
//!
//! The first hello to a site has key shares for X25519MLKEM768 and P-384. A TLS 1.3
//! site with neither asks for another group with a `HelloRetryRequest`. [`KxHints`]
//! remembers which one it took, and [`KeyShares`] puts it in the place of P-384 in the
//! next hello. Nothing else in the hello changes.
//!
//! The post-quantum share always stays. rustls's own choice with a hint is that group
//! alone; a site with some servers that lack X25519MLKEM768, or that gets it later,
//! would then be spoken to without it from then on.
//!
//! A hint that is wrong costs the round trip it was to save, and the group that the
//! site takes then replaces it. A hint is only taken from a finished handshake, so
//! after the certificate was checked.
//!
//! # What it is not
//!
//! rustls calls the trait a store of sessions. This one drops them all: no TLS 1.3
//! ticket and no TLS 1.2 session is kept, so every certificate is checked in full and
//! no ticket links two connections. It is in memory only.
//!
//! A site can tell from the group that this engine has connected to that name before.
//! That is one bit for each name, for as long as the engine runs.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rustls::client::{
    ClientSessionStore, KeyShareSelection, KeyShareSelector, Resumption, Tls12ClientSessionValue,
    Tls12Resumption, Tls13ClientSessionValue,
};
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, NamedGroup};

/// Most sites remembered. A page chooses the names a browser connects to, so when it
/// is full the site not connected to for longest is forgotten.
pub const MAX_SITES: usize = 256;

/// The groups of the sites that did not take one of the first hello (module docs).
#[derive(Debug)]
pub struct KxHints {
    /// The classical group of the first hello.
    usual: Option<NamedGroup>,
    /// The site connected to last is at the end.
    sites: Mutex<VecDeque<(ServerName<'static>, NamedGroup)>>,
}

impl KxHints {
    /// For configurations with these groups.
    #[must_use]
    pub fn new(groups: &[&'static dyn SupportedKxGroup]) -> Self {
        let usual = first(groups, false).and_then(|at| groups.get(at));
        Self {
            usual: usual.map(|group| group.name()),
            sites: Mutex::default(),
        }
    }

    /// Makes `config` use and fill these hints. It still never resumes a session.
    pub fn install(self: &Arc<Self>, config: &mut ClientConfig) {
        let store: Arc<dyn ClientSessionStore> = Arc::<Self>::clone(self);
        // Without this the hello would ask for a TLS 1.2 ticket.
        config.resumption = Resumption::store(store).tls12_resumption(Tls12Resumption::Disabled);
        config.kx_selector = &KeyShares;
    }

    fn sites(&self) -> MutexGuard<'_, VecDeque<(ServerName<'static>, NamedGroup)>> {
        self.sites.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl ClientSessionStore for KxHints {
    fn set_kx_hint(&self, site: ServerName<'static>, group: NamedGroup) {
        let mut sites = self.sites();
        sites.retain(|(known, _)| *known != site);
        if group.post_quantum_secure() || Some(group) == self.usual {
            return; // the first hello has it
        }
        if sites.len() >= MAX_SITES {
            sites.pop_front();
        }
        sites.push_back((site, group));
    }

    fn kx_hint(&self, site: &ServerName<'_>) -> Option<NamedGroup> {
        self.sites()
            .iter()
            .find_map(|(known, group)| (known == site).then_some(*group))
    }

    fn set_tls12_session(&self, _: ServerName<'static>, _: Tls12ClientSessionValue) {}

    fn tls12_session(&self, _: &ServerName<'_>) -> Option<Tls12ClientSessionValue> {
        None
    }

    fn remove_tls12_session(&self, _: &ServerName<'static>) {}

    fn insert_tls13_ticket(&self, _: ServerName<'static>, _: Tls13ClientSessionValue) {}

    fn take_tls13_ticket(&self, _: &ServerName<'static>) -> Option<Tls13ClientSessionValue> {
        None
    }
}

/// The best post-quantum group and one classical group: the hint, else the best.
/// Without a hint this is rustls's own choice.
#[derive(Debug)]
struct KeyShares;

impl KeyShareSelector for KeyShares {
    fn select_key_shares(
        &self,
        hint: Option<usize>,
        supported: &[&'static dyn SupportedKxGroup],
    ) -> KeyShareSelection {
        let classical = hint.or_else(|| first(supported, false));
        let both = [first(supported, true), classical].into_iter().flatten();
        both.fold(KeyShareSelection::new(), KeyShareSelection::with)
    }
}

fn first(groups: &[&'static dyn SupportedKxGroup], post_quantum: bool) -> Option<usize> {
    let mut names = groups.iter().map(|group| group.name());
    names.position(|name| name.post_quantum_secure() == post_quantum)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(number: usize) -> ServerName<'static> {
        ServerName::try_from(format!("s{number}.test")).expect("name")
    }

    fn hints() -> KxHints {
        KxHints::new(&teapot_tls::provider().kx_groups)
    }

    #[test]
    fn a_page_that_makes_up_names_cannot_fill_the_memory() {
        let hints = hints();
        for number in 0..MAX_SITES {
            hints.set_kx_hint(site(number), NamedGroup::X25519);
        }
        // Connected to again, so it is not the oldest any more.
        hints.set_kx_hint(site(0), NamedGroup::secp256r1);
        for number in MAX_SITES..MAX_SITES + 10 {
            hints.set_kx_hint(site(number), NamedGroup::X25519);
        }

        assert_eq!(hints.sites().len(), MAX_SITES);
        assert_eq!(hints.kx_hint(&site(0)), Some(NamedGroup::secp256r1));
        for number in 1..=10 {
            assert_eq!(hints.kx_hint(&site(number)), None, "{number}");
        }
        for number in 11..MAX_SITES + 10 {
            let found = hints.kx_hint(&site(number));
            assert_eq!(found, Some(NamedGroup::X25519), "{number}");
        }
    }

    #[test]
    fn only_a_group_that_the_first_hello_lacks_is_remembered() {
        let hints = hints();
        for usual in [NamedGroup::X25519MLKEM768, NamedGroup::secp384r1] {
            hints.set_kx_hint(site(1), usual);
            assert_eq!(hints.sites().len(), 0, "{usual:?}");
            // The site has changed.
            hints.set_kx_hint(site(1), NamedGroup::X25519);
            assert_eq!(hints.kx_hint(&site(1)), Some(NamedGroup::X25519));
            hints.set_kx_hint(site(1), usual);
            assert_eq!(hints.sites().len(), 0, "{usual:?}");
        }
    }
}
