//! bn-zpj2: the requests a job sent that the selected upstream backend
//! refused before sending, grouped by host.
//!
//! A host a challenge switched to the impersonate backend (or one that
//! config selects it for) refuses what the backend cannot carry: a body, a
//! method other than `GET` and `HEAD`, a header it cannot rebuild, a second
//! request while one is in flight. Each refusal costs nothing and sends
//! nothing, and the send path says why and how to leave the backend
//! ([`crate::upstream::backend::Route::hint`], the error's own message and
//! fix). A job keeps the first such message and fix per host, a count and a
//! few example requests, so its result can say the same thing once instead
//! of "backend-refused 2".
//!
//! Every send of a job (a direct send, a retry, a CSRF source fetch) is
//! recorded by `SessionSend`, so the count is the job's, not one command's.

use std::collections::BTreeMap;

use teapot_api::registry::CommandLine;
use teapot_core::redact::RecordedText;

/// Hosts one job keeps a group for; the rest only count in `dropped`.
pub const BACKEND_REFUSAL_HOSTS: usize = 16;
/// Example requests kept per host.
pub const BACKEND_REFUSAL_EXAMPLES: usize = 5;
/// The longest example URL kept, in bytes.
pub const BACKEND_REFUSAL_URL_MAX: usize = 512;

/// One refused request, as an example.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedExample {
    /// The request's method.
    pub method: String,
    /// Its URL, recorded whole then cut.
    pub url: RecordedText,
}

/// The refusals of one host: what was refused, why, and the way out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendRefusals {
    /// The host the requests went to.
    pub host: String,
    /// `backend-refused` (the backend cannot carry this request) or
    /// `native-required` (this kind of send stays native).
    pub code: String,
    /// How many requests, exactly.
    pub count: u64,
    /// The first few.
    pub examples: Vec<RefusedExample>,
    /// The first refusal's message: the backend, the host, why, and the
    /// exact way back to native.
    pub message: String,
    /// The command that returns the host to native, when one does.
    pub fix: Option<CommandLine>,
}

/// A job's refusals by host (bounded), with the requests not kept.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackendRefusalLog {
    groups: Vec<BackendRefusals>,
    /// Refused requests of hosts past the bound, by code.
    dropped: BTreeMap<String, u64>,
}

impl BackendRefusalLog {
    /// Counts one refused request.
    pub fn record(
        &mut self,
        host: &str,
        code: &str,
        example: RefusedExample,
        message: &str,
        fix: Option<&CommandLine>,
    ) {
        if let Some(group) = self
            .groups
            .iter_mut()
            .find(|g| g.host == host && g.code == code)
        {
            group.count = group.count.saturating_add(1);
            if group.examples.len() < BACKEND_REFUSAL_EXAMPLES {
                group.examples.push(example);
            }
            return;
        }
        if self.groups.len() >= BACKEND_REFUSAL_HOSTS {
            let count = self.dropped.entry(code.to_owned()).or_insert(0);
            *count = count.saturating_add(1);
            return;
        }
        self.groups.push(BackendRefusals {
            host: host.to_owned(),
            code: code.to_owned(),
            count: 1,
            examples: vec![example],
            message: message.to_owned(),
            fix: fix.cloned(),
        });
    }

    /// The groups, in the order their first refusal came.
    #[must_use]
    pub fn groups(&self) -> &[BackendRefusals] {
        &self.groups
    }

    /// Refused requests of hosts past [`BACKEND_REFUSAL_HOSTS`] with this
    /// code: counted in [`Self::total`], not listed.
    #[must_use]
    pub fn dropped(&self, code: &str) -> u64 {
        self.dropped.get(code).copied().unwrap_or(0)
    }

    /// Every refused request with this code, listed or not.
    #[must_use]
    pub fn total(&self, code: &str) -> u64 {
        self.groups
            .iter()
            .filter(|g| g.code == code)
            .map(|g| g.count)
            .sum::<u64>()
            .saturating_add(self.dropped(code))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn example(path: &str) -> RefusedExample {
        RefusedExample {
            method: "POST".to_owned(),
            url: RecordedText::record_cut(&format!("http://h.example.test{path}"), 512),
        }
    }

    #[test]
    fn a_host_is_one_group_with_an_exact_count_and_bounded_examples() {
        let mut log = BackendRefusalLog::default();
        let fix = CommandLine::fixed("teapot upstream override clear h.example.test");
        for n in 0..(BACKEND_REFUSAL_EXAMPLES + 3) {
            log.record(
                "h.example.test",
                "backend-refused",
                example(&format!("/{n}")),
                "first message",
                Some(&fix),
            );
        }
        log.record(
            "h.example.test",
            "backend-refused",
            example("/later"),
            "a later message is not kept",
            None,
        );
        assert_eq!(log.groups().len(), 1);
        let group = &log.groups()[0];
        assert_eq!(group.count, BACKEND_REFUSAL_EXAMPLES as u64 + 4);
        assert_eq!(group.examples.len(), BACKEND_REFUSAL_EXAMPLES);
        assert_eq!(group.message, "first message");
        assert_eq!(group.fix.as_ref(), Some(&fix));
        assert_eq!(log.total("backend-refused"), group.count);
        assert_eq!(log.total("native-required"), 0);
    }

    #[test]
    fn hosts_past_the_bound_are_counted_not_listed() {
        let mut log = BackendRefusalLog::default();
        for n in 0..(BACKEND_REFUSAL_HOSTS + 2) {
            log.record(
                &format!("h{n}.example.test"),
                "backend-refused",
                example("/"),
                "m",
                None,
            );
        }
        assert_eq!(log.groups().len(), BACKEND_REFUSAL_HOSTS);
        assert_eq!(log.dropped("backend-refused"), 2);
        assert_eq!(
            log.total("backend-refused"),
            BACKEND_REFUSAL_HOSTS as u64 + 2,
            "a dropped host still counts"
        );
    }
}
