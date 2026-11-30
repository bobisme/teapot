//! What an edited pass would change against the pass the engine started under.
//!
//! The gate never needs this to decide: it asks the start pass and the
//! latest valid pass and allows only when both allow, so a widening edit
//! has no effect and a narrowing one applies at the next request by itself.
//! This module only says *what* changed, for `pass show` ("a newer pass is
//! waiting, and what would change at the next start", plan 9.5) and for the
//! log line of a narrowing edit. bn-2sh can call [`compare`] on the file on
//! disk directly.
//!
//! Widening: a destination (or part of one: a wider network, another port, a
//! name, or dropping the name list) that the start pass does not cover; a
//! later `valid_until`; an earlier `valid_from`; a higher or new ceiling.
//! Narrowing is the same comparison the other way round.
//!
//! Owner: bn-3e1.

use crate::text::stamp;
use hallpass::{Destination, Pass};
use serde::Serialize;

/// The changes from one pass to another.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct PassDiff {
    /// What the newer pass allows that the older does not: ignored until the
    /// next engine start.
    pub widens: Vec<String>,
    /// What the older pass allows that the newer does not: applied at the
    /// next request.
    pub narrows: Vec<String>,
}

impl PassDiff {
    /// True when nothing that matters changed (a comment-only edit, say).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.widens.is_empty() && self.narrows.is_empty()
    }
}

/// Compares `newer` with `start`.
#[must_use]
pub fn compare(start: &Pass, newer: &Pass) -> PassDiff {
    let mut diff = PassDiff::default();
    let (a, b) = (&start.approval, &newer.approval);
    if b.valid_until > a.valid_until {
        diff.widens.push(format!(
            "valid_until later: {} -> {}",
            stamp(a.valid_until),
            stamp(b.valid_until)
        ));
    } else if b.valid_until < a.valid_until {
        diff.narrows.push(format!(
            "valid_until earlier: {} -> {}",
            stamp(a.valid_until),
            stamp(b.valid_until)
        ));
    }
    if b.valid_from < a.valid_from {
        diff.widens.push(format!(
            "valid_from earlier: {} -> {}",
            stamp(a.valid_from),
            stamp(b.valid_from)
        ));
    } else if b.valid_from > a.valid_from {
        diff.narrows.push(format!(
            "valid_from later: {} -> {}",
            stamp(a.valid_from),
            stamp(b.valid_from)
        ));
    }
    for d in &newer.destinations {
        if !start.destinations.iter().any(|s| covers(s, d)) {
            diff.widens
                .push(format!("destination {} widened or added", describe(d)));
        }
    }
    for s in &start.destinations {
        if !newer.destinations.iter().any(|d| covers(d, s)) {
            diff.narrows
                .push(format!("destination {} narrowed or removed", describe(s)));
        }
    }
    for (counter, total) in &newer.ceilings {
        match start.ceilings.get(counter) {
            None => diff
                .widens
                .push(format!("ceiling {counter} added ({total})")),
            Some(old) if total > old => {
                diff.widens
                    .push(format!("ceiling {counter} raised: {old} -> {total}"));
            }
            Some(old) if total < old => {
                diff.narrows
                    .push(format!("ceiling {counter} lowered: {old} -> {total}"));
            }
            Some(_) => {}
        }
    }
    for counter in start.ceilings.keys() {
        if !newer.ceilings.contains_key(counter) {
            // No counter means no limit: removing a ceiling widens.
            diff.widens.push(format!("ceiling {counter} removed"));
        }
    }
    diff
}

/// True when `outer` allows everything `inner` allows.
fn covers(outer: &Destination, inner: &Destination) -> bool {
    let network = outer.network.contains(inner.network.addr())
        && outer.network.prefix() <= inner.network.prefix();
    let ports = inner
        .ports
        .ranges()
        .iter()
        .all(|&(lo, hi)| (lo..=hi).all(|p| outer.ports.contains(p)));
    let names = outer.names.is_empty()
        || (!inner.names.is_empty() && inner.names.iter().all(|n| outer.names.contains(n)));
    network && outer.protocol == inner.protocol && ports && names
}

fn describe(d: &Destination) -> String {
    let names = if d.names.is_empty() {
        String::new()
    } else {
        let list: Vec<&str> = d.names.iter().map(hallpass::HostName::as_str).collect();
        format!(" names {}", list.join(","))
    };
    crate::text::display_safe(&format!(
        "{} ({} {} {}{names})",
        d.label, d.network, d.protocol, d.ports
    ))
    .into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pass(destinations: &str, until: &str, ceilings: &str) -> Pass {
        let text = format!(
            r#"format = 1
id = "p-1"
name = "diff"
[approval]
owner = "Owner"
reference = "ref"
operator = "op"
valid_from = "2030-01-01T00:00:00Z"
valid_until = "{until}"
revoked = false
{destinations}
{ceilings}
"#
        );
        Pass::parse(&text).unwrap_or_else(|p| panic!("{p:?}\n{text}"))
    }

    const APP: &str = r#"[[destination]]
label = "app"
address = "192.0.2.10"
protocol = "tcp"
ports = [443]
names = ["app.example.test", "api.example.test"]
"#;

    #[test]
    fn same_pass_is_no_change() {
        let p = pass(APP, "2030-01-02T00:00:00Z", "");
        assert!(compare(&p, &p).is_empty());
    }

    #[test]
    fn removing_a_name_narrows_and_adding_one_widens() {
        let start = pass(APP, "2030-01-02T00:00:00Z", "");
        let fewer = pass(
            &APP.replace(", \"api.example.test\"", ""),
            "2030-01-02T00:00:00Z",
            "",
        );
        let d = compare(&start, &fewer);
        assert!(d.widens.is_empty(), "{d:?}");
        assert_eq!(d.narrows.len(), 1, "{d:?}");
        let d = compare(&fewer, &start);
        assert_eq!(d.widens.len(), 1, "{d:?}");
        assert!(d.widens[0].contains("app"), "{d:?}");
    }

    #[test]
    fn dropping_the_name_list_and_a_later_end_widen() {
        let start = pass(APP, "2030-01-02T00:00:00Z", "[ceilings]\nrequests = 10\n");
        let open = pass(
            &APP.replace("names = [\"app.example.test\", \"api.example.test\"]\n", ""),
            "2030-01-03T00:00:00Z",
            "[ceilings]\nrequests = 20\n",
        );
        let d = compare(&start, &open);
        assert_eq!(d.widens.len(), 3, "{d:?}");
        assert!(d.narrows.is_empty(), "{d:?}");
    }
}
