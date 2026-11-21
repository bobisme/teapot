//! The Lua API reference, as data: one [`ApiEntry`] per field.
//!
//! Fields of `t` and of flow objects. The code's own table, so it cannot drift from what is
//! installed: `scripts check` (bn-26nu) suggests the nearest name for an
//! unknown `t.` field from it, `teapot guide lua-api` (bn-61zf) prints it,
//! and a test (bn-61zf) checks that every installed field has an entry.
//!
//! Owner: bn-3pqx (the type and the not-yet entries). Each API bone adds
//! the entries of its fields under its slot in [`REFERENCE`].

/// Where a field works.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Availability {
    /// In both states.
    Both,
    /// Only in the check state; in a hook it raises
    /// [`crate::error::NOT_IN_HOOK`].
    CheckOnly,
    /// Only in hooks (flow objects handed to a hook).
    HookOnly,
    /// Not in this version: raises [`crate::error::NOT_AVAILABLE`]. The
    /// text is the milestone that brings it.
    Later(&'static str),
}

/// One field of the API.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApiEntry {
    /// The full name as a script writes it (`t.http.send`, `flow:tag`).
    pub name: &'static str,
    /// Where it works.
    pub availability: Availability,
    /// How it is called (`t.http.send{method, url, headers, body, follow, timeout}`).
    pub signature: &'static str,
    /// One line: what it does.
    pub summary: &'static str,
}

/// Every documented field. One slot per bone.
pub const REFERENCE: &[ApiEntry] = &[
    // bn-3pqx: the APIs of later milestones.
    ApiEntry {
        name: "t.check",
        availability: Availability::Later("M5"),
        signature: "t.check.passive{...}, t.check.active{...}",
        summary: "passive and active checks",
    },
    ApiEntry {
        name: "t.lead",
        availability: Availability::Later("M5"),
        signature: "t.lead{id, title, weight, run}",
        summary: "lead rules",
    },
    ApiEntry {
        name: "t.findings",
        availability: Availability::Later("M5"),
        signature: "t.findings",
        summary: "findings",
    },
    ApiEntry {
        name: "t.sessions",
        availability: Availability::Later("M4"),
        signature: "t.sessions",
        summary: "sessions",
    },
    // M3 (notes/m3-layout.md): each bone adds its entries under its own slot.
    // bn-1px3: flow, flow.request, flow.response (read).
    // bn-1plx: flow edits, flow:tag, flow:note, flow:drop, flow:respond, flow:intercept.
    // bn-s57n: flow:stream.
    // bn-2430: t.on.
    // bn-2nel: the start, stop, websocket_message, flow_error and tls_connect hook arguments.
    // bn-6keo: t.command.
    // bn-125r: t.cmd.
    // bn-33ca: t.http.send.
    // bn-2ps4: t.flows.list, t.flows.get.
    // bn-1gbx: t.store, t.log, t.scope.
    // bn-4z0j: t.util.
];

/// The entry named `name`.
#[must_use]
pub fn entry(name: &str) -> Option<&'static ApiEntry> {
    REFERENCE.iter().find(|e| e.name == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_unique_and_the_not_yet_apis_are_listed() {
        let mut names: Vec<&str> = REFERENCE.iter().map(|e| e.name).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), REFERENCE.len());
        for name in super::super::NOT_YET {
            let entry = entry(&format!("t.{name}")).expect("listed");
            assert!(matches!(entry.availability, Availability::Later(_)));
        }
    }
}
