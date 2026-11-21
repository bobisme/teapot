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
    ApiEntry {
        name: "t.util.base64.encode",
        availability: Availability::Both,
        signature: "t.util.base64.encode(s)",
        summary: "encode the bytes of s as base64; raises past the 20 MB limit",
    },
    ApiEntry {
        name: "t.util.base64.decode",
        availability: Availability::Both,
        signature: "t.util.base64.decode(s)",
        summary: "decode base64 text to bytes; raises on malformed input or past the limits of teapot decode",
    },
    ApiEntry {
        name: "t.util.base64url.encode",
        availability: Availability::Both,
        signature: "t.util.base64url.encode(s)",
        summary: "encode the bytes of s as base64url; raises past the 20 MB limit",
    },
    ApiEntry {
        name: "t.util.base64url.decode",
        availability: Availability::Both,
        signature: "t.util.base64url.decode(s)",
        summary: "decode base64url text to bytes; raises on malformed input or past the limits of teapot decode",
    },
    ApiEntry {
        name: "t.util.hex.encode",
        availability: Availability::Both,
        signature: "t.util.hex.encode(s)",
        summary: "encode the bytes of s as hex; raises past the 20 MB limit",
    },
    ApiEntry {
        name: "t.util.hex.decode",
        availability: Availability::Both,
        signature: "t.util.hex.decode(s)",
        summary: "decode hex text to bytes; raises on malformed input or past the limits of teapot decode",
    },
    ApiEntry {
        name: "t.util.url.encode",
        availability: Availability::Both,
        signature: "t.util.url.encode(s)",
        summary: "encode the bytes of s as url; raises past the 20 MB limit",
    },
    ApiEntry {
        name: "t.util.url.decode",
        availability: Availability::Both,
        signature: "t.util.url.decode(s)",
        summary: "decode url text to bytes; raises on malformed input or past the limits of teapot decode",
    },
    ApiEntry {
        name: "t.util.html.encode",
        availability: Availability::Both,
        signature: "t.util.html.encode(s)",
        summary: "encode the bytes of s as html; raises past the 20 MB limit",
    },
    ApiEntry {
        name: "t.util.html.decode",
        availability: Availability::Both,
        signature: "t.util.html.decode(s)",
        summary: "decode html text to bytes; raises on malformed input or past the limits of teapot decode",
    },
    ApiEntry {
        name: "t.util.sha1",
        availability: Availability::Both,
        signature: "t.util.sha1(data, raw)",
        summary: "sha1 of data as lowercase hex, or raw bytes when raw is true",
    },
    ApiEntry {
        name: "t.util.sha256",
        availability: Availability::Both,
        signature: "t.util.sha256(data, raw)",
        summary: "sha256 of data as lowercase hex, or raw bytes when raw is true",
    },
    ApiEntry {
        name: "t.util.md5",
        availability: Availability::Both,
        signature: "t.util.md5(data, raw)",
        summary: "md5 of data as lowercase hex, or raw bytes when raw is true",
    },
    ApiEntry {
        name: "t.util.hmac",
        availability: Availability::Both,
        signature: "t.util.hmac(alg, key, data, raw)",
        summary: "HMAC of data; alg is \"sha1\", \"sha256\" or \"md5\"; hex, or raw bytes when raw is true",
    },
    ApiEntry {
        name: "t.util.jwt.parse",
        availability: Availability::Both,
        signature: "t.util.jwt.parse(token)",
        summary: "header, payload, alg, typ, exp and signature_len of a JWT; structure only, nothing is verified",
    },
    ApiEntry {
        name: "t.util.re.find",
        availability: Availability::Both,
        signature: "t.util.re.find(pattern, s, init)",
        summary: "start, stop (1-based, inclusive) of the first match, or nil; linear-time regex, size-limited",
    },
    ApiEntry {
        name: "t.util.re.match",
        availability: Availability::Both,
        signature: "t.util.re.match(pattern, s, init)",
        summary: "match table (m[0], groups, m.named, m.start, m.stop) or nil",
    },
    ApiEntry {
        name: "t.util.re.gmatch",
        availability: Availability::Both,
        signature: "t.util.re.gmatch(pattern, s)",
        summary: "iterator of match tables",
    },
    ApiEntry {
        name: "t.util.re.gsub",
        availability: Availability::Both,
        signature: "t.util.re.gsub(pattern, s, repl, max)",
        summary: "replace matches; repl is a $1-template string, a function or a table; returns string and count",
    },
    ApiEntry {
        name: "t.util.json.encode",
        availability: Availability::Both,
        signature: "t.util.json.encode(value)",
        summary: "compact JSON text of a Lua value; raises on cycles, functions and non-UTF-8 strings",
    },
    ApiEntry {
        name: "t.util.json.decode",
        availability: Availability::Both,
        signature: "t.util.json.decode(text)",
        summary: "Lua value of JSON text; null is t.util.json.null; raises on malformed input",
    },
    ApiEntry {
        name: "t.util.json.null",
        availability: Availability::Both,
        signature: "t.util.json.null",
        summary: "the value JSON null decodes to and encodes from",
    },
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
