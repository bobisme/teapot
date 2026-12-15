//! The scripts compiled into the binary (plan 8.3; bn-3vtc), from
//! `crates/teapot-lua/bundled/*.lua` with `include_str!` (no new
//! dependency).
//!
//! A user or project file of the same name overrides one. Bundled scripts
//! are trusted as teapot's own: they need no approval.
//!
//! [`ALL`] is the scripts (loaded like any other, first); [`LIBRARY`] is the
//! bundled modules a script may `require` by name. Both are empty in M3:
//! the first bundled checks arrive with `t.check` in M5. To add one, put the
//! file in `crates/teapot-lua/bundled/` and a row here:
//!
//! ```text
//! Bundled { name: "security-headers", text: include_str!("../../bundled/security-headers.lua") },
//! ```
//!
//! Owner: bn-3vtc.

/// One file compiled into the binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bundled {
    /// The script's name (its file stem) or the module's `require` name.
    pub name: &'static str,
    /// The Lua source.
    pub text: &'static str,
}

/// The bundled scripts, in load order.
pub const ALL: &[Bundled] = &[
    // M5 (notes/m5-layout.md): each bone adds its rows directly under its own
    // slot, one file per row in `crates/teapot-lua/bundled/`, named by the
    // check family (`passive-headers.lua`, `active-xss.lua`, ...).
    // bn-3j26: passive security headers, cookies, CORS.
    Bundled {
        name: "passive-headers",
        text: include_str!("../../bundled/passive-headers.lua"),
    },
    Bundled {
        name: "passive-cookies",
        text: include_str!("../../bundled/passive-cookies.lua"),
    },
    Bundled {
        name: "passive-cors",
        text: include_str!("../../bundled/passive-cors.lua"),
    },
    // bn-3cr6: passive information disclosure and transport.
    Bundled {
        name: "passive-disclosure",
        text: include_str!("../../bundled/passive-disclosure.lua"),
    },
    Bundled {
        name: "passive-secrets",
        text: include_str!("../../bundled/passive-secrets.lua"),
    },
    Bundled {
        name: "passive-transport",
        text: include_str!("../../bundled/passive-transport.lua"),
    },
    // bn-zuh1: passive JWT and CSRF.
    Bundled {
        name: "passive-jwt",
        text: include_str!("../../bundled/passive-jwt.lua"),
    },
    Bundled {
        name: "passive-csrf",
        text: include_str!("../../bundled/passive-csrf.lua"),
    },
    // bn-1fcx: lead rules (per flow).
    Bundled {
        name: "lead-rules",
        text: include_str!("../../bundled/lead-rules.lua"),
    },
    // bn-1yet: active reflected XSS.
    Bundled {
        name: "active-xss",
        text: include_str!("../../bundled/active-xss.lua"),
    },
    // bn-3v0p: active SQL injection.
    Bundled {
        name: "active-sqli",
        text: include_str!("../../bundled/active-sqli.lua"),
    },
    // bn-1stm: active OS command injection.
    Bundled {
        name: "active-oscmd",
        text: include_str!("../../bundled/active-oscmd.lua"),
    },
    // bn-4xv0: active server-side template injection.
    Bundled {
        name: "active-ssti",
        text: include_str!("../../bundled/active-ssti.lua"),
    },
    // bn-3s39: active path traversal.
    Bundled {
        name: "active-path-traversal",
        text: include_str!("../../bundled/active-path-traversal.lua"),
    },
    // bn-3bdi: active XXE.
    Bundled {
        name: "active-xxe",
        text: include_str!("../../bundled/active-xxe.lua"),
    },
    // bn-j2ux: active open redirect, CRLF, header injection.
    Bundled {
        name: "active-redirect-crlf",
        text: include_str!("../../bundled/active-redirect-crlf.lua"),
    },
    // bn-3vn4: active host header injection, CORS origin reflection.
    Bundled {
        name: "active-host-cors",
        text: include_str!("../../bundled/active-host-cors.lua"),
    },
    // bn-1455: active exposed files.
    Bundled {
        name: "active-exposed",
        text: include_str!("../../bundled/active-exposed.lua"),
    },
    // bn-3bhm: second-order stored XSS and SSTI (opt-in, `--stored`).
    Bundled {
        name: "active-stored",
        text: include_str!("../../bundled/active-stored.lua"),
    },
    // bn-283t: blind SSRF, XXE, command and template injection with an
    // out-of-band callback (planned only with `[oob]`).
    Bundled {
        name: "active-oob",
        text: include_str!("../../bundled/active-oob.lua"),
    },
];

/// The bundled modules (`require("<name>")` from any script).
pub const LIBRARY: &[Bundled] = &[
    // bn-g3fx: what a passive check could see, for an honest "all clear".
    Bundled {
        name: "completeness",
        text: include_str!("../../bundled/completeness.lua"),
    },
];

/// The bundled module called `name`.
#[must_use]
pub fn library(name: &str) -> Option<&'static Bundled> {
    LIBRARY.iter().find(|b| b.name == name)
}
