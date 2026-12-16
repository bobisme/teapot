//! The `[sessions]` config section.
//!
//! `[sessions]` and `[sessions.<name>]` (plan 6.6, 9.3): what a person
//! declares about a session, never a value: the login macro's name, the
//! logged-out rule text, the extra header NAMES. Values live in
//! `crate::sessions` (`project.db`). A test writes a marker value through
//! every session path and finds it nowhere in `config.toml`.
//!
//! ```toml
//! [sessions.alice]
//! login = "login-alice"            # a macro under .teapot/macros/
//! logged-out = "status:401 or res.header:location=*/login*"
//! probe = "https://app.example.test/account"  # the page `sessions check` asks
//! principal = { from = "json_pointer", expr = "/user" } # who the probe's answer names
//! headers = ["Authorization", "X-Api-Key"]   # names only; values in project.db
//! identity = ["alice", "alice@example.test"] # who the session is (authz)
//! ```
//!
//! `principal` (bn-3gsw1): how to read the logged-in principal from the
//! probe page's answer, a macro step's extract rule without its variable
//! (`teapot_core::session::PrincipalRule`). It needs `probe`. A blind scan
//! sends the probe page as its session right before and right after each
//! send that carries a label, and two principals that differ around a send
//! mark the findings of its label doubtful (docs/oob.md, "Session drift").
//!
//! `identity` (bn-28z2, `sessions set NAME --identity`): the user names,
//! e-mail addresses and ids the operator declares the session to be. They
//! are not credentials; `authz compare` takes only them as proof that a
//! page is the session's own data, never a value the target could set or
//! shape (a token's claims, the login macro's literals). Commands print
//! their number, never the values.
//!
//! Nothing declared here sends anything by itself: a declared header is
//! sent only with its value from `project.db`, and only to a destination
//! inside the session's origins (`sessions.origins`, the rule in
//! `teapot_core::session`, "Where credentials may go"), like every other
//! header, token or secret of the session. The login macro named here is
//! bound by the same rule when it resolves `{{secret:...}}`.
//!
//! The section type has no field that could hold a value: a header is a
//! name, a login is a macro name, and an unknown key is refused. A session
//! named here with no row in `project.db` has nothing live yet (no cookies,
//! no header values); a row with no entry here has no login and no
//! logged-out rule.
//!
//! `[sessions] default` (bn-4rt6, `sessions use`): the project default
//! session for originated sends, visible in `config list`, the TUI header
//! and every sending command's output; `--session` overrides it. It is a
//! plain field of [`Sessions`] next to the flattened map of named tables;
//! `default` is a reserved session name (`teapot_core::session::SessionName`)
//! so it cannot also be a table.
//!
//! Owner: bn-39r3; bn-4rt6 adds `default`. Registered in
//! `super::SECTIONS` under its slot. M4, notes/m4-layout.md.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use teapot_core::session::{
    LoggedOutRule, MAX_EXTRA_HEADERS, MAX_SESSIONS, MacroName, PrincipalRule, Session,
    SessionError, SessionName, check_header_name, check_probe,
};

use super::Applies::AtStart;
use super::{KeyInfo, Section};

/// What is declared about one session (`[sessions.<name>]`). No values.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Declared {
    /// The login macro's name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub login: Option<String>,
    /// The logged-out rule, in the filter language.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub logged_out: Option<String>,
    /// bn-oy72: the page `sessions check` probes when given no URL.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub probe: Option<String>,
    /// bn-3gsw1: how to read the principal from the probe page's answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal: Option<PrincipalRule>,
    /// Names of the extra headers the session sends (values in project.db).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub headers: Vec<String>,
    /// Who the session is: user names, e-mail addresses, ids (bn-28z2).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub identity: Vec<String>,
}

/// The checked form of [`Declared`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Resolved {
    /// The login macro.
    pub login: Option<MacroName>,
    /// The logged-out rule.
    pub logged_out: Option<LoggedOutRule>,
    /// The probe URL (bn-oy72).
    pub probe: Option<String>,
    /// bn-3gsw1: the principal rule.
    pub principal: Option<PrincipalRule>,
    /// Extra header names.
    pub headers: Vec<String>,
    /// The declared identity values.
    pub identity: Vec<String>,
}

impl Declared {
    /// Checks the declaration.
    ///
    /// # Errors
    ///
    /// [`SessionError`] for a bad macro name, an empty or long rule, a bad
    /// or forbidden header name, a header named twice, or too many.
    pub fn resolve(&self) -> Result<Resolved, SessionError> {
        let login = self.login.as_deref().map(MacroName::new).transpose()?;
        let logged_out = self
            .logged_out
            .as_deref()
            .map(LoggedOutRule::new)
            .transpose()?;
        if let Some(probe) = &self.probe {
            check_probe(probe)?;
        }
        if let Some(principal) = &self.principal {
            principal.check()?;
            if self.probe.is_none() {
                return Err(SessionError::BadPrincipal {
                    why: "it reads the probe page's answer, and the session declares no probe page (set probe too)".to_owned(),
                });
            }
        }
        if self.headers.len() > MAX_EXTRA_HEADERS {
            return Err(SessionError::TooMany {
                what: "extra header names per session",
                bound: MAX_EXTRA_HEADERS,
            });
        }
        for (i, name) in self.headers.iter().enumerate() {
            check_header_name(name)?;
            if self.headers[..i]
                .iter()
                .any(|n| n.eq_ignore_ascii_case(name))
            {
                return Err(SessionError::BadHeaderName {
                    name: teapot_core::redact::cut_for_message(name, 64),
                    why: "it is listed twice",
                });
            }
        }
        check_identity(&self.identity)?;
        Ok(Resolved {
            login,
            logged_out,
            probe: self.probe.clone(),
            principal: self.principal.clone(),
            headers: self.headers.clone(),
            identity: self.identity.clone(),
        })
    }
}

/// Checks a declared identity list: at most
/// `teapot_core::authz::identity::MAX_VALUES` values, each usable
/// (`teapot_core::authz::Identity::usable`). The error names a position,
/// never a value.
///
/// # Errors
///
/// [`SessionError::TooMany`] or [`SessionError::BadIdentity`].
pub fn check_identity(values: &[String]) -> Result<(), SessionError> {
    if values.len() > teapot_core::authz::identity::MAX_VALUES {
        return Err(SessionError::TooMany {
            what: "identity values per session",
            bound: teapot_core::authz::identity::MAX_VALUES,
        });
    }
    for (i, v) in values.iter().enumerate() {
        if !teapot_core::authz::Identity::usable(v.trim()) {
            return Err(SessionError::BadIdentity { position: i + 1 });
        }
    }
    Ok(())
}

/// Section `sessions` as written in `config.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
pub struct Sessions {
    /// The project default session (`sessions use`): the session traffic
    /// teapot originates is sent as when a command names none. Absent: no
    /// session. A session name, checked like the keys of the tables; the
    /// session itself lives in `project.db`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    /// `[sessions.<name>]` tables, by session name.
    #[serde(flatten)]
    pub named: BTreeMap<String, Declared>,
}

impl Section for Sessions {
    const NAME: &'static str = "sessions";
    const KEYS: &'static [KeyInfo] = &[
        KeyInfo::new(
            "sessions.default",
            "string",
            None,
            AtStart,
            "The session originated traffic is sent as when a command names none (none by default); set it with `sessions use`",
        )
        .change_with("sessions use"),
        KeyInfo::new(
            "sessions.<name>.login",
            "string",
            None,
            AtStart,
            "The macro (.teapot/macros/<macro>.toml) that logs the session in; no credential values",
        ),
        KeyInfo::new(
            "sessions.<name>.logged-out",
            "string",
            None,
            AtStart,
            "A filter expression over the response that means the session is logged out",
        ),
        KeyInfo::new(
            "sessions.<name>.probe",
            "string",
            None,
            AtStart,
            "The page `sessions check` asks when given no --url (an http or https URL, no query); `sessions capture` proposes it",
        ),
        KeyInfo::new(
            "sessions.<name>.principal",
            "map",
            None,
            AtStart,
            "How to read the logged-in principal from the probe page's answer, as a macro extract rule: { from = \"json_pointer\", expr = \"/user\" }; a blind scan sends the probe right before and right after each send that carries a label (needs probe)",
        ),
        KeyInfo::new(
            "sessions.<name>.headers",
            "string-list",
            Some("[]"),
            AtStart,
            "Names of extra headers the session sends; their values are kept in project.db, never here",
        ),
        KeyInfo::new(
            "sessions.<name>.identity",
            "string-list",
            Some("[]"),
            AtStart,
            "Who the session is (user names, e-mail addresses, ids): the only values authz compare takes as proof of own data; set it with `sessions set NAME --identity`",
        )
        .change_with("sessions set"),
    ];

    fn check_range(&self) -> Result<(), String> {
        self.resolve()
            .map(drop)
            .map_err(|e| format!("sessions: {e}"))
    }
}

/// A `[sessions] default` of `anon`: not a session, so no default.
#[must_use]
pub const fn is_anon_default(default: &str) -> bool {
    default.eq_ignore_ascii_case("anon")
}

impl Sessions {
    /// Every declared session, checked.
    ///
    /// # Errors
    ///
    /// [`SessionError`] for a bad or reserved session name, too many
    /// sessions, or a bad declaration.
    pub fn resolve(&self) -> Result<BTreeMap<SessionName, Resolved>, SessionError> {
        // `default = "anon"`, written before `sessions use` refused it, is
        // treated as no default (bn-slr6: `sessions list` says so and gives
        // `sessions use --none`); any other reserved or bad name is refused.
        if let Some(default) = &self.default
            && !is_anon_default(default)
        {
            SessionName::new(default)?;
        }
        if self.named.len() > MAX_SESSIONS {
            return Err(SessionError::TooMany {
                what: "sessions per project",
                bound: MAX_SESSIONS,
            });
        }
        self.named
            .iter()
            .map(|(name, declared)| Ok((SessionName::new(name)?, declared.resolve()?)))
            .collect()
    }

    /// The declaration of `name`, if any.
    #[must_use]
    pub fn get(&self, name: &SessionName) -> Option<&Declared> {
        self.named.get(name.as_str())
    }

    /// Fills the declared fields of `session` (login, logged-out rule, probe,
    /// principal rule) from
    /// its `[sessions.<name>]` table, or clears them when there is none.
    /// Returns the declared extra header names.
    ///
    /// # Errors
    ///
    /// [`SessionError`] for a bad declaration.
    pub fn apply_to(&self, session: &mut Session) -> Result<Vec<String>, SessionError> {
        let resolved = self
            .get(&session.name)
            .map(Declared::resolve)
            .transpose()?
            .unwrap_or_default();
        session.login = resolved.login;
        session.logged_out = resolved.logged_out;
        session.probe = resolved.probe;
        session.principal = resolved.principal;
        Ok(resolved.headers)
    }

    /// The declaration of `session`: its login macro, rule and extra
    /// header names (no values), for writing back with
    /// `Config::set_section`.
    pub fn declare(&mut self, session: &Session) {
        // The identity is declared only here, never held by the session:
        // keep it.
        let identity = self
            .named
            .get(session.name.as_str())
            .map_or_else(Vec::new, |d| d.identity.clone());
        let declared = Declared {
            identity,
            login: session.login.as_ref().map(|m| m.as_str().to_owned()),
            logged_out: session.logged_out.as_ref().map(|r| r.as_str().to_owned()),
            probe: session.probe.clone(),
            principal: session.principal.clone(),
            headers: session
                .headers()
                .iter()
                .map(|h| h.name().to_owned())
                .collect(),
        };
        self.named
            .insert(session.name.as_str().to_owned(), declared);
    }

    /// Removes the declaration of `name`; true when there was one.
    pub fn remove(&mut self, name: &SessionName) -> bool {
        self.named.remove(name.as_str()).is_some()
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::config::{Config, SECTIONS};

    #[test]
    fn the_default_session_is_a_key_beside_the_tables_and_is_checked() {
        let text = "[sessions]\ndefault = \"alice\"\n\n[sessions.alice]\nlogin = \"login-alice\"\n";
        let mut config = Config::parse_with(Path::new("c.toml"), text, SECTIONS).expect("valid");
        let mut sessions: Sessions = config.section().expect("section");
        assert_eq!(sessions.default.as_deref(), Some("alice"));
        assert_eq!(sessions.named.len(), 1);
        sessions.default = None;
        config.set_section(&sessions).expect("set");
        assert!(
            !config.to_text().contains("default"),
            "{}",
            config.to_text()
        );
        assert!(config.to_text().contains("login-alice"));
        for bad in [
            "[sessions]\ndefault = \"a.b\"\n",
            "[sessions]\ndefault = \"default\"\n",
            "[sessions]\ndefault = 3\n",
        ] {
            assert!(
                Config::parse_with(Path::new("c.toml"), bad, SECTIONS).is_err(),
                "{bad}"
            );
        }
        assert!(
            Sessions::KEYS
                .iter()
                .any(|k| k.key == "sessions.default" && k.change_with == Some("sessions use"))
        );
    }

    #[test]
    fn parses_named_tables_and_refuses_unknown_keys_and_names() {
        let text = "[sessions.alice]\nlogin = \"login-alice\"\nlogged-out = \"status:401\"\nheaders = [\"Authorization\"]\n\n[sessions.bob]\n";
        let config = Config::parse_with(Path::new("c.toml"), text, SECTIONS).expect("valid");
        let sessions: Sessions = config.section().expect("section");
        assert_eq!(sessions.named.len(), 2);
        let resolved = sessions.resolve().expect("resolve");
        let alice = &resolved[&SessionName::new("alice").expect("name")];
        assert_eq!(
            alice.login.as_ref().map(MacroName::as_str),
            Some("login-alice")
        );
        assert_eq!(alice.headers, ["Authorization"]);

        for bad in [
            "[sessions.alice]\nvalue = \"x\"\n",
            "[sessions.alice]\nheaders = [\"Cookie\"]\n",
            "[sessions.alice]\nheaders = [\"X-A\", \"x-a\"]\n",
            "[sessions.anon]\n",
            "[sessions.\"a.b\"]\n",
            "[sessions.alice]\nlogin = \"../etc\"\n",
            "[sessions.alice]\nheaders = [{ name = \"X\", value = \"secret\" }]\n",
            "[sessions]\nalice = \"x\"\n",
        ] {
            assert!(
                Config::parse_with(Path::new("c.toml"), bad, SECTIONS).is_err(),
                "{bad}"
            );
        }
    }
}
