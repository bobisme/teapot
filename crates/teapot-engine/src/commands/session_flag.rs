//! `--session` on the commands that send traffic (bn-2ife, plan 9.3).
//!
//! One place decides which session a send goes as, so `flows replay` and
//! `requests send` (and the senders that follow: `sessions check`, `authz
//! compare`, `macros run`, `crawl start`) say the same things:
//!
//! - Precedence: `--session`, then the project default (`sessions use`,
//!   `[sessions] default`, always a real session name), then none.
//! - `--session NAME`: that session. `--session anon`: the anonymous
//!   identity (`SessionRef::Anon`): the sender strips `Cookie`,
//!   `Authorization` and every extra header name any session declares, so
//!   a replay tests unauthenticated access and never sends the recorded
//!   credentials. `--session none`: no session at all, the request goes as
//!   recorded or built, and the default is overridden. `anon`, `none` and
//!   `default` are reserved names. A macro that names `{{secret:..}}` or
//!   `{{session..}}` needs a real session: anon and none keep its
//!   `macro-needs-session` refusal.
//! - The result names the session and where the choice came from
//!   ([`SessionUsed`]), and lists header names the session's origin rule
//!   kept off the request ([`WithheldHeaders`], never a value), with one
//!   advice line that holds the fix.
//! - An unknown name is a usage error naming the nearest sessions; the
//!   sender refuses raw bytes with a session (`session-raw`) and a paused
//!   session (`session-paused`, exit 4).
//!
//! Sending itself stays in `crate::sessions` (`ctx.sessions`): this module
//! never applies a session, it only chooses one and describes the outcome.
//!
//! `registry_tests` below holds the registry-wide test: a command that
//! declares [`CommandSpec::sends`] must have a `--session` flag, and the
//! commands that start traffic without one are listed with a reason each.

use teapot_api::commands::sessions::{
    CsrfEditUsed, CsrfUsed, SessionSource, SessionUsed, WithheldHeaders,
};
use teapot_api::registry::{Advice, AdviceLevel, CommandError};
use teapot_api::registry::{ArgClass, CommandLine};
use teapot_core::session::SessionRef;

use crate::sessions::{Sessions, Withheld};

/// The session a send goes as, chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Chosen {
    /// What to give `SessionRequest::new`: a named session, or none.
    pub reference: Option<SessionRef>,
    /// What the result says.
    pub used: SessionUsed,
}

/// Chooses the session of a send.
///
/// `flag` is `--session`; `raw` is true for bytes sent as written (a raw
/// send takes no session from the default, and an explicit one is the
/// sender's `session-raw` error).
///
/// # Errors
///
/// `bad-session-name` (exit 1) for a name that cannot be a session's;
/// `no-such-session` (exit 1) for one that does not exist, naming the
/// nearest names.
pub fn choose(sessions: &Sessions, flag: Option<&str>, raw: bool) -> Result<Chosen, CommandError> {
    if let Some(text) = flag {
        // `none`: no session at all, asked for: overrides the default.
        if text.eq_ignore_ascii_case("none") {
            return Ok(Chosen {
                reference: None,
                used: SessionUsed {
                    name: None,
                    source: SessionSource::Flag,
                },
            });
        }
        let parsed = SessionRef::parse(text).map_err(|e| {
            CommandError::usage("bad-session-name", e.to_string()).with_fix("teapot sessions list")
        })?;
        return match parsed {
            SessionRef::Anon => Ok(Chosen {
                reference: Some(SessionRef::Anon),
                used: SessionUsed {
                    name: Some("anon".to_owned()),
                    source: SessionSource::Flag,
                },
            }),
            SessionRef::Named(name) => {
                if sessions.with(&name, |_| ()).is_none() {
                    return Err(no_such_session(sessions, name.as_str()));
                }
                Ok(Chosen {
                    used: SessionUsed {
                        name: Some(name.as_str().to_owned()),
                        source: SessionSource::Flag,
                    },
                    reference: Some(SessionRef::Named(name)),
                })
            }
        };
    }
    match sessions.default_session() {
        Some(default @ SessionRef::Named(_)) if !raw => Ok(Chosen {
            used: SessionUsed {
                name: Some(default.as_str().to_owned()),
                source: SessionSource::Default,
            },
            reference: Some(default),
        }),
        _ => Ok(Chosen {
            reference: None,
            used: SessionUsed {
                name: None,
                source: SessionSource::None,
            },
        }),
    }
}

/// The `no-such-session` refusal with the nearest names (up to three).
fn no_such_session(sessions: &Sessions, wanted: &str) -> CommandError {
    let names = sessions.names();
    let mut nearest: Vec<&str> = Vec::new();
    let mut rest: Vec<&str> = names
        .iter()
        .map(teapot_core::session::SessionName::as_str)
        .collect();
    while nearest.len() < 3 {
        let Some(found) = teapot_core::filter::error::nearest(wanted, rest.iter().copied()) else {
            break;
        };
        nearest.push(found);
        rest.retain(|n| *n != found);
    }
    let message = if nearest.is_empty() {
        format!("there is no session named {wanted}")
    } else {
        format!(
            "there is no session named {wanted}; the nearest {}: {}",
            if nearest.len() == 1 { "is" } else { "are" },
            nearest.join(", ")
        )
    };
    CommandError::usage("no-such-session", message).with_fix("teapot sessions list")
}

/// The result's `withheld` from the sender's.
#[must_use]
pub fn withheld_headers(w: Withheld) -> WithheldHeaders {
    WithheldHeaders {
        names: w.names,
        reason: w.reason.to_owned(),
    }
}

/// The result's `csrf`: `None` when tracking did nothing in the send.
#[must_use]
pub fn csrf_used(report: &crate::sessions::csrf::CsrfReport) -> Option<CsrfUsed> {
    if report.refreshed.is_empty()
        && report.fetched.is_none()
        && report.note.is_none()
        && report.learned == 0
    {
        return None;
    }
    Some(CsrfUsed {
        refreshed: report
            .refreshed
            .iter()
            .map(|e| CsrfEditUsed {
                name: e.name.clone(),
                location: e.location.to_owned(),
                recognised: None,
            })
            .collect(),
        fetched: report.fetched.map(|f| f.0),
        note: report.note.map(str::to_owned),
        reason: report.reason.map(str::to_owned),
        relogin: report.relogin.map(str::to_owned),
        learned: report.learned as u64,
        source_origin: None,
        source_flow: None,
        source_method: None,
        checks: Vec::new(),
        fetches: 0,
        copies: 0,
        cookies: Vec::new(),
    })
}

/// The one advice line for withheld names: why the header did not go, and
/// the command that fixes it. Names only.
#[must_use]
pub fn withheld_advice(
    used: &SessionUsed,
    withheld: &WithheldHeaders,
    destination: &str,
) -> Advice {
    let session = used.name.as_deref().unwrap_or("the session");
    Advice::new(
        AdviceLevel::Warn,
        "session-origin",
        format!(
            "{} not sent: {destination} is not one of session {session}'s origins, and a session's headers go only to its origins",
            withheld.names.join(", ")
        ),
    )
    .with_command(CommandLine::with_classed("teapot sessions set {} --add-origin {}", &[(ArgClass::Filter, &session), (ArgClass::Filter, &destination)]))
}

#[cfg(test)]
mod registry_tests {
    /// Commands that start traffic or run code that does, and take no
    /// `--session`, with the reason each. Not flagged `sends`: this list is
    /// what the test checks them against, so a name here that is not a real
    /// command, or that later gains the flag, fails.
    ///
    /// A later bone that adds a sender sets `.sends()` and the `session`
    /// flag; it is added here only when its traffic cannot name a session.
    const EXEMPT: &[(&str, &str)] = &[
        (
            "run",
            "runs a child process whose own traffic goes through the proxy: relayed traffic, which a session never edits",
        ),
        (
            "browser",
            "launches a browser through the proxy: relayed traffic; the crawl's browser has its own session through the job",
        ),
        (
            "lua.eval",
            "a script's sends are `t.http.send`, which names its own `session =` (bn-33ca, bn-1vwh)",
        ),
        (
            "scripts.run",
            "a script's sends are `t.http.send`, which names its own `session =` (bn-33ca, bn-1vwh)",
        ),
        (
            "sessions.capture",
            "logs a session in by watching the person's own browser or running a macro: it records a session, it does not send as one (bn-17hn)",
        ),
        (
            "sessions.check",
            "probes as the session its positional NAME gives and as anon beside it: the session is the argument, there is nothing for --session to choose (bn-2pcb)",
        ),
        (
            "authz.compare",
            "sends as several sessions in one run: the references as each flow's own session or --reference, the candidates as each of --sessions (anon included); its own flags name every session, there is nothing for --session to choose (bn-yur1)",
        ),
    ];

    /// Senders that are not commands, with the reason each is not checked
    /// like one: the file under `src/` must still send through the
    /// sessions, so the entry cannot go stale.
    const NON_COMMAND_SENDERS: &[(&str, &str)] = &[(
        "lua/ops/http.rs",
        "`t.http.send{session=...}` of a script names its own session per call (bn-1vwh, bn-33ca); it is not a command",
    )];

    /// Commands that originate traffic but deliberately cannot carry a
    /// session. Doctor constructs a fresh empty GET and must never turn a
    /// diagnostic into a credentialed request.
    const SENDS_WITHOUT_SESSION: &[(&str, &str)] = &[
        (
            "doctor",
            "doctor target sends a fresh header-minimal GET and deliberately never applies project or named session credentials",
        ),
        (
            "token.attack",
            "sends one flow's request as recorded with a forged token in place of its own: the token under test is the credential, so no session may replace it or add another (bn-1hvi)",
        ),
        (
            "token.edit",
            "--apply sends one flow's request once as recorded with the edited token in place of its own: that token is the credential, so no session may replace it or add another (bn-2r2w)",
        ),
        (
            "token.sign",
            "--apply sends one flow's request once as recorded with the signed token in place of its own: that token is the credential, so no session may replace it or add another (bn-2r2w)",
        ),
    ];

    #[test]
    fn the_senders_that_are_not_commands_are_explicit() {
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for (file, why) in NON_COMMAND_SENDERS {
            assert_ne!(*why, "");
            let text = std::fs::read_to_string(src.join(file)).expect("listed sender exists");
            assert!(
                text.contains("SessionRequest"),
                "{file} no longer sends through the sessions: remove it from the list"
            );
        }
    }

    fn takes_session(info: &teapot_api::registry::CommandInfo) -> bool {
        info.spec().args.iter().any(|a| a.name == "session")
    }

    #[test]
    fn every_command_that_sends_takes_session() {
        let public = teapot_api::commands::all().expect("declarations");
        let sending: Vec<&str> = public
            .iter()
            .filter(|i| i.spec().sends)
            .map(teapot_api::registry::CommandInfo::name)
            .collect();
        // The senders on main today. A later bone adds its own name here as
        // it sets `.sends()` (bn-3v8u macros run, bn-2pcb sessions check,
        // bn-32p3 crawl start, bn-yur1 authz compare).
        for known in ["flows.replay", "requests.send", "crawl.start"] {
            assert!(sending.contains(&known), "{known} must declare .sends()");
        }
        let missing: Vec<&str> = public
            .iter()
            .filter(|i| {
                i.spec().sends
                    && !takes_session(i)
                    && !SENDS_WITHOUT_SESSION
                        .iter()
                        .any(|(name, _)| *name == i.name())
            })
            .map(teapot_api::registry::CommandInfo::name)
            .collect();
        assert!(
            missing.is_empty(),
            "{missing:?} send traffic and have no --session: add ArgHint::flag(\"session\") and the choice through commands::session_flag, or list the command in EXEMPT with the reason"
        );
    }

    #[test]
    fn sending_commands_without_sessions_are_explicit_and_current() {
        let public = teapot_api::commands::all().expect("declarations");
        for (name, why) in SENDS_WITHOUT_SESSION {
            assert!(!why.is_empty(), "{name} needs a reason");
            let info = public.iter().find(|info| info.name() == *name).expect(name);
            assert!(info.spec().sends, "{name} no longer declares .sends()");
            assert!(
                !takes_session(info),
                "{name} gained --session; remove its exception"
            );
        }
    }

    #[test]
    fn the_exemptions_are_real_commands_that_do_not_claim_to_send() {
        let public = teapot_api::commands::all().expect("declarations");
        for (name, why) in EXEMPT {
            assert!(!why.is_empty(), "{name} needs a reason");
            if let Some(info) = public.iter().find(|i| i.name() == *name) {
                assert!(
                    !info.spec().sends,
                    "{name} is exempt but declares .sends(): remove it from EXEMPT"
                );
                assert!(
                    !takes_session(info),
                    "{name} has --session: remove it from EXEMPT"
                );
            }
        }
    }

    /// A handler that hands a request to `ctx.sessions` must belong to a
    /// command that declares `.sends()`: the flag cannot be forgotten by a
    /// bone that never read this module.
    #[test]
    fn a_handler_that_sends_through_sessions_declares_sends() {
        let public = teapot_api::commands::all().expect("declarations");
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/commands");
        let mut offenders = Vec::new();
        for entry in std::fs::read_dir(&dir).expect("commands directory") {
            let path = entry.expect("entry").path();
            if path.extension().is_none_or(|e| e != "rs") {
                continue;
            }
            let stem = path
                .file_stem()
                .map_or_else(String::new, |s| s.to_string_lossy().into_owned());
            if stem == "session_flag" {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("source");
            // Code before the tests of the file only.
            let code = text.split("#[cfg(test)]").next().unwrap_or_default();
            if !(code.contains("SessionRequest::new") || code.contains("ctx.sessions.send")) {
                continue;
            }
            let dotted = stem.replace('_', ".");
            let declared = public.iter().any(|i| {
                i.spec().sends
                    && (i.name() == dotted || i.name().starts_with(&format!("{dotted}.")))
            });
            // `requests.rs` is `requests.send`.
            if !declared {
                offenders.push(stem);
            }
        }
        assert!(
            offenders.is_empty(),
            "{offenders:?} send through ctx.sessions: their command must declare .sends() (and take --session)"
        );
    }
}
