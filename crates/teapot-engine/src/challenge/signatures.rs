//! Challenge signatures from config and Lua.
//!
//! Signatures from `[challenge] signatures` and from Lua
//! (`t.challenge.signature{...}`, data only, collected at script load) are
//! compiled into the core matcher beside the bundled table. They only add:
//! an id equal to a bundled one, to a config one or to another script's is
//! refused, naming both places (no shadowing, nothing is disabled
//! silently). The engine builds ONE matcher from the bundled table, the
//! config and the signatures of the scripts that run now, and swaps it in
//! ([`Binding::rebuild`]) after every change of the script set: a reload or
//! the removal of a script rebuilds without that script's signatures, and a
//! rebuild that fails leaves the previous matcher in force. A flow already
//! tagged keeps its tag.
//!
//! Limits (a signature is untrusted input even from a trusted script): 64
//! per source, [`teapot_core::challenge::max_user_total`] in all, the
//! per-signature checks of `Signature::check_user`. A script that breaks a
//! limit fails its load (`teapot_lua::api::challenge`; the engine's
//! [`refuse_clashes`] for the config and total); a bad config is refused
//! when it is read.
//!
//! An untrusted project script is not loaded, so it has no registrations
//! and adds nothing here.
//!
//! Owner: bn-1jao (M4, notes/m4-layout.md).

use std::collections::BTreeMap;
use std::fmt;
use std::sync::OnceLock;

use teapot_core::challenge::{
    Matcher, Signature, SignatureError, UserSignatureError, is_bundled_id, max_user_total,
};
use teapot_lua::error::{ErrorKind, ScriptError};
use teapot_lua::loader::Prepared;
use teapot_lua::registrations::Registrations;

use super::Challenges;
use crate::lua::loader::{ScriptSet, ScriptStatus};

/// Where a signature came from, for messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Origin {
    /// The bundled table.
    Bundled,
    /// `[challenge] signatures`, by index.
    Config(usize),
    /// A script, by name and the line of the call.
    Script {
        /// The script's name.
        name: String,
        /// The line of its `t.challenge.signature` call.
        line: Option<u32>,
    },
}

impl fmt::Display for Origin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bundled => f.write_str("the bundled signatures"),
            Self::Config(i) => write!(f, "config `challenge.signatures[{i}]`"),
            Self::Script {
                name,
                line: Some(l),
            } => {
                write!(f, "script `{}` line {l}", name.escape_default())
            }
            Self::Script { name, line: None } => write!(f, "script `{}`", name.escape_default()),
        }
    }
}

/// Why the signatures cannot be built into a matcher.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    /// One id declared in two places.
    #[error(
        "challenge signature id `{id}` is declared by {first} and by {second}; ids are unique, choose another"
    )]
    Duplicate {
        /// The id.
        id: String,
        /// The first place.
        first: Origin,
        /// The place that clashes.
        second: Origin,
    },
    /// More signatures than the matcher takes.
    #[error("{count} extra challenge signatures; at most {max} are allowed in all")]
    TooMany {
        /// How many were declared.
        count: usize,
        /// The most allowed.
        max: usize,
    },
    /// A signature the checks refuse.
    #[error("{origin}: {error}")]
    Refused {
        /// Where it is.
        origin: Origin,
        /// Why.
        error: UserSignatureError,
    },
    /// The matcher did not compile (not expected after the checks).
    #[error("the challenge matcher did not compile: {0}")]
    Compile(#[from] SignatureError),
}

/// The signatures of the scripts that run, with the script's name.
pub struct ScriptSignatures<'a> {
    /// The script.
    pub name: &'a str,
    /// What it registered.
    pub registrations: &'a Registrations,
}

/// The matcher for the bundled table plus `config` plus `scripts`, in that
/// order. Pure: nothing is put in force.
///
/// # Errors
///
/// [`BuildError`] for a duplicate id, too many signatures, or a signature
/// the checks refuse.
pub fn build(
    config: &[Signature],
    scripts: &[ScriptSignatures<'_>],
) -> Result<Matcher, BuildError> {
    let mut declared: Vec<(Origin, &Signature)> = config
        .iter()
        .enumerate()
        .map(|(i, s)| (Origin::Config(i), s))
        .collect();
    for script in scripts {
        for reg in &script.registrations.signatures {
            let origin = Origin::Script {
                name: script.name.to_owned(),
                line: reg.line,
            };
            declared.push((origin, &reg.signature));
        }
    }
    let mut seen: BTreeMap<&str, &Origin> = BTreeMap::new();
    for (origin, s) in &declared {
        s.check_user().map_err(|error| BuildError::Refused {
            origin: origin.clone(),
            error,
        })?;
        let first = if is_bundled_id(&s.id) {
            Some(Origin::Bundled)
        } else {
            seen.insert(&s.id, origin).cloned()
        };
        if let Some(first) = first {
            return Err(BuildError::Duplicate {
                id: s.id.clone(),
                first,
                second: origin.clone(),
            });
        }
    }
    let max = max_user_total();
    if declared.len() > max {
        return Err(BuildError::TooMany {
            count: declared.len(),
            max,
        });
    }
    let all: Vec<Signature> = declared.into_iter().map(|(_, s)| s.clone()).collect();
    Ok(Matcher::bundled_with(&all)?)
}

/// What the engine keeps to rebuild the matcher: the shared matcher and the
/// config's signatures.
pub struct Binding {
    challenges: Challenges,
    config: Vec<Signature>,
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Binding")
            .field("config_signatures", &self.config.len())
            .finish_non_exhaustive()
    }
}

impl Binding {
    /// Binds to `challenges` with the config's `signatures` and puts the
    /// bundled-plus-config matcher in force at once.
    ///
    /// # Errors
    ///
    /// [`BuildError`] when the config's signatures cannot be built (the
    /// config check on open refuses these first, so this is a guard).
    pub fn new(challenges: Challenges, config: Vec<Signature>) -> Result<Self, BuildError> {
        let matcher = build(&config, &[])?;
        warn_every_200(&config);
        challenges.replace(matcher);
        Ok(Self { challenges, config })
    }

    /// The config's signatures.
    #[must_use]
    pub fn config(&self) -> &[Signature] {
        &self.config
    }

    /// Rebuilds the matcher from the config and the scripts that run in
    /// `set`, and swaps it in. On a failure the previous matcher stays in
    /// force and the reason is logged and returned.
    ///
    /// # Errors
    ///
    /// [`BuildError`].
    pub fn rebuild(&self, set: &ScriptSet) -> Result<(), BuildError> {
        let running: Vec<ScriptSignatures<'_>> = set
            .scripts
            .iter()
            .filter(|e| {
                matches!(
                    e.status,
                    ScriptStatus::Loaded
                        | ScriptStatus::Failed {
                            previous_running: true,
                            ..
                        }
                )
            })
            .map(|e| ScriptSignatures {
                name: &e.id.name,
                registrations: &e.registrations,
            })
            .collect();
        match build(&self.config, &running) {
            Ok(matcher) => {
                for s in &running {
                    let own: Vec<Signature> = s
                        .registrations
                        .signatures
                        .iter()
                        .map(|r| r.signature.clone())
                        .collect();
                    warn_every_200(&own);
                }
                tracing::debug!(
                    signatures = matcher.len(),
                    generation = set.generation.0,
                    "challenge matcher rebuilt"
                );
                self.challenges.replace(matcher);
                Ok(())
            }
            Err(error) => {
                tracing::error!(%error, "challenge signatures not applied; the previous matcher stays in force");
                Err(error)
            }
        }
    }
}

/// A body signature that includes status 200 holds every 200 from every
/// host up to `prefix-wait-ms`: legal, said once per load.
fn warn_every_200(signatures: &[Signature]) {
    for id in ids_holding_every_200(signatures) {
        tracing::warn!(
            id = %id.escape_default(),
            "this challenge signature reads the body of every 200 response: each 200 from every host is held up to [challenge] prefix-wait-ms"
        );
    }
}

/// The ids among `signatures` that read the body of every `200` (the
/// decision behind the load warning).
#[must_use]
pub fn ids_holding_every_200(signatures: &[Signature]) -> Vec<&str> {
    signatures
        .iter()
        .filter(|s| s.holds_every_200())
        .map(|s| s.id.as_str())
        .collect()
}

/// The slot of an engine's binding (`Lua` field; set once, at start-up).
pub type Slot = OnceLock<Binding>;

/// Fails a prepared script whose signatures clash with the config's ids or
/// pass the total.
///
/// Called on each state's answer, in load order, before the loader decides:
/// the script then keeps its previous revision (M3's rule for a load error).
pub fn refuse_clashes(prepared: &mut Prepared, names: &[String], config: &[Signature]) {
    let max = max_user_total();
    let mut total = config.len();
    for (answer, name) in prepared.iter_mut().zip(names) {
        let Ok(registrations) = answer else {
            continue;
        };
        let mut refusal: Option<(String, Option<u32>)> = None;
        for reg in &registrations.signatures {
            if let Some(i) = config.iter().position(|c| c.id == reg.signature.id) {
                refusal = Some((
                    format!(
                        "t.challenge.signature: id `{}` is already declared by {}; ids are unique, choose another",
                        reg.signature.id,
                        Origin::Config(i)
                    ),
                    reg.line,
                ));
                break;
            }
        }
        if refusal.is_none() && total + registrations.signatures.len() > max {
            refusal = Some((
                format!(
                    "t.challenge.signature: the scripts and the config together would declare more than {max} signatures"
                ),
                registrations.signatures.last().and_then(|r| r.line),
            ));
        }
        if let Some((message, line)) = refusal {
            let e = ScriptError::new(name.clone(), ErrorKind::Load, message);
            *answer = Err(match line {
                Some(l) => e.at_line(l),
                None => e,
            });
        } else {
            total += registrations.signatures.len();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teapot_core::challenge::{HeaderMatch, bundled_signatures};
    use teapot_lua::registrations::SignatureReg;

    fn sig(id: &str) -> Signature {
        Signature {
            id: id.into(),
            vendor: "acme".into(),
            status: Some([403].into()),
            header: Some(HeaderMatch {
                name: "x-acme".into(),
                value: "*".into(),
            }),
            body_prefix: None,
            prefix_bytes: 64,
        }
    }

    fn regs(ids: &[&str]) -> Registrations {
        Registrations {
            signatures: ids
                .iter()
                .enumerate()
                .map(|(n, id)| SignatureReg {
                    signature: sig(id),
                    line: u32::try_from(n + 1).ok(),
                })
                .collect(),
            ..Registrations::default()
        }
    }

    #[test]
    fn only_a_body_signature_naming_200_is_warned_about() {
        let body = |id: &str, codes: &[u16]| Signature {
            body_prefix: Some("x".into()),
            status: Some(codes.iter().copied().collect()),
            header: None,
            ..sig(id)
        };
        let list = [
            body("wall-403", &[403]),
            body("wall-200", &[200, 403]),
            sig("header-only"),
            Signature {
                status: Some([200].into()),
                ..sig("header-200")
            },
        ];
        assert_eq!(ids_holding_every_200(&list), ["wall-200"]);
        assert_eq!(ids_holding_every_200(&[]), Vec::<&str>::new());
    }

    #[test]
    fn sources_add_and_never_shadow() {
        let first = regs(&["one"]);
        let m = build(
            &[sig("cfg")],
            &[ScriptSignatures {
                name: "a",
                registrations: &first,
            }],
        )
        .expect("builds");
        assert_eq!(m.len(), bundled_signatures().len() + 2);
        // A bundled id, a config id and another script's id: each names both places.
        let e = build(&[sig("cloudflare-mitigated")], &[]).expect_err("bundled");
        assert!(
            matches!(
                e,
                BuildError::Duplicate {
                    first: Origin::Bundled,
                    ..
                }
            ),
            "{e}"
        );
        let clash = regs(&["cfg"]);
        let e = build(
            &[sig("cfg")],
            &[ScriptSignatures {
                name: "b",
                registrations: &clash,
            }],
        )
        .expect_err("config");
        let text = e.to_string();
        assert!(
            text.contains("challenge.signatures[0]") && text.contains("script `b` line 1"),
            "{text}"
        );
        let twin = regs(&["one"]);
        let e = build(
            &[],
            &[
                ScriptSignatures {
                    name: "a",
                    registrations: &first,
                },
                ScriptSignatures {
                    name: "c",
                    registrations: &twin,
                },
            ],
        )
        .expect_err("scripts");
        assert!(e.to_string().contains("script `a`") && e.to_string().contains("script `c`"));
    }

    #[test]
    fn a_script_that_clashes_with_the_config_or_the_total_fails_its_load() {
        let mut prepared: Prepared = vec![Ok(regs(&["fine"])), Ok(regs(&["cfg"])), Ok(regs(&[]))];
        let names = ["a", "b", "c"].map(str::to_owned).to_vec();
        refuse_clashes(&mut prepared, &names, &[sig("cfg")]);
        assert!(prepared[0].is_ok());
        let e = prepared[1].as_ref().expect_err("clash");
        assert!(
            e.message.contains("challenge.signatures[0]"),
            "{}",
            e.message
        );
        assert_eq!(e.line, Some(1));
        assert!(prepared[2].is_ok());

        let many: Vec<String> = (0..max_user_total()).map(|i| format!("s{i}")).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        let mut prepared: Prepared = vec![Ok(regs(&refs)), Ok(regs(&["one-more"]))];
        refuse_clashes(&mut prepared, &["a".into(), "b".into()], &[]);
        assert!(prepared[0].is_ok());
        assert!(
            prepared[1]
                .as_ref()
                .expect_err("over")
                .message
                .contains("more than")
        );
    }
}
