//! `token edit|sign --apply FLOW` (plan 9.14): the one send of a job of
//! kind `token-apply`.
//!
//! [`run`] sends the flow's request once with the made token in place of
//! the one taken from it. The send is `token attack`'s
//! ([`crate::token_attack::send_as`]): one [`crate::job_send::send`], one
//! admission of the job (scope, the pass, the window, the per-host limiter,
//! the job's budget, stop) and one send through the session sender (which
//! draws the unit in the job and writes the audit and the flow), as
//! recorded (no session), to the flow's own destination, following nothing
//! an answer names, with origin `replay`, the tag `token-apply`, the job's
//! id and the flow as parent. Nothing here sends any other way.
//!
//! Just before the send every `jku` and `x5u` of the made token is checked
//! against the scope of that moment; one not in scope is never put on the
//! wire.
//!
//! The outcome ([`Applied`]) is decided by whether a byte was written:
//! nothing written is [`Applied::Blocked`] with the refusal's reason;
//! written, an answer that came whole and is not a challenge is
//! [`Applied::Answered`]; anything else written is
//! [`Applied::Inconclusive`]. The answer is not judged: no oracle says
//! whether the server took the token.
//!
//! Owner: bn-2r2w (M6.5, notes/m6-5-layout.md).

use asupersync::Cx;
use teapot_api::commands::token_edit::TAG;
use teapot_api::commands::token_edit::reasons::{INHERITED_KEY_URL_OFF_SCOPE, KEY_URL_OFF_SCOPE};
use teapot_core::flow::{FlowId, Origin};
use teapot_core::token::select;

use crate::job_send::Ended;
use crate::jobs::JobRef;
use crate::replay::Message;
use crate::token_attack::{Env, Target, all_in_scope, send_as};
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// The send, ready.
#[derive(Clone)]
pub struct Apply {
    /// The flow's request (`replay_source`) with the one byte range of the
    /// token taken replaced by the made token.
    pub message: Message,
    /// Every `jku` and `x5u` URL the made token's header names.
    pub key_urls: Vec<String>,
    /// Those of them kept from the token taken.
    pub inherited: Vec<String>,
    /// The token taken and the made token: credentials, withheld from every
    /// message the outcome shows, with their signatures on their own
    /// (`select::withhold_text`).
    pub withheld: Vec<String>,
}

impl std::fmt::Debug for Apply {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Apply")
            .field("key_urls", &self.key_urls)
            .finish_non_exhaustive()
    }
}

/// How the send ended (module doc).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Applied {
    /// Written, and its answer came whole and is not a challenge.
    Answered {
        /// The flow written.
        flow: Option<FlowId>,
        /// Its status.
        status: Option<u16>,
    },
    /// Written, and its answer tells nothing.
    Inconclusive {
        /// `challenged`, `outcome-unknown`, or the job's end state when a
        /// stop cut the send in flight (`stopped`, `pass-stop`).
        reason: &'static str,
        /// The flow written.
        flow: Option<FlowId>,
        /// Its status, if one came.
        status: Option<u16>,
    },
    /// Nothing was written.
    Blocked {
        /// The refusal's reason (`out-of-scope`, `pass-stop`, `stopped`,
        /// `host-blocked`, `key-url-off-scope`, ...).
        reason: String,
        /// In words; every part that holds a token withheld.
        message: String,
    },
}

/// What [`run`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApplyOutcome {
    /// Requests written: 0 or 1.
    pub sent: u64,
    /// How it ended.
    pub applied: Applied,
}

/// The reason a key URL of `apply` not in scope blocks it with:
/// `inherited-key-url-off-scope` when it was kept from the token taken.
fn key_url_reason(env_scope: &crate::gate::scope::ScopeSnapshot, apply: &Apply) -> &'static str {
    let off = apply
        .key_urls
        .iter()
        .find(|url| !all_in_scope(env_scope, std::slice::from_ref(*url)));
    match off {
        Some(url) if apply.inherited.contains(url) => INHERITED_KEY_URL_OFF_SCOPE,
        _ => KEY_URL_OFF_SCOPE,
    }
}

/// Sends `apply` to `target` once (module doc). Never fails: the end is
/// in the outcome.
pub async fn run<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    env: &Env<'_, R, D>,
    job: &JobRef,
    target: &Target,
    apply: &Apply,
) -> ApplyOutcome {
    let mut sent = 0;
    if !all_in_scope(&env.scope, &apply.key_urls) {
        return ApplyOutcome {
            sent,
            applied: Applied::Blocked {
                reason: key_url_reason(&env.scope, apply).to_owned(),
                message: "a jku or x5u URL of the made token is not in scope now, so it was never put on the wire".to_owned(),
            },
        };
    }
    let label = format!("token apply flow {}", target.flow.0);
    let answered = send_as(
        cx,
        env,
        job,
        target,
        (apply.message.clone(), label),
        (Origin::Replay, TAG),
        &mut sent,
    )
    .await;
    let applied = match answered {
        Ok(a) if a.blocked => Applied::Inconclusive {
            reason: "challenged",
            flow: a.flow,
            status: a.status,
        },
        Ok(a) => Applied::Answered {
            flow: a.flow,
            status: a.status,
        },
        Err(Ended::Unknown { flow }) => Applied::Inconclusive {
            reason: "outcome-unknown",
            flow,
            status: None,
        },
        // A stop that cut the send once it was written.
        Err(Ended::Ended(ended)) if sent > 0 => Applied::Inconclusive {
            reason: ended.state.as_str(),
            flow: None,
            status: None,
        },
        Err(ended) => blocked(ended, &apply.withheld),
    };
    ApplyOutcome { sent, applied }
}

/// Nothing was written: why, in the refusal's own words, with any token
/// and each of `withheld` (the token taken, the made token) withheld.
fn blocked(ended: Ended, withheld: &[String]) -> Applied {
    let (reason, message) = match ended {
        Ended::Refused(e) => (e.reason().to_owned(), e.message().to_owned()),
        Ended::Blocked => (
            crate::jobs::HOST_BLOCKED.to_owned(),
            "the job stopped work on this host after blocked answers".to_owned(),
        ),
        Ended::Paused => (
            "session-paused".to_owned(),
            "the session sender paused".to_owned(),
        ),
        Ended::Ended(ended) => (ended.state.as_str().to_owned(), ended.message),
        Ended::Unknown { .. } => (
            "outcome-unknown".to_owned(),
            "the send ended without an answer".to_owned(),
        ),
    };
    Applied::Blocked {
        reason,
        message: select::withhold_text(
            &message,
            &withheld.iter().map(String::as_str).collect::<Vec<_>>(),
        ),
    }
}
