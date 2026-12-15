//! One step of a macro as the base request of another job: `fuzz start
//! --macro NAME --step N` (bn-2ouu) and `scan start --macro NAME --step N`
//! (bn-3w0b).
//!
//! The steps before step N run through the runner ([`run_in_job`]) inside
//! the caller's job (its admission, its budget, its session), binding the
//! values step N needs; step N is then built with those values and nothing
//! sent ([`fresh_step`]): the caller writes its payload into the built
//! request and sends it through its own seam. [`MacroEach`] says how often
//! the earlier steps run again; [`class_word`] is the answer class an expiry
//! is judged by.
//!
//! Owner: bn-2ouu (moved here by bn-3w0b so both callers share it).

use asupersync::Cx;
use teapot_api::commands::fuzz::reasons;
use teapot_api::registry::{CommandError, reason};
use teapot_core::macros::Macro;
use teapot_core::session::SessionRef;

use super::run::{Built, Checked, MacroEnv, Variables, run_edited_step, run_in_job};
use crate::jobs::JobRef;
use crate::upstream::dial::Dial;
use crate::upstream::resolve::Resolve;

/// How often the steps before the tested one run again (plan 9.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MacroEach {
    /// Once, and again whenever step N's answer class differs from the first
    /// (an expired value).
    Once,
    /// Again for every tested request.
    Request,
}

impl MacroEach {
    /// The word on the command line and in the result.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Once => "once",
            Self::Request => "request",
        }
    }

    /// `--macro-each once|request`; `once` when not given.
    ///
    /// # Errors
    ///
    /// `bad-step` for any other word (usage, exit 1).
    pub fn parse(each: Option<&str>) -> Result<Self, CommandError> {
        match each {
            None | Some("once") => Ok(Self::Once),
            Some("request") => Ok(Self::Request),
            Some(other) => Err(CommandError::usage(
                reasons::BAD_STEP,
                format!(
                    "--macro-each takes `once` or `request`, not `{}`",
                    teapot_api::registry::clipped_for_record(other, 64)
                        .chars()
                        .map(|c| if c.is_control() { '?' } else { c })
                        .collect::<String>()
                ),
            )),
        }
    }
}

/// An answer's class as an expiry is judged: a challenge is `blocked`,
/// otherwise the status class (`none` without a status).
#[must_use]
pub const fn class_word(status: Option<u16>, blocked: bool) -> &'static str {
    if blocked {
        return "blocked";
    }
    match status {
        Some(s) => match s / 100 {
            1 => "1xx",
            2 => "2xx",
            3 => "3xx",
            4 => "4xx",
            _ => "5xx",
        },
        None => "none",
    }
}

/// The steps before step `step` (from 1) of `mac` bind its values, and step
/// `step` is built ready to send (its substitutions applied, nothing sent).
///
/// The earlier steps run only when `vars` is `None` (then `vars` holds what
/// they bound); `sent` counts what they wrote (each one unit of `job`). An
/// earlier step that does not complete is the error: the caller stops, it is
/// never retried here.
///
/// # Errors
///
/// The failed step's error (its reason: `outcome-unknown`, `extract-missing`,
/// `blocked`, the job's end, ...), or why step `step` could not be built.
#[allow(
    clippy::too_many_arguments,
    reason = "the runner's context, the step, and the caller's two counters"
)]
pub(crate) async fn fresh_step<R: Resolve + 'static, D: Dial>(
    cx: &Cx,
    macro_env: &MacroEnv<'_, R, D>,
    job: &JobRef,
    mac: &Macro,
    step: usize,
    checked: &Checked,
    session: Option<&SessionRef>,
    vars: &mut Option<Variables>,
    sent: &mut u64,
) -> Result<Built, CommandError> {
    if vars.is_none() {
        let prep = Box::pin(run_in_job(
            cx,
            macro_env,
            job,
            mac,
            session,
            Variables::new(),
            Some(step - 1),
        ))
        .await;
        *sent += prep.sent;
        if let Some(failure) = prep.failure {
            return Err(failure.error);
        }
        *vars = Some(prep.variables);
    }
    let current = vars.clone().unwrap_or_default();
    let mut captured: Option<Built> = None;
    let mut hook = |built: Built| {
        captured = Some(built);
        Err(CommandError::system(
            "step-captured",
            "the step was built to be tested, not sent alone",
        ))
    };
    let edited = Box::pin(run_edited_step(
        cx,
        macro_env,
        job,
        mac,
        step - 1,
        session,
        checked,
        current,
        &mut hook,
        None,
    ))
    .await;
    captured.ok_or_else(|| {
        edited.failure.map_or_else(
            || CommandError::system(reason::INTERNAL, "the macro step was not built"),
            |f| f.error,
        )
    })
}

/// The steps before step `step` (from 1) that change state, from 1.
#[must_use]
pub fn earlier_changing(mac: &Macro, step: usize) -> Vec<usize> {
    mac.state_changing_steps()
        .into_iter()
        .filter(|&s| s < step)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_class_is_the_status_class_or_blocked() {
        assert_eq!(class_word(Some(200), false), "2xx");
        assert_eq!(class_word(Some(409), false), "4xx");
        assert_eq!(class_word(Some(200), true), "blocked");
        assert_eq!(class_word(None, false), "none");
    }

    #[test]
    fn macro_each_takes_two_words() {
        assert_eq!(MacroEach::parse(None).ok(), Some(MacroEach::Once));
        assert_eq!(
            MacroEach::parse(Some("request")).ok(),
            Some(MacroEach::Request)
        );
        let e = MacroEach::parse(Some("\u{1b}x")).expect_err("refused");
        assert_eq!(e.reason(), reasons::BAD_STEP);
        assert!(!e.message().contains('\u{1b}'));
    }
}
