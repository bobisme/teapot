//! The question the stop key asks. It names the job and says what stopping
//! does, so the yes is to one thing. The job's kind, state and reason come
//! from the store: escaped and cut like every other word the view draws.

use teapot_api::commands::jobs::JobListed;

use crate::render_backend::grid::fit;

/// Longest word of a job (kind, state, reason) put in a sentence.
const WORD: usize = 40;

/// `text` escaped and cut, without padding.
pub(super) fn word(text: &str) -> String {
    fit(text, WORD, None).trim_end().to_owned()
}

/// What the dialog asks about `job`.
pub(super) fn stop_question(job: &JobListed) -> String {
    let budget = job
        .max_requests
        .map_or_else(String::new, |max| format!(" of {max}"));
    format!(
        "Stop job #{} ({}, {}; {}{budget} requests sent)? Its requests in flight are cut, \
         nothing more is sent, and the job ends `stopped` with reason `operator`. What it already \
         wrote stays: flows, result rows and findings. Only this job stops; other jobs and relayed \
         traffic go on.",
        job.id,
        word(&job.kind),
        word(&job.state),
        job.sent,
    )
}
