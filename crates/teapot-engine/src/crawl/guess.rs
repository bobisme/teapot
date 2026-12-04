//! The crawl mode guess (plan 2, 9.1; bn-2jcp): what `crawl start` with no
//! `--mode` decides from the seed page, and how it says so.
//!
//! The crawl job starts in HTTP mode and sends the seed as its first
//! request, the one an HTTP crawl sends first: one admitted unit, never
//! sent twice. The decoded answer goes to
//! [`teapot_core::crawl::shell::inspect`] once, and [`decide`] turns that
//! into a [`ModeGuess`]:
//!
//! | The first page | Chromium usable | Mode | `reason` |
//! |---|---|---|---|
//! | a JavaScript shell | yes | browser, in the same job | the shell's code (`mount-element`, ...) |
//! | a JavaScript shell | no | http | the shell's code, and `browser_unavailable` says why browser mode was not used |
//! | an HTML page that is not a shell | any | http | `not-a-shell` |
//! | not HTML | any | http | `seed-not-html` |
//! | no answer (refused, failed, unknown outcome, blocked) | any | http | `seed-failed` |
//!
//! A redirect of the seed is followed by the crawl's own redirect rule (the
//! target is queued, judged and spent like any request) and the page that
//! answers is the one inspected, after at most [`MAX_SEED_HOPS`] hops; the
//! `robots.txt` and `sitemap.xml` of the seed's origin are queued before a
//! redirect's target, so they are fetched first. With several seeds
//! (`--from`) the decision is made from the first.
//!
//! # Switching modes
//!
//! A switch is made in the same job: same id, same budgets (the units the
//! HTTP part spent are the job's, so `--max-requests` bounds the sum of
//! both parts), the seed's fetch counted as a page. The browser starts
//! from the seeds as `--mode browser` does, through the same checks (the
//! approved browser config, the display, the CA) before the job, and its
//! sandbox is verified before and after each page, as ever: a browser that
//! cannot show its sandbox ends the crawl `browser-sandbox-off` or
//! `browser-sandbox-unavailable`. The browser loads the seed as its own
//! first page (a second request, which spends a unit of its own: the
//! guess's fetch was an HTTP request).
//!
//! # The page chooses only the mode
//!
//! The seed's page is attacker-controlled: it can make itself look like a
//! shell or not. The worst it can do is choose the mode. The guess never
//! relaxes anything: both modes run under the same job budgets, scope, pass
//! and avoid rules, and `--forms`, `--robots`, `--depth` and `--max-pages`
//! are the same in both. The page is inspected once, after a bounded read
//! (the HTML cap, [`crate::crawl::http::MAX_HTML_BYTES`]; the reader's own
//! node, depth and attribute caps, `teapot_core::html`), and the result
//! holds a reason code, counts and one selector of a fixed table: never
//! page text.
//!
//! Owner: bn-2jcp (M4).

use teapot_api::commands::crawl::{CrawlMode, ModeGuess, ShellFacts};
use teapot_api::registry::{CommandLine, redacted_note};
use teapot_core::crawl::shell::Inspection;

/// Most redirect hops of the seed followed before the guess gives up and
/// says `seed-failed` (the crawl goes on in HTTP mode).
pub const MAX_SEED_HOPS: u32 = 5;

/// `reason`: an HTML page that is not a shell.
pub const NOT_A_SHELL: &str = "not-a-shell";
/// `reason`: the seed's answer is not an HTML page.
pub const SEED_NOT_HTML: &str = "seed-not-html";
/// `reason`: the seed got no answer to read.
pub const SEED_FAILED: &str = "seed-failed";

/// What the crawl read of the seed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SeedRead {
    /// An HTML page, inspected.
    Inspected(Inspection),
    /// An answer that is not HTML.
    NotHtml,
    /// No answer to read.
    Failed,
}

/// The guess before the seed is read: whether a Chromium is usable (and, if
/// not, why), and the commands that force either mode.
#[must_use]
pub fn pending(unavailable: Option<String>, overrides: Vec<CommandLine>) -> ModeGuess {
    // bn-3o32: a line recording changed is no command: its slot is null.
    let overrides_redacted = overrides.iter().any(CommandLine::is_redacted);
    // bn-13yf round 10: one that holds text of no class is null where stored.
    let overrides_held = overrides
        .iter()
        .any(|o| o.is_unstored() && !o.is_redacted());
    let overrides = overrides.into_iter().map(Some).collect();
    ModeGuess {
        decided: false,
        mode: None,
        indicated: None,
        reason: None,
        facts: None,
        browser_available: unavailable.is_none(),
        browser_unavailable: unavailable,
        overrides,
        overrides_redacted,
        overrides_held,
    }
}

/// The decision for what the crawl read of the seed. `may_switch`: a
/// usable Chromium (the crawl switches to browser mode on a shell).
#[must_use]
pub fn decide(pending: &ModeGuess, read: &SeedRead, may_switch: bool) -> ModeGuess {
    let mut guess = pending.clone();
    guess.decided = true;
    let (indicated, reason, facts) = match read {
        SeedRead::Inspected(i) => {
            let facts = ShellFacts {
                visible_chars: i.facts.visible_chars as u64,
                mount: i.facts.mount.map(str::to_owned),
                scripts: i.facts.scripts as u64,
                noscript_hint: i.facts.noscript_hint,
                cut: i.facts.cut,
            };
            match i.reason {
                Some(r) => (CrawlMode::Browser, r.code.as_str(), Some(facts)),
                None => (CrawlMode::Http, NOT_A_SHELL, Some(facts)),
            }
        }
        SeedRead::NotHtml => (CrawlMode::Http, SEED_NOT_HTML, None),
        SeedRead::Failed => (CrawlMode::Http, SEED_FAILED, None),
    };
    let mode = if indicated == CrawlMode::Browser && may_switch {
        CrawlMode::Browser
    } else {
        CrawlMode::Http
    };
    guess.mode = Some(mode.as_str().to_owned());
    guess.indicated = Some(indicated.as_str().to_owned());
    guess.reason = Some(reason.to_owned());
    guess.facts = facts;
    if indicated != CrawlMode::Browser || may_switch {
        guess.browser_unavailable = None;
    }
    guess
}

/// The guess in one or two sentences, for the advice of a result. Counts, a
/// code and a selector of a fixed table, and the commands (their URL is
/// already shell-quoted).
#[must_use]
pub fn describe(guess: &ModeGuess) -> String {
    // bn-2u5h (lead item 15): one short sentence: the mode, the reason code
    // and the override; the facts and the Chromium probe stay in the
    // `mode_guess` block.
    if !guess.decided {
        // bn-2u26: each command in backticks, so the CLI adds the project
        // the call named (`crates/teapot/src/printed.rs`), as to a `Next:`.
        let overrides = guess
            .overrides
            .iter()
            .map(|o| override_words(o.as_ref(), guess.overrides_redacted, guess.overrides_held))
            .collect::<Vec<_>>()
            .join(" or ");
        return format!(
            "mode: decided at the first fetch; to choose one: {overrides}{}",
            redacted_note(guess.overrides_redacted)
        );
    }
    let mode = guess.mode.as_deref().unwrap_or("http");
    let reason = guess.reason.as_deref().unwrap_or("-");
    let other = if mode == "browser" { "http" } else { "browser" };
    let suffix = format!("--mode {other}");
    // The overrides are `http` then `browser`; a redacted one has no text.
    let at = usize::from(other == "browser");
    let force = match guess.overrides.get(at) {
        Some(Some(o)) if o.as_str().contains(&suffix) => {
            format!(
                "; to force {other}: {}",
                override_words(Some(o), false, false)
            )
        }
        Some(None) if guess.overrides_redacted || guess.overrides_held => format!(
            "; to force {other}: {}",
            override_words(None, guess.overrides_redacted, guess.overrides_held)
        ),
        _ => String::new(),
    };
    format!(
        "mode: {mode} ({reason}){force}{}",
        redacted_note(guess.overrides_redacted && !force.is_empty())
    )
}

/// One override in a sentence (bn-3o32): the line in backticks (a redacted
/// one is only text here, with the note after the sentence), or a phrase for
/// a slot that is null because it was redacted or held what was typed.
fn override_words(line: Option<&CommandLine>, redacted: bool, held: bool) -> String {
    // bn-1fva: a stored line not checked against the project's names is no
    // command: it stands as not stored.
    let held = held || line.is_some_and(CommandLine::is_unverified);
    line.filter(|l| !l.is_unverified()).map_or_else(
        || {
            if redacted {
                // bn-1fva: not stored, which is what is known; a value the
                // record left out need not be a credential.
                HELD_WORDS_REDACTED.to_owned()
            } else if held {
                HELD_WORDS_FORCE.to_owned()
            } else {
                "the command that forces it".to_owned()
            }
        },
        |line| format!("`{line}`"),
    )
}

/// The phrase for an override stored as null because recording changed it
/// (bn-1fva: it says the line is not stored).
const HELD_WORDS_REDACTED: &str =
    "the same call with --mode set (its line is not stored: the record left values of it out)";

/// The phrase for an override stored as null because it repeats what the
/// caller typed (bn-13yf round 10).
const HELD_WORDS_FORCE: &str =
    "the same call with --mode set (its line repeats what you typed, which is not stored)";

#[cfg(test)]
mod tests {
    use teapot_core::crawl::shell::inspect;

    use super::*;

    fn pend(unavailable: Option<&str>) -> ModeGuess {
        pending(
            unavailable.map(str::to_owned),
            vec![
                CommandLine::fixed("teapot crawl start u --mode http"),
                CommandLine::fixed("teapot crawl start u --mode browser"),
            ],
        )
    }

    const SHELL: &[u8] = b"<body><div id=\"root\"></div><script type=\"module\"></script>";
    const PAGE: &[u8] = b"<body><h1>Hello</h1><p>This is a long enough page of plain server-rendered text for anybody to read, with no script at all, so a crawler gets everything from the HTML itself and needs no browser.</p>";

    #[test]
    fn a_shell_with_a_chromium_is_browser_and_without_one_says_why_not() {
        let read = SeedRead::Inspected(inspect(SHELL));
        let yes = decide(&pend(None), &read, true);
        assert_eq!(yes.mode.as_deref(), Some("browser"));
        assert_eq!(yes.reason.as_deref(), Some("mount-element"));
        assert_eq!(
            yes.facts.as_ref().and_then(|f| f.mount.as_deref()),
            Some("#root")
        );
        assert!(yes.browser_unavailable.is_none() && yes.browser_available);

        let no = decide(&pend(Some("no Chromium found")), &read, false);
        assert_eq!(no.mode.as_deref(), Some("http"));
        assert_eq!(no.indicated.as_deref(), Some("browser"));
        assert_eq!(no.browser_unavailable.as_deref(), Some("no Chromium found"));
        assert!(!no.browser_available);
        // bn-2u5h: the advice is the mode, the reason code and the other
        // mode's override; why browser was not used is in the block.
        assert!(
            describe(&no).starts_with("mode: http ("),
            "{}",
            describe(&no)
        );
    }

    #[test]
    fn everything_else_is_http_with_its_reason() {
        let page = decide(&pend(None), &SeedRead::Inspected(inspect(PAGE)), true);
        assert_eq!(page.mode.as_deref(), Some("http"));
        assert_eq!(page.reason.as_deref(), Some(NOT_A_SHELL));
        assert!(page.facts.is_some());
        let json = decide(&pend(None), &SeedRead::NotHtml, true);
        assert_eq!(json.reason.as_deref(), Some(SEED_NOT_HTML));
        assert!(json.facts.is_none());
        let failed = decide(&pend(None), &SeedRead::Failed, true);
        assert_eq!(
            (failed.mode.as_deref(), failed.reason.as_deref()),
            (Some("http"), Some(SEED_FAILED))
        );
        // Not a shell: no "not used" note even with no Chromium.
        assert!(
            decide(&pend(Some("x")), &SeedRead::NotHtml, false)
                .browser_unavailable
                .is_none()
        );
    }

    #[test]
    fn the_pending_guess_says_it_is_decided_at_the_first_fetch() {
        let text = describe(&pend(None));
        assert!(
            text.starts_with("mode: decided at the first fetch"),
            "{text}"
        );
        assert!(text.contains("--mode http") && text.contains("--mode browser"));
    }

    /// bn-1fva: an override stored as null says it is not stored, whether
    /// recording changed it or it held typed text; never that its line
    /// holds a credential.
    #[test]
    fn a_null_override_says_it_is_not_stored() {
        for (redacted, held, why) in [
            (
                true,
                false,
                "its line is not stored: the record left values of it out",
            ),
            (
                false,
                true,
                "its line repeats what you typed, which is not stored",
            ),
        ] {
            let mut guess = pend(None);
            guess.overrides = vec![None, None];
            guess.overrides_redacted = redacted;
            guess.overrides_held = held;
            let pending = describe(&guess);
            let decided = describe(&decide(&guess, &SeedRead::NotHtml, true));
            for text in [pending, decided] {
                assert!(
                    text.contains(&format!("the same call with --mode set ({why})")),
                    "{text}"
                );
                assert!(!text.contains("credential)"), "{text}");
            }
        }
    }
}
