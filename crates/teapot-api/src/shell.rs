//! bn-1n7m: the one shell quoting of the commands teapot prints for a
//! person to run under `--remote`.
//!
//! A command a person pastes runs in their shell here, and the words after
//! `ssh DEST` run again in the login shell there, which may be sh, bash, zsh
//! or fish. Every value that goes into such a command (the destination, the
//! remote directory, and every word of a command an engine on another host
//! sent) is written by [`word`], which all four read back unchanged. No
//! value is pasted into shell text any other way.
//!
//! A command from the remote engine is never taken as text: [`remote_command`]
//! splits it into its words with teapot's own grammar and writes each one
//! again with [`word`], so nothing in it can be shell syntax.

use crate::registry::argv;

/// The characters a word may hold unquoted, besides ASCII letters and
/// digits. None of them means anything to sh, bash, zsh or fish inside a
/// word.
const BARE: &str = "/._-+,:@%=";

/// `text` as one word that sh, bash, zsh and fish all read back as `text`.
///
/// It is bare when it uses only ASCII letters, digits and [`BARE`] and does
/// not start with `=` (zsh expands `=name` to a path) or `%` (job and
/// process expansion in older shells). Otherwise it is single-quoted: a `'`
/// is written `'\''` and a `\` is written `'\\'`, both outside the quotes,
/// because fish reads `\\` and `\'` inside single quotes as escapes and the
/// others do not; outside quotes all four read them alike.
#[must_use]
pub fn word(text: &str) -> String {
    let bare = !text.is_empty()
        && !text.starts_with(['=', '%'])
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || BARE.contains(c));
    if bare {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len() + 2);
    out.push('\'');
    for c in text.chars() {
        match c {
            '\'' => out.push_str(r"'\''"),
            '\\' => out.push_str(r"'\\'"),
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}

/// Text another host sent, shown as data inside a message teapot writes.
///
/// An engine's words or ssh's standard error are escaped (`escape_default`),
/// each backtick written `\u{60}` so no part of them reads as a command
/// quoted in backticks, and put in double quotes. The caller cuts the text
/// first, through the record ([`crate::registry::clipped_for_record`]).
#[must_use]
pub fn data(text: &str) -> String {
    let escaped = text.escape_default().to_string().replace('`', r"\u{60}");
    format!("\"{escaped}\"")
}

/// `words`, each a [`word`], joined with blanks.
#[must_use]
pub fn line<S: AsRef<str>>(words: &[S]) -> String {
    words
        .iter()
        .map(|w| word(w.as_ref()))
        .collect::<Vec<_>>()
        .join(" ")
}

/// `teapot WORDS --remote DEST [--project DIR]`, every word a [`word`]. The
/// flags go before a `--` word (the words after it are another program's).
/// `--project` is added only when `words` name none.
#[must_use]
pub fn remote_line(words: &[&str], dest: &str, dir: Option<&str>) -> String {
    let named = words
        .iter()
        .any(|w| *w == "--project" || w.starts_with("--project="));
    let at = words.iter().position(|w| *w == "--").unwrap_or(words.len());
    let mut all: Vec<&str> = vec!["teapot"];
    all.extend_from_slice(&words[..at]);
    all.extend(["--remote", dest]);
    if let Some(dir) = dir
        && !named
    {
        all.extend(["--project", dir]);
    }
    all.extend_from_slice(&words[at..]);
    line(&all)
}

/// A `teapot ...` command an engine on DEST sent, written again to run here
/// against that engine: its words as teapot's grammar reads them, each a
/// [`word`], with `--remote DEST [--project DIR]` ([`remote_line`]).
///
/// Prose after the command's own words (`, or ...`, `; ...`, ` (...)`) is
/// left out: it is the remote's text, not a command. `None` when the text is
/// no `teapot` command teapot can read, holds a control character, or names
/// `--remote` itself: such a command is not printed.
#[must_use]
pub fn remote_command(text: &str, dest: &str, dir: Option<&str>) -> Option<String> {
    let own = text[..prose_end(text)].trim_end();
    if !own.starts_with("teapot ") || own.chars().any(char::is_control) {
        return None;
    }
    let words = argv::split(own).ok()?;
    let texts: Vec<&str> = words.iter().map(|w| w.text.as_str()).collect();
    let (first, rest) = texts.split_first()?;
    if *first != "teapot"
        || rest.iter().any(|w| {
            *w == "--remote" || w.starts_with("--remote=") || w.chars().any(char::is_control)
        })
    {
        return None;
    }
    Some(remote_line(rest, dest, dir))
}

/// Where a printed command's own words end in `text`: at prose after it
/// (`, `, `; `, ` (`), outside quotes; else the end.
#[must_use]
pub fn prose_end(text: &str) -> usize {
    let mut quote: Option<char> = None;
    for (i, c) in text.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '\'' | '"') => quote = Some(c),
            (None, _) => {
                let rest = &text[i..];
                if rest.starts_with(", ") || rest.starts_with("; ") || rest.starts_with(" (") {
                    return i;
                }
            }
        }
    }
    text.len()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every shell metacharacter, and the characters fish reads otherwise
    /// inside quotes.
    const HOSTILE: &[&str] = &[
        "a;id", "a&id", "a|id", "a>x", "a<x", "$(id)", "`id`", "a'b", "a\"b", "a\\b", "a\\\\b",
        "\\'", "(id)", "{a,b}", "*", "?", "[a]", "~", "!x", "#x", "a b", "a\tb", "=ls", "%1",
        "a^b", "", "-x", "'", "''", "\\",
    ];

    /// Each shell here reads the word back as it was.
    #[test]
    fn each_shell_reads_a_word_back_unchanged() {
        let shells: Vec<&str> = ["/bin/sh", "bash", "zsh", "fish"]
            .into_iter()
            .filter(|s| {
                std::process::Command::new(s)
                    .args(["-c", "true"])
                    .status()
                    .is_ok_and(|st| st.success())
            })
            .collect();
        assert!(shells.contains(&"/bin/sh"));
        for shell in ["bash", "zsh", "fish"] {
            if !shells.contains(&shell) {
                println!("skipped {shell}: not installed");
            }
        }
        for shell in shells {
            for text in HOSTILE
                .iter()
                .copied()
                .chain(["plain/word-1.2_x+y,z:w@h%=q"])
            {
                let script = format!("printf '%s\\n' {}", word(text));
                // No startup file: fish reads `config.fish` even for `-c`.
                let quiet: &[&str] = match shell {
                    "fish" => &["--no-config"],
                    "zsh" => &["-f"],
                    "bash" => &["--norc", "--noprofile"],
                    _ => &[],
                };
                let out = std::process::Command::new(shell)
                    .args(quiet)
                    .args(["-c", &script])
                    .env_remove("BASH_ENV")
                    .env_remove("ENV")
                    .output()
                    .expect("shell runs");
                assert!(out.status.success(), "{shell} {text:?}: {out:?}");
                let got = String::from_utf8(out.stdout).expect("utf-8");
                assert_eq!(
                    got.strip_suffix('\n'),
                    Some(text),
                    "{shell}: {}",
                    word(text)
                );
            }
        }
    }

    #[test]
    fn a_plain_word_stays_bare() {
        assert_eq!(word("me@jump.test"), "me@jump.test");
        assert_eq!(word("/srv/shop"), "/srv/shop");
        assert_eq!(word("me@[::1]"), "'me@[::1]'");
        assert_eq!(word("/my proj"), "'/my proj'");
        assert_eq!(word("a'b"), r"'a'\''b'");
        assert_eq!(word(r"a\b"), r"'a'\\'b'");
    }

    #[test]
    fn a_remote_engines_command_is_rebuilt_from_its_words() {
        let dest = "me@[::1]";
        assert_eq!(
            remote_command("teapot flows show 3", dest, Some("/my proj")).as_deref(),
            Some("teapot flows show 3 --remote 'me@[::1]' --project '/my proj'")
        );
        // Shell syntax in a word stays a word; prose after it is dropped.
        assert_eq!(
            remote_command("teapot flows list 'a;id' x>y, or `rm -rf ~`", dest, None).as_deref(),
            Some("teapot flows list 'a;id' 'x>y' --remote 'me@[::1]'")
        );
        assert_eq!(
            remote_command("teapot flows list; id", "h", None).as_deref(),
            Some("teapot flows list --remote h")
        );
        assert_eq!(
            remote_command("teapot run -- curl 'a b'", "h", Some("/p")).as_deref(),
            Some("teapot run --remote h --project /p -- curl 'a b'")
        );
        assert_eq!(
            remote_command("teapot x --project /q", "h", Some("/p")).as_deref(),
            Some("teapot x --project /q --remote h")
        );
        for refused in [
            "rm -rf ~",
            "teapot",
            "teapot x 'unclosed",
            "teapot x --remote evil",
            "teapot x --remote=evil",
            "teapot x\nid",
        ] {
            assert_eq!(remote_command(refused, "h", None), None, "{refused:?}");
        }
    }
}
