//! The diff summary `scripts trust` shows for a script that changed since
//! it was trusted (bn-1s43): lines added and removed, file by file, over the
//! script and every module its digest covers, against the kept text of the
//! revision trusted before (`super::texts`).
//!
//! It is what a level-2 re-trust (`--changed`) rests on, so it says when it
//! is not the whole story: [`DiffSummary::complete`] is true only when every
//! changed line is in the shown lines, whole (at most [`LINE_MAX`]
//! characters), and is plain printable ASCII (or a tab). A line with other
//! characters may display as something it is not (bidirectional controls,
//! look-alike letters, zero-width characters, a byte that is not UTF-8), so
//! it is shown escaped and the summary is not complete; neither is one with
//! more than [`SHOWN_MAX`] changed lines. Every shown line is escaped
//! (`hallpass::display_safe`, then a tab as `\t` and every other character
//! but printable ASCII as `\u{..}`, bn-21o9) and bounded, whatever it holds.
//!
//! Bounded work: the common head and tail of each file are skipped first;
//! the rest is compared with Myers' algorithm, which stops after
//! [`SHOWN_MAX`] + 1 edits (the summary is not complete past that anyway)
//! or when the middle has more than [`MIDDLE_MAX`] lines on a side. Then
//! `added` and `removed` are the middle's line counts, an upper bound.

use crate::text::display_safe;
use teapot_api::commands::scripts_trust::DiffSummary;

/// The most changed lines shown, and the most a complete summary has.
pub const SHOWN_MAX: usize = 200;

/// The longest changed line shown whole, in characters.
pub const LINE_MAX: usize = 160;

/// The most lines on a side, after the common head and tail, that the
/// line-by-line comparison takes on.
pub const MIDDLE_MAX: usize = 20_000;

/// One file on both sides: its shown name and its bytes before and now
/// (`None`: it did not exist on that side).
pub struct Side<'a> {
    /// `hook.lua` or `lib/helper.lua`.
    pub name: &'a str,
    /// The kept revision's bytes.
    pub old: Option<&'a [u8]>,
    /// The bytes read now.
    pub new: Option<&'a [u8]>,
}

/// Splits into lines as `str::lines` does: on `\n`, a last `\n` ending the
/// last line rather than starting an empty one.
fn lines(bytes: &[u8]) -> Vec<&[u8]> {
    if bytes.is_empty() {
        return Vec::new();
    }
    let body = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    body.split(|b| *b == b'\n').collect()
}

/// Whether a changed line can be shown as it is: printable ASCII or tab.
fn plain(line: &[u8]) -> bool {
    line.len() <= LINE_MAX && line.iter().all(|b| matches!(b, b' '..=b'~' | b'\t'))
}

/// `line`, escaped and cut to [`LINE_MAX`] characters.
fn shown(line: &[u8]) -> String {
    let text = String::from_utf8_lossy(line);
    let mut cut: String = text.chars().take(LINE_MAX).collect();
    let more = text.chars().count() > LINE_MAX;
    // bn-21o9: `display_safe` leaves zero-width, tag and look-alike
    // characters as they are, so a line could still show as other text: a
    // shown line is printable ASCII only. A tab is shown as `\t` (tab-indented
    // Lua stays readable) and every other character as `\u{..}`; both after
    // `display_safe`, which doubles backslashes, so the escapes stay
    // unambiguous. Such a line (but for a tab) already makes the summary not
    // complete.
    cut = cut
        .split('\t')
        .map(|part| {
            display_safe(part)
                .chars()
                .fold(String::with_capacity(part.len()), |mut out, c| {
                    if c.is_ascii_graphic() || c == ' ' {
                        out.push(c);
                    } else {
                        use std::fmt::Write as _;
                        let _ = write!(out, "\\u{{{:04x}}}", u32::from(c));
                    }
                    out
                })
        })
        .collect::<Vec<_>>()
        .join("\\t");
    if more {
        cut.push_str("...");
    }
    cut
}

/// One step of an edit script over the middles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Edit {
    /// `old[i]` removed.
    Del(usize),
    /// `new[j]` added.
    Ins(usize),
}

/// Whether line `oi` of `old` is line `ni` of `new`.
#[allow(
    clippy::cast_sign_loss,
    reason = "both are in 0..len, checked by the caller"
)]
fn same(old: &[&[u8]], new: &[&[u8]], oi: isize, ni: isize) -> bool {
    old[oi as usize] == new[ni as usize]
}

/// Myers' shortest edit script from `a` to `b`, or `None` past `max_d`
/// edits.
#[allow(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "indexes are bounded by MIDDLE_MAX lines, far below isize::MAX"
)]
fn myers(old: &[&[u8]], new: &[&[u8]], max_d: usize) -> Option<Vec<Edit>> {
    let old_len = old.len() as isize;
    let new_len = new.len() as isize;
    let limit = (old.len() + new.len()).min(max_d) as isize;
    let offset = limit + 1;
    let at = |diag: isize| (diag + offset) as usize;
    // Furthest old index reached on each diagonal (old index - new index).
    let mut ends = vec![0isize; (2 * offset + 1) as usize];
    let mut trace: Vec<Vec<isize>> = Vec::new();
    let mut found = None;
    'outer: for steps in 0..=limit {
        trace.push(ends.clone());
        let mut diag = -steps;
        while diag <= steps {
            let from_above =
                diag == -steps || (diag != steps && ends[at(diag - 1)] < ends[at(diag + 1)]);
            let mut oi = if from_above {
                ends[at(diag + 1)]
            } else {
                ends[at(diag - 1)] + 1
            };
            let mut ni = oi - diag;
            while oi < old_len && ni < new_len && same(old, new, oi, ni) {
                oi += 1;
                ni += 1;
            }
            ends[at(diag)] = oi;
            if oi >= old_len && ni >= new_len {
                found = Some(steps);
                break 'outer;
            }
            diag += 2;
        }
    }
    let total = found?;
    let mut edits = Vec::with_capacity(total as usize);
    let (mut oi, mut ni) = (old_len, new_len);
    for steps in (1..=total).rev() {
        let ends = &trace[steps as usize];
        let diag = oi - ni;
        let prev_diag =
            if diag == -steps || (diag != steps && ends[at(diag - 1)] < ends[at(diag + 1)]) {
                diag + 1
            } else {
                diag - 1
            };
        let back_old = ends[at(prev_diag)];
        let back_new = back_old - prev_diag;
        while oi > back_old && ni > back_new {
            oi -= 1;
            ni -= 1;
        }
        if oi == back_old {
            edits.push(Edit::Ins(back_new as usize));
        } else {
            edits.push(Edit::Del(back_old as usize));
        }
        oi = back_old;
        ni = back_new;
    }
    edits.reverse();
    Some(edits)
}

/// What the comparison of one file found.
struct FileDiff {
    added: u64,
    removed: u64,
    /// `(old line number, new line number, +/-, line)` in file order.
    shown: Vec<(char, usize, String)>,
    complete: bool,
}

fn compare(old: &[u8], new: &[u8], budget: usize) -> FileDiff {
    let a = lines(old);
    let b = lines(new);
    let head = a.iter().zip(&b).take_while(|(x, y)| x == y).count();
    let tail = a[head..]
        .iter()
        .rev()
        .zip(b[head..].iter().rev())
        .take_while(|(x, y)| x == y)
        .count();
    let am = &a[head..a.len() - tail];
    let bm = &b[head..b.len() - tail];
    let script = (am.len() <= MIDDLE_MAX && bm.len() <= MIDDLE_MAX)
        .then(|| myers(am, bm, budget))
        .flatten();
    let Some(script) = script else {
        return FileDiff {
            added: bm.len() as u64,
            removed: am.len() as u64,
            shown: Vec::new(),
            complete: false,
        };
    };
    let mut out = FileDiff {
        added: 0,
        removed: 0,
        shown: Vec::with_capacity(script.len()),
        complete: true,
    };
    for edit in script {
        let (sign, number, line) = match edit {
            Edit::Del(i) => {
                out.removed += 1;
                ('-', head + i + 1, am[i])
            }
            Edit::Ins(j) => {
                out.added += 1;
                ('+', head + j + 1, bm[j])
            }
        };
        out.complete &= plain(line);
        out.shown.push((sign, number, shown(line)));
    }
    out
}

/// The summary over `files`, against the revision whose digest is
/// `against`.
#[must_use]
pub fn summary(against: String, files: &[Side<'_>]) -> DiffSummary {
    let mut out = DiffSummary {
        against,
        added: 0,
        removed: 0,
        files: 0,
        lines: Vec::new(),
        complete: true,
    };
    for side in files {
        let old = side.old.unwrap_or_default();
        let new = side.new.unwrap_or_default();
        if side.old == side.new {
            continue;
        }
        out.files += 1;
        let budget = (SHOWN_MAX + 1).saturating_sub(out.lines.len());
        let diff = compare(old, new, budget);
        out.added += diff.added;
        out.removed += diff.removed;
        out.complete &= diff.complete;
        // A file that appeared or went away says so even when it is empty.
        if side.old.is_none() || side.new.is_none() {
            let what = if side.old.is_none() {
                "new file"
            } else {
                "file removed"
            };
            if out.lines.len() < SHOWN_MAX {
                out.lines.push(format!(
                    "{} {}: {what}",
                    if side.old.is_none() { '+' } else { '-' },
                    display_safe(side.name)
                ));
            } else {
                out.complete = false;
            }
        }
        // Bytes differ but no line does: only the newline at the end.
        if diff.shown.is_empty() && side.old.is_some() && side.new.is_some() {
            if out.lines.len() < SHOWN_MAX {
                out.lines.push(format!(
                    "~ {}: only the newline at the end of the file differs",
                    display_safe(side.name)
                ));
            } else {
                out.complete = false;
            }
        }
        for (sign, number, line) in diff.shown {
            if out.lines.len() >= SHOWN_MAX {
                out.complete = false;
                break;
            }
            out.lines.push(format!(
                "{sign} {}:{number}: {line}",
                display_safe(side.name)
            ));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    /// Each line with a newline after it.
    fn joined<T: std::fmt::Display>(lines: impl IntoIterator<Item = T>) -> String {
        use std::fmt::Write as _;
        lines.into_iter().fold(String::new(), |mut out, l| {
            let _ = writeln!(out, "{l}");
            out
        })
    }

    fn one(old: &str, new: &str) -> DiffSummary {
        summary(
            "ab".to_owned(),
            &[Side {
                name: "hook.lua",
                old: Some(old.as_bytes()),
                new: Some(new.as_bytes()),
            }],
        )
    }

    #[test]
    fn a_changed_line_is_one_removed_and_one_added() {
        let d = one("a\nb\nc\n", "a\nB\nc\n");
        assert_eq!((d.added, d.removed, d.files), (1, 1, 1));
        assert_eq!(d.lines, ["- hook.lua:2: b", "+ hook.lua:2: B"]);
        assert!(d.complete);
    }

    #[test]
    fn insertions_and_deletions_in_the_middle_are_exact() {
        let d = one("1\n2\n3\n4\n5\n", "1\n2\nx\n3\n5\n");
        assert_eq!((d.added, d.removed), (1, 1));
        assert_eq!(d.lines, ["+ hook.lua:3: x", "- hook.lua:4: 4"]);
        let same = one("1\n2\n", "1\n2\n");
        assert_eq!((same.added, same.removed, same.files), (0, 0, 0));
        assert!(same.lines.is_empty() && same.complete);
    }

    #[test]
    fn hostile_lines_are_escaped_and_make_the_summary_incomplete() {
        // A right-to-left override, a terminal escape, a long line.
        let long = "x".repeat(LINE_MAX + 1);
        for bad in ["a\u{202e}b", "\u{1b}[2Jgone", long.as_str(), "caf\u{e9}"] {
            let d = one("ok\n", &format!("ok\n{bad}\n"));
            assert!(!d.complete, "{bad:?}");
            let line = &d.lines[0];
            assert!(
                !line.contains('\u{202e}') && !line.contains('\u{1b}'),
                "{line:?}"
            );
            assert!(line.chars().count() <= LINE_MAX + 40, "{line:?}");
        }
        // Not UTF-8 at all.
        let d = summary(
            "ab".to_owned(),
            &[Side {
                name: "hook.lua",
                old: Some(b"a\n"),
                new: Some(b"a\n\xff\xfe\n"),
            }],
        );
        assert!(!d.complete);
    }

    #[test]
    fn too_many_changes_are_bounded_and_not_complete() {
        let old = joined(0..1000);
        let new = joined((0..1000).map(|i| i * 7 + 1));
        let d = one(&old, &new);
        assert!(!d.complete);
        assert!(d.lines.len() <= SHOWN_MAX);
        assert!(d.added <= 1000 && d.removed <= 1000);
    }

    #[test]
    fn a_changed_last_newline_is_shown() {
        let d = one("a\nb", "a\nb\n");
        assert_eq!(d.files, 1);
        assert_eq!(
            d.lines,
            ["~ hook.lua: only the newline at the end of the file differs"]
        );
    }

    #[test]
    fn new_and_removed_modules_are_named() {
        let d = summary(
            "ab".to_owned(),
            &[
                Side {
                    name: "hook.lua",
                    old: Some(b"a\n"),
                    new: Some(b"a\n"),
                },
                Side {
                    name: "lib/x.lua",
                    old: None,
                    new: Some(b"return 1\n"),
                },
            ],
        );
        assert_eq!(d.files, 1);
        assert_eq!(
            d.lines,
            ["+ lib/x.lua: new file", "+ lib/x.lua:1: return 1"]
        );
    }

    /// Applies the shown edits to `old` and gets `new`: the diff is exact.
    fn apply(old: &[&str], d: &DiffSummary) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut at = 0; // next old line (0-based)
        for line in &d.lines {
            let (sign, rest) = line.split_at(1);
            let rest = rest.trim_start().strip_prefix("hook.lua:").expect("name");
            let (num, text) = rest
                .split_once(": ")
                .unwrap_or_else(|| (rest.trim_end_matches(':'), ""));
            let num: usize = num.parse().expect("number");
            if sign == "-" {
                while at + 1 < num {
                    out.push(old[at].to_owned());
                    at += 1;
                }
                at += 1;
            } else {
                while out.len() + 1 < num {
                    out.push(old[at].to_owned());
                    at += 1;
                }
                out.push(text.to_owned());
            }
        }
        out.extend(old[at..].iter().map(|s| (*s).to_owned()));
        out
    }

    proptest! {
        #[test]
        fn the_shown_edits_turn_the_old_text_into_the_new(
            old in proptest::collection::vec("[abc]{0,2}", 0..30),
            new in proptest::collection::vec("[abc]{0,2}", 0..30),
        ) {
            let o = joined(&old);
            let n = joined(&new);
            let d = one(&o, &n);
            prop_assume!(d.complete);
            let old_refs: Vec<&str> = old.iter().map(String::as_str).collect();
            prop_assert_eq!(apply(&old_refs, &d), new);
            prop_assert_eq!(d.added + d.removed, d.lines.len() as u64);
        }
    }
}
