//! The one measure of a column (bn-y6tby, from bn-3sxnn).
//!
//! Everything teapot lays out in columns, the CLI's text output and every
//! view, overlay and chrome line of the TUI, measures with [`display_cols`]:
//! a wide character counts two, a combining mark none, an emoji or flag
//! cluster two, a tab [`TAB_COLS`]. Never `chars().count()` and never
//! `str::len`, which count characters and bytes: a line measured that way
//! overflows its box, or leaves a gap, as soon as a user value holds wide or
//! combining text.
//!
//! A measure is not an escape. A value a user can influence is escaped
//! first (the shared set, [`super::surface::needs_escape`]), and the escaped
//! text is what is measured, cut and padded: the escapes themselves take
//! columns.
//!
//! [`wrap`], [`prefix`] and [`pad`] are the folds built on the measure. They
//! cut between grapheme clusters, so a cut never splits an emoji or a letter
//! from its marks.

use ftui_text::graphemes;

/// The columns a tab counts.
///
/// It is the most a tab stop can advance a line, so a line measured with it
/// never passes its width on a terminal whatever column the tab starts at
/// (bn-3sxnn). Text that is drawn escapes its tabs first; a block of data
/// keeps them, so the measure has to say something.
pub const TAB_COLS: usize = 8;

/// The columns one grapheme cluster takes: [`TAB_COLS`] for a tab, else what
/// the terminal draws it with.
fn cluster_cols(g: &str) -> usize {
    if g == "\t" {
        TAB_COLS
    } else {
        ftui_text::display_width(g)
    }
}

/// The columns `s` takes on a terminal: the sum of its grapheme clusters. A
/// tab is a cluster of its own (a control character always breaks), so the
/// text between tabs is measured whole.
#[must_use]
pub fn display_cols(s: &str) -> usize {
    if !s.contains('\t') {
        return ftui_text::display_width(s);
    }
    s.split('\t').map(ftui_text::display_width).sum::<usize>() + TAB_COLS * s.matches('\t').count()
}

/// The longest prefix of `word` that takes at most `width` columns.
///
/// Returns its byte length and the columns it takes. It is cut between
/// grapheme clusters, and holds one cluster at least, so a caller that cuts
/// always moves on (check the columns when even one is too wide). It reads no
/// further than the cut, so cutting a long word piece by piece is linear.
#[must_use]
pub fn prefix(word: &str, width: usize) -> (usize, usize) {
    let (mut end, mut cols) = (0, 0);
    for g in graphemes(word) {
        let next = cols + cluster_cols(g);
        if end > 0 && next > width {
            break;
        }
        end += g.len();
        cols = next;
    }
    (end, cols)
}

/// `text` followed by blanks up to `cols` columns; text that is wider is
/// kept whole. The padding `format!("{text:<n$}")` means, counted in columns
/// instead of characters.
#[must_use]
pub fn pad(text: &str, cols: usize) -> String {
    let mut out = String::from(text);
    out.extend(std::iter::repeat_n(
        ' ',
        cols.saturating_sub(display_cols(text)),
    ));
    out
}

/// Breaks `text` at spaces into lines of at most `width` columns.
///
/// Columns are [`display_cols`]; a word wider than that is cut between
/// grapheme clusters, never inside one. Every space but the one a break
/// consumes is kept: a run of spaces stays a run, a leading one stays
/// (bn-3sxnn).
#[must_use]
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines: Vec<String> = Vec::new();
    let mut line = String::new();
    // Whether `line` holds a word yet (an empty one, between two spaces, too).
    let mut started = false;
    let mut used = 0;
    for mut word in text.split(' ') {
        loop {
            let (end, cols) = prefix(word, width);
            let whole = end == word.len() && cols <= width;
            if whole && !started {
                line.push_str(word);
                used = cols;
                started = true;
                break;
            }
            if whole && used + 1 + cols <= width {
                line.push(' ');
                line.push_str(word);
                used += 1 + cols;
                break;
            }
            if started {
                lines.push(std::mem::take(&mut line));
                started = false;
                used = 0;
                continue;
            }
            lines.push(word[..end].to_owned());
            word = &word[end..];
            if word.is_empty() {
                break;
            }
        }
    }
    lines.push(line);
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIDE: &str = "日本語";
    const FLAGS: &str = "👍🏽🇯🇵";
    const MARKS: &str = "e\u{301}a\u{308}\u{323}";

    #[test]
    fn a_column_is_a_column_not_a_character() {
        assert_eq!(display_cols("abc"), 3);
        assert_eq!(display_cols(WIDE), 6);
        assert_eq!(display_cols(FLAGS), 4);
        assert_eq!(display_cols(MARKS), 2);
        assert_eq!(display_cols("\t"), TAB_COLS);
        assert_eq!(display_cols("a\tb"), 2 + TAB_COLS);
        assert_eq!(display_cols(""), 0);
    }

    #[test]
    fn a_cut_never_splits_a_cluster() {
        // A wide character that does not fit is left for the next piece.
        assert_eq!(prefix("日本語", 5), ("日本".len(), 4));
        // One cluster at least, so a loop that cuts always moves on.
        assert_eq!(prefix("日", 1), ("日".len(), 2));
        // A flag and its tone are one cluster each.
        assert_eq!(prefix(FLAGS, 2), ("👍🏽".len(), 2));
        assert_eq!(prefix(MARKS, 1), ("e\u{301}".len(), 1));
    }

    #[test]
    fn padding_counts_columns() {
        assert_eq!(pad("ab", 4), "ab  ");
        assert_eq!(pad(WIDE, 8), "日本語  ");
        assert_eq!(pad(WIDE, 2), WIDE);
        assert_eq!(display_cols(&pad(MARKS, 5)), 5);
    }

    #[test]
    fn wrapping_counts_columns_and_keeps_clusters() {
        assert_eq!(wrap("aa bb cc", 5), ["aa bb", "cc"]);
        assert_eq!(wrap("日本語 日本語", 7), ["日本語", "日本語"]);
        for line in wrap("日本語日本語日本語日本語", 5) {
            assert!(display_cols(&line) <= 5, "{line}");
        }
        assert_eq!(wrap("", 3), [""]);
        // A cluster wider than the line is a line of its own.
        assert_eq!(wrap("日 日", 2), ["日", "日"]);
    }
}
