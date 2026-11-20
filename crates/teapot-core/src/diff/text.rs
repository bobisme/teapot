//! Line diff of text bodies: Myers' O(ND) algorithm, bounded in time and memory.
//!
//! # Rules
//!
//! A line is the text up to and including its `\n`, so `a\n` and `a` differ
//! and so do `\r\n` and `\n` line ends. The common leading and trailing lines
//! are cut off first (a linear scan); the lines in between are interned to
//! integers and aligned with Myers' algorithm, which finds a shortest edit
//! script: the fewest removed plus added lines.
//!
//! # Bounds
//!
//! | resource | bound |
//! |---|---|
//! | lines aligned | [`DiffLimits::max_lines`](super::DiffLimits::max_lines) per side, after the common ends are cut |
//! | edit distance | [`DiffLimits::max_edit_distance`](super::DiffLimits::max_edit_distance) |
//! | steps (diagonal moves and matched lines) | [`DiffLimits::max_steps`](super::DiffLimits::max_steps) |
//! | memory | the interning map and `max_edit_distance` snapshots of the search front, at most about `max_edit_distance`^2 `u32`s (4 MiB at the default 1024) |
//! | output | [`DiffLimits::max_output_lines`](super::DiffLimits::max_output_lines) lines of at most [`DiffLimits::max_line_chars`](super::DiffLimits::max_line_chars) characters |
//!
//! When any of the first three is exceeded the result is **unaligned**: one
//! hunk standing for everything between the common ends, with line counts
//! that are upper bounds. It never wrongly says two texts are equal.
//!
//! Owner: bn-xdq.

use std::collections::HashMap;

use schemars::JsonSchema;
use serde::Serialize;

use super::{Budget, DiffLimits};

/// A run of changed lines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Hunk {
    /// First line of the run in `a` (1-based; the line before which the added
    /// lines go when `a_count` is 0).
    pub a_start: u64,
    /// Lines removed from `a`.
    pub a_count: u64,
    /// First line of the run in `b` (1-based).
    pub b_start: u64,
    /// Lines added from `b`.
    pub b_count: u64,
    /// The removed lines, without their line end, cut short. May be fewer
    /// than `a_count` when the output limit applied.
    pub removed: Vec<String>,
    /// The added lines, as `removed`.
    pub added: Vec<String>,
}

/// The line difference between two texts.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TextDiff {
    /// False when a bound stopped the alignment: there is then one hunk for
    /// the whole differing middle and the counts are upper bounds.
    pub aligned: bool,
    /// Lines in `a`.
    pub lines_a: u64,
    /// Lines in `b`.
    pub lines_b: u64,
    /// Lines removed in total (a shortest script when `aligned`).
    pub lines_removed: u64,
    /// Lines added in total.
    pub lines_added: u64,
    /// The changed runs, in order, until the output limit.
    pub hunks: Vec<Hunk>,
    /// Hunks or lines were left out of `hunks`.
    pub truncated: bool,
}

impl TextDiff {
    /// True when the texts are equal.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.lines_removed == 0 && self.lines_added == 0
    }
}

/// Lines in `text` (a final line without `\n` counts).
fn line_count(text: &str) -> u64 {
    let bytes = text.as_bytes();
    let newlines = memchr::memchr_iter(b'\n', bytes).count() as u64;
    newlines + u64::from(bytes.last().is_some_and(|&b| b != b'\n'))
}

/// Byte offset of the start of the line containing offset `p` (the last
/// `\n` before `p`, plus one).
fn line_floor(bytes: &[u8], p: usize) -> usize {
    bytes
        .get(..p)
        .and_then(|head| memchr::memrchr(b'\n', head))
        .map_or(0, |i| i + 1)
}

/// Diff two texts by line. See the module docs for the bounds.
pub fn diff_text(a: &str, b: &str, limits: &DiffLimits, budget: &mut Budget) -> TextDiff {
    let (ab, bb) = (a.as_bytes(), b.as_bytes());
    let common = ab.iter().zip(bb).take_while(|(x, y)| x == y).count();
    let start = line_floor(ab, common);
    let max_suffix = ab.len().min(bb.len()) - start;
    let mut suffix = ab
        .iter()
        .rev()
        .zip(bb.iter().rev())
        .take(max_suffix)
        .take_while(|(x, y)| x == y)
        .count();
    // The suffix must begin at a line start on both sides.
    let at_line_start = |bytes: &[u8], from: usize| {
        from == start || from.checked_sub(1).and_then(|i| bytes.get(i)) == Some(&b'\n')
    };
    while suffix > 0
        && !(at_line_start(ab, ab.len() - suffix) && at_line_start(bb, bb.len() - suffix))
    {
        suffix -= 1;
    }
    let mid_a = a.get(start..a.len() - suffix).unwrap_or_default();
    let mid_b = b.get(start..b.len() - suffix).unwrap_or_default();
    let prefix_lines = line_count(a.get(..start).unwrap_or_default());
    let mut out = TextDiff {
        aligned: true,
        lines_a: prefix_lines
            + line_count(mid_a)
            + line_count(a.get(a.len() - suffix..).unwrap_or_default()),
        lines_b: prefix_lines
            + line_count(mid_b)
            + line_count(b.get(b.len() - suffix..).unwrap_or_default()),
        ..TextDiff::default()
    };
    if mid_a.is_empty() && mid_b.is_empty() {
        return out;
    }
    let (count_a, count_b) = (line_count(mid_a), line_count(mid_b));
    let too_many = count_a.max(count_b) > limits.max_lines as u64;
    let lines_a: Vec<&str> = if too_many {
        Vec::new()
    } else {
        mid_a.split_inclusive('\n').collect()
    };
    let lines_b: Vec<&str> = if too_many {
        Vec::new()
    } else {
        mid_b.split_inclusive('\n').collect()
    };
    let edits = if too_many {
        None
    } else {
        align(&lines_a, &lines_b, limits, budget)
    };
    if let Some(edits) = edits {
        build_hunks(&mut out, &edits, &lines_a, &lines_b, prefix_lines, limits);
    } else {
        out.aligned = false;
        out.lines_removed = count_a;
        out.lines_added = count_b;
        let mut room = limits.max_output_lines;
        let removed = take_lines(mid_a.split_inclusive('\n'), &mut room, limits);
        let added = take_lines(mid_b.split_inclusive('\n'), &mut room, limits);
        out.truncated = count_a + count_b > (removed.len() + added.len()) as u64;
        out.hunks.push(Hunk {
            a_start: prefix_lines + 1,
            a_count: count_a,
            b_start: prefix_lines + 1,
            b_count: count_b,
            removed,
            added,
        });
    }
    out
}

/// Up to `*room` lines, each cut for display.
fn take_lines<'a>(
    lines: impl Iterator<Item = &'a str>,
    room: &mut usize,
    limits: &DiffLimits,
) -> Vec<String> {
    let mut out = Vec::new();
    for line in lines {
        if *room == 0 {
            break;
        }
        *room -= 1;
        out.push(display_line(line, limits.max_line_chars));
    }
    out
}

fn display_line(line: &str, max_chars: usize) -> String {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let mut out: String = line.chars().take(max_chars).collect();
    if line.chars().nth(max_chars).is_some() {
        out.push('\u{2026}');
    }
    out
}

/// One line removed from `a` or added from `b`, with the position in both
/// sequences where it happens.
#[derive(Debug, Clone, Copy)]
struct Edit {
    delete: bool,
    x: usize,
    y: usize,
}

impl Edit {
    /// Where the walk is after this edit.
    const fn next(self) -> (usize, usize) {
        if self.delete {
            (self.x + 1, self.y)
        } else {
            (self.x, self.y + 1)
        }
    }
}

fn build_hunks(
    out: &mut TextDiff,
    edits: &[Edit],
    lines_a: &[&str],
    lines_b: &[&str],
    prefix_lines: u64,
    limits: &DiffLimits,
) {
    let mut room = limits.max_output_lines;
    let mut at = 0usize;
    while let Some(first) = edits.get(at) {
        let (mut x_end, mut y_end) = (first.x, first.y);
        let mut end = at;
        while let Some(edit) = edits.get(end) {
            if (edit.x, edit.y) != (x_end, y_end) {
                break;
            }
            (x_end, y_end) = edit.next();
            end += 1;
        }
        let removed_lines = lines_a.get(first.x..x_end).unwrap_or_default();
        let added_lines = lines_b.get(first.y..y_end).unwrap_or_default();
        out.lines_removed += removed_lines.len() as u64;
        out.lines_added += added_lines.len() as u64;
        if room == 0 {
            out.truncated = true;
        } else {
            let removed = take_lines(removed_lines.iter().copied(), &mut room, limits);
            let added = take_lines(added_lines.iter().copied(), &mut room, limits);
            out.truncated |= removed.len() < removed_lines.len() || added.len() < added_lines.len();
            out.hunks.push(Hunk {
                a_start: prefix_lines + first.x as u64 + 1,
                a_count: removed_lines.len() as u64,
                b_start: prefix_lines + first.y as u64 + 1,
                b_count: added_lines.len() as u64,
                removed,
                added,
            });
        }
        at = end;
    }
}

/// Intern the lines and run Myers; `None` when a bound is hit.
fn align(a: &[&str], b: &[&str], limits: &DiffLimits, budget: &mut Budget) -> Option<Vec<Edit>> {
    let mut ids: HashMap<&str, u32> = HashMap::new();
    let mut ids_a = Vec::with_capacity(a.len());
    let mut ids_b = Vec::with_capacity(b.len());
    for (lines, out) in [(a, &mut ids_a), (b, &mut ids_b)] {
        for &line in lines {
            budget.count(1);
            let next = u32::try_from(ids.len()).ok()?;
            out.push(*ids.entry(line).or_insert(next));
        }
    }
    myers(&ids_a, &ids_b, limits.max_edit_distance, budget)
}

/// Myers' shortest edit script. Returns `None` when the edit distance would
/// exceed `max_d` or the budget runs out. Uses `max_d`^2 `u32`s at most.
#[allow(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    clippy::suspicious_operation_groupings,
    reason = "indices are bounded by max_lines and max_edit_distance, both far below 2^31, and the diagonal arithmetic needs signs; names follow the paper, and `a` is indexed by x and `b` by y on purpose"
)]
fn myers(a: &[u32], b: &[u32], max_d: usize, budget: &mut Budget) -> Option<Vec<Edit>> {
    let (n, m) = (a.len() as isize, b.len() as isize);
    let max = (max_d.min(a.len() + b.len())) as isize;
    let off = max + 1;
    let mut v = vec![0isize; (2 * max + 3) as usize];
    // `trace[d]` is the window of `v` for diagonals -(d+1)..=d+1 before round d.
    let mut trace: Vec<Vec<u32>> = Vec::new();
    let slot = |k: isize| (off + k) as usize;
    for d in 0..=max {
        let lo = slot(-d - 1);
        let hi = slot(d + 1);
        trace.push(v.get(lo..=hi)?.iter().map(|&x| x as u32).collect());
        let mut k = -d;
        while k <= d {
            if !budget.tick() {
                return None;
            }
            let down = k == -d || (k != d && v[slot(k - 1)] < v[slot(k + 1)]);
            let mut x = if down {
                v[slot(k + 1)]
            } else {
                v[slot(k - 1)] + 1
            };
            let mut y = x - k;
            while x < n && y < m && a[x as usize] == b[y as usize] {
                x += 1;
                y += 1;
                if !budget.tick() {
                    return None;
                }
            }
            v[slot(k)] = x;
            if x >= n && y >= m {
                return Some(backtrack(&trace, d, n, m));
            }
            k += 2;
        }
    }
    None
}

/// Walk the snapshots from the end back to the start, collecting the edits.
#[allow(
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    clippy::cast_possible_truncation,
    clippy::many_single_char_names,
    reason = "same bounds and the same names as `myers`"
)]
fn backtrack(trace: &[Vec<u32>], found: isize, n: isize, m: isize) -> Vec<Edit> {
    let mut edits = Vec::new();
    let (mut x, mut y) = (n, m);
    for d in (1..=found).rev() {
        let Some(snapshot) = trace.get(d as usize) else {
            break;
        };
        let at = |k: isize| {
            isize::try_from(snapshot.get((k + d + 1) as usize).copied().unwrap_or(0)).unwrap_or(0)
        };
        let k = x - y;
        let prev_k = if k == -d || (k != d && at(k - 1) < at(k + 1)) {
            k + 1
        } else {
            k - 1
        };
        let prev_x = at(prev_k);
        let prev_y = prev_x - prev_k;
        while x > prev_x && y > prev_y {
            x -= 1;
            y -= 1;
        }
        // What is left is the single insert or delete that started this round.
        edits.push(Edit {
            delete: x != prev_x,
            x: prev_x as usize,
            y: prev_y as usize,
        });
        x = prev_x;
        y = prev_y;
    }
    edits.reverse();
    edits
}
