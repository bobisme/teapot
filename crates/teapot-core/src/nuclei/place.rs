//! Where a request goes, judged from its text before anything is sent.
//!
//! A URL is on the target if it begins with a placeholder that the target fills, and
//! after the one that ends the authority nothing follows but `/`, `?`, `#`, the end,
//! or a port of digits and then one of these. So `{{BaseURL}};@other.example` is not,
//! and no list of bad signs is needed. What a template itself gives a value (its
//! variables and payloads) is read in place of its placeholder, every value of it. A
//! value that only a run gives (an extracted one, a function, a payload file) is
//! [`Goes::Unknown`] there; behind the authority it does not matter.
//!
//! The text is read by a machine of a few states ([`At`]), and a placeholder leads
//! from one to those that its values lead to, kept for the next time. So the work is
//! at most the size of the template times the number of states, whatever refers to
//! what.
//!
//! This is what makes a template supported, not what keeps a request in scope:
//! whoever sends it parses the final URL again and asks the scope.

use std::collections::{HashMap, HashSet};

use super::expr::{Expr, Part, Signs, Text};

/// How far a text is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub(super) enum At {
    /// At the start of a URL.
    Url,
    /// At the start of a raw request's target, which can be a path too.
    Target,
    /// At the start of a `Host` header.
    Host,
    /// In a method.
    Method,
    /// After the scheme, then after `:` and `:/`.
    Scheme,
    SchemeColon,
    SchemeSlash,
    /// After `://`.
    Authority,
    /// After the target's host.
    End,
    /// After the `:` of a port, and in it.
    Colon,
    Port,
    /// In the space behind all that.
    Space,
    /// In the path or the query, where all is allowed.
    Path,
    /// Not on the target, whatever follows.
    Off,
    /// Only a run can tell.
    Unknown,
}

/// Every state, as its bit in a [`Set`].
const ALL: [At; 15] = [
    At::Url,
    At::Target,
    At::Host,
    At::Method,
    At::Scheme,
    At::SchemeColon,
    At::SchemeSlash,
    At::Authority,
    At::End,
    At::Colon,
    At::Port,
    At::Space,
    At::Path,
    At::Off,
    At::Unknown,
];

/// The states that the values of a text can lead to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Set(u16);

impl Set {
    const fn of(at: At) -> Self {
        Self(1 << at as u8)
    }

    const fn and(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    const fn has(self, at: At) -> bool {
        self.0 & Self::of(at).0 != 0
    }

    /// Whether nothing that follows changes it.
    const fn is_final(self) -> bool {
        let last = Self::of(At::Path)
            .and(Self::of(At::Off))
            .and(Self::of(At::Unknown));
        self.0 & !last.0 == 0
    }

    fn each(self, mut next: impl FnMut(At) -> Self) -> Self {
        let here = ALL.into_iter().filter(|at| self.has(*at));
        here.fold(Self::default(), |set, at| set.and(next(at)))
    }
}

impl At {
    const fn after(self, c: char) -> Self {
        match (self, c) {
            (Self::Path | Self::Off | Self::Unknown, _)
            | (Self::Url | Self::Host | Self::Space, ' ' | '\t') => self,
            (Self::Target, '/' | '?' | '*') | (Self::End | Self::Port, '/' | '?' | '#') => {
                Self::Path
            }
            (Self::Method, c) if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') => self,
            (Self::Scheme, ':') => Self::SchemeColon,
            (Self::SchemeColon, '/') => Self::SchemeSlash,
            (Self::SchemeSlash, '/') => Self::Authority,
            (Self::End, ':') => Self::Colon,
            (Self::Colon | Self::Port, '0'..='9') => Self::Port,
            (Self::End | Self::Port, ' ' | '\t') => Self::Space,
            _ => Self::Off,
        }
    }

    /// After a value of the target.
    fn after_target(self, name: &str) -> Set {
        let on = Set::of;
        match (self, name) {
            (Self::Path | Self::Off | Self::Unknown, _) => on(self),
            (
                Self::Url | Self::Target | Self::Host,
                "BaseURL" | "RootURL" | "Hostname" | "Host",
            )
            | (Self::Authority, "Hostname" | "Host") => on(Self::End),
            (Self::Url | Self::Target, "Scheme") => on(Self::Scheme),
            (Self::Colon, "Port") => on(Self::Port),
            // Empty, or a path.
            (Self::Target | Self::End | Self::Port, "Path") => on(self).and(on(Self::Path)),
            _ => on(Self::Off),
        }
    }
}

/// Where a text leads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Goes {
    /// To the target, with every value.
    Target,
    /// Elsewhere, or nowhere, with at least one.
    Elsewhere,
    /// Only a run can tell.
    Unknown,
}

/// A part of a [`Text`], or of one that was split.
#[derive(Debug, Clone, Copy)]
pub(super) enum Piece<'t> {
    Plain(&'t str),
    Filled(&'t Expr),
}

pub(super) fn pieces(text: &Text) -> Pieces<'_> {
    let parts = text.0.iter().map(|part| match part {
        Part::Plain(text) => Piece::Plain(text),
        Part::Filled(expr) => Piece::Filled(expr),
    });
    parts.collect()
}

/// Most values that lead to one another.
const MAX_CHAIN: usize = 16;

/// What the template gives its names.
#[derive(Default)]
pub(super) struct Places {
    /// Every value of a name in the template.
    given: HashMap<String, Vec<String>>,
    /// The names that a run gives a value.
    later: HashSet<String>,
    /// Where the values of a name lead from a state.
    known: HashMap<(String, At), Set>,
    /// The names with a value that has or can have a line break, once they were looked for.
    broken: Option<HashMap<String, Breaks>>,
}

/// A line break, or another sign that no part of a request's head may have.
fn breaks(text: &str) -> bool {
    text.contains(|c: char| c.is_ascii_control() && c != '\t')
}

/// Whether a text of a template gets a line break.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Breaks {
    /// Not from the template. A value that a run gives can still have one.
    No,
    /// A function in it can make one.
    Maybe,
    /// It has one, or gets it from a value that the template gives.
    Yes,
}

/// What a text has itself, and the names whose values it takes over with their signs.
struct Found<'t> {
    breaks: Breaks,
    names: Vec<&'t str>,
}

impl<'t> Found<'t> {
    const fn new() -> Self {
        Self {
            breaks: Breaks::No,
            names: Vec::new(),
        }
    }

    fn pieces(&mut self, text: &[Piece<'t>]) {
        for piece in text {
            match piece {
                Piece::Plain(text) if breaks(text) => self.breaks = Breaks::Yes,
                Piece::Plain(_) => {}
                Piece::Filled(expr) => self.expr(expr),
            }
        }
    }

    fn expr(&mut self, expr: &'t Expr) {
        match expr {
            Expr::Name(name) => self.names.push(name),
            Expr::Text(text) => self.pieces(&pieces(text)),
            Expr::Call(function, args) => match Signs::of(function) {
                Signs::Safe => {}
                Signs::Arguments => args.iter().for_each(|arg| self.expr(arg)),
                Signs::Any => self.breaks = self.breaks.max(Breaks::Maybe),
            },
            Expr::Two(op, left, right) => match op.signs() {
                Signs::Safe => {}
                Signs::Arguments | Signs::Any => {
                    self.expr(left);
                    self.expr(right);
                }
            },
            // Numbers and truth values.
            Expr::Not(_) | Expr::Negative(_) | Expr::Number(_) | Expr::Bool(_) => {}
        }
    }
}

impl Places {
    pub(super) fn give(&mut self, name: &str, value: &str) {
        let values = self.given.entry(name.to_owned()).or_default();
        values.push(value.to_owned());
    }

    pub(super) fn later(&mut self, name: &str) {
        self.later.insert(name.to_owned());
    }

    /// Whether `text`, a line of a request's head or a part of one, has a line break of
    /// its own or gets one from what the template puts into it.
    pub(super) fn breaks(&mut self, text: &[Piece<'_>]) -> Breaks {
        let given = &self.given;
        let broken = self.broken.get_or_insert_with(|| broken(given));
        let mut found = Found::new();
        found.pieces(text);
        let names = found.names.iter().filter_map(|name| broken.get(*name));
        names.fold(found.breaks, |most, breaks| most.max(*breaks))
    }

    /// Where `text` goes, read from `start`.
    pub(super) fn goes(&mut self, text: &[Piece<'_>], start: At) -> Goes {
        let end = self.read(text, start, 0);
        let fine = |at: At| match at {
            At::End | At::Port | At::Space => start != At::Method,
            At::Path => start != At::Host,
            // An empty target is the path that the user gave.
            At::Target => true,
            At::Method => !text.is_empty(),
            _ => false,
        };
        let ends = || ALL.into_iter().filter(|at| end.has(*at));
        if ends().any(|at| !fine(at) && at != At::Unknown) {
            Goes::Elsewhere
        } else if end.has(At::Unknown) || end == Set::default() {
            Goes::Unknown
        } else {
            Goes::Target
        }
    }

    fn read(&mut self, text: &[Piece<'_>], start: At, chain: usize) -> Set {
        let mut set = Set::of(start);
        for piece in text {
            match piece {
                Piece::Plain(text) => {
                    for c in text.chars() {
                        if set.is_final() {
                            return set;
                        }
                        set = set.each(|at| Set::of(at.after(c)));
                    }
                }
                Piece::Filled(Expr::Name(name)) => {
                    set = set.each(|at| self.name(name, at, chain));
                }
                Piece::Filled(_) => {
                    set = set.each(|at| match at {
                        At::Path | At::Off => Set::of(at),
                        _ => Set::of(At::Unknown),
                    });
                }
            }
        }
        set
    }

    fn name(&mut self, name: &str, at: At, chain: usize) -> Set {
        if Set::of(at).is_final() {
            return Set::of(at);
        }
        let key = (name.to_owned(), at);
        if let Some(known) = self.known.get(&key) {
            return *known;
        }
        let unknown = Set::of(At::Unknown);
        // What a value finds that leads back to itself.
        self.known.insert(key.clone(), unknown);
        // A template can give a name of the target a value of its own. Which of the two
        // is sent does not matter here: both have to be fine.
        let mut set = if super::read::TARGET.contains(&name) {
            at.after_target(name)
        } else {
            Set::default()
        };
        if self.later.contains(name) {
            set = set.and(unknown);
        }
        if chain >= MAX_CHAIN {
            set = unknown;
        } else if let Some(values) = self.given.remove(name) {
            for value in &values {
                set = set.and(
                    Text::parse(value)
                        .map_or(unknown, |value| self.read(&pieces(&value), at, chain + 1)),
                );
            }
            self.given.insert(key.0.clone(), values);
        }
        if set == Set::default() {
            set = unknown;
        }
        self.known.insert(key, set);
        set
    }
}

/// The names of `given` with a value that has or can have a line break, itself or from
/// one that it takes over.
fn broken(given: &HashMap<String, Vec<String>>) -> HashMap<String, Breaks> {
    // Who takes a name over. From the broken ones it leads to all that they break.
    let mut takers: HashMap<String, Vec<&str>> = HashMap::new();
    let (mut has, mut can) = (Vec::new(), Vec::new());
    for (name, values) in given {
        for value in values {
            // One that cannot be read makes the template unsupported.
            let Ok(text) = Text::parse(value) else {
                continue;
            };
            let mut found = Found::new();
            found.pieces(&pieces(&text));
            match found.breaks {
                Breaks::Yes => has.push(name.as_str()),
                Breaks::Maybe => can.push(name.as_str()),
                Breaks::No => {}
            }
            for taken in found.names {
                takers.entry(taken.to_owned()).or_default().push(name);
            }
        }
    }
    let mut broken = HashMap::new();
    // The certain ones first, which the others do not change.
    for (mut names, breaks) in [(has, Breaks::Yes), (can, Breaks::Maybe)] {
        while let Some(name) = names.pop() {
            if !broken.contains_key(name) {
                broken.insert(name.to_owned(), breaks);
                names.extend(takers.get(name).into_iter().flatten());
            }
        }
    }
    broken
}

/// A line of a request, or a word of one.
pub(super) type Pieces<'t> = Vec<Piece<'t>>;

/// The lines of a raw request from the request line to the empty one, as they are
/// before any value is filled in. That is enough only for one whose values have no
/// line break ([`Places::breaks`]).
pub(super) fn head(raw: &Text) -> Vec<Pieces<'_>> {
    let mut lines: Vec<Pieces<'_>> = Vec::new();
    let mut line = Vec::new();
    for piece in pieces(raw) {
        let Piece::Plain(text) = piece else {
            line.push(piece);
            continue;
        };
        for (n, text) in text.split('\n').enumerate() {
            if n > 0 && close(&mut lines, std::mem::take(&mut line)) {
                return lines;
            }
            let text = text.strip_suffix('\r').unwrap_or(text);
            if !text.is_empty() {
                line.push(Piece::Plain(text));
            }
        }
    }
    close(&mut lines, line);
    lines
}

/// Takes a line, unless it is empty or, before the request line, one with an `@`.
/// Whether it is the empty one that ends the head.
fn close<'t>(lines: &mut Vec<Pieces<'t>>, line: Pieces<'t>) -> bool {
    let blank = |piece: &Piece<'_>| matches!(piece, Piece::Plain(text) if text.trim().is_empty());
    let empty = line.iter().all(blank);
    let note = matches!(line.first(), Some(Piece::Plain(text)) if text.starts_with('@'));
    if !(empty || note && lines.is_empty()) {
        lines.push(line);
        return false;
    }
    empty && !lines.is_empty()
}

/// The words of a line, which only its own spaces separate.
pub(super) fn words<'t>(line: &[Piece<'t>]) -> Vec<Pieces<'t>> {
    let mut words = Vec::new();
    let mut word = Vec::new();
    for piece in line {
        let Piece::Plain(text) = piece else {
            word.push(*piece);
            continue;
        };
        for (n, text) in text.split(char::is_whitespace).enumerate() {
            if n > 0 && !word.is_empty() {
                words.push(std::mem::take(&mut word));
            }
            if !text.is_empty() {
                word.push(Piece::Plain(text));
            }
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words
}

/// A header's name, if it stands there, and its value.
pub(super) fn header<'t>(line: &[Piece<'t>]) -> Option<(&'t str, Pieces<'t>)> {
    let (Piece::Plain(first), rest) = line.split_first()? else {
        return None;
    };
    let (name, value) = first.split_once(':')?;
    let mut pieces = vec![Piece::Plain(value)];
    pieces.extend_from_slice(rest);
    Some((name.trim(), pieces))
}

/// The pieces as a reason shows them.
pub(super) fn shown(text: &[Piece<'_>]) -> String {
    let parts = text.iter().map(|piece| match piece {
        Piece::Plain(text) => (*text).to_owned(),
        Piece::Filled(Expr::Name(name)) => format!("{{{{{name}}}}}"),
        Piece::Filled(_) => "{{...}}".to_owned(),
    });
    parts.collect::<String>().trim().to_owned()
}
