//! Fuzz payload sources.
//!
//! `--payloads <file>|range:A-B[:step]|list:<name>|cmd:<name>`, parsed by
//! [`PayloadSpec::parse`] and opened as a lazy, bounded stream of payloads
//! ([`Payloads`]). A payload is a byte string: a file's lines may hold NUL
//! bytes or invalid UTF-8 and reach the writer as they are.
//!
//! The four forms:
//!
//! - **file**: any text that does not start with `range:`, `list:` or `cmd:`
//!   (write `./list:x` for a file of that name). One payload per line; a
//!   trailing `\r` is dropped and empty lines are skipped. A line longer than
//!   [`MAX_LINE_BYTES`] is skipped with a note (cutting it would send a
//!   payload nobody wrote). The file is read through a small buffer and only
//!   as far as the payload cap needs; at most [`MAX_SCAN_BYTES`] are read in
//!   all (no read asks for more than the cap leaves, and a line the cap cuts
//!   is not a payload), so a 1 GB file, a file of one endless line or a
//!   device never costs more than that. A relative path is relative to the current directory,
//!   like every other file argument. A path with a `.teapot` component is
//!   refused ([`is_project_secret_path`]): the project's secrets live there.
//! - **range**: `range:1-1000` or `range:0-100:5`; decimal numbers, `A <= B`,
//!   step at least 1 (default 1). The count is exact.
//! - **list**: a bundled list ([`bundled_lists`]). An unknown name answers
//!   with the nearest one.
//! - **cmd**: a Lua-defined command the engine runs; here only the
//!   [`PayloadGenerator`] seam (bn-1hcj wires `t.command` to it).
//!
//! Every source stops at [`MAX_PAYLOADS`] (100,000; notes/m5-plan-fixes.md
//! question 14), or at a lower cap given to [`Payloads::with_cap`], and says
//! so in [`Payloads::notes`]. [`Payloads::count`] gives the count, or an upper
//! bound, before anything is read, for a dry run.
//!
//! Sans-io: this module never opens a file. The caller gives a
//! [`FileOpener`]; its contract is below. The module never prints a file's
//! content: errors carry the path and the kind of the I/O error only.
//!
//! Owner: bn-3ihl (M5, notes/m5-layout.md).

use std::fmt;
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use thiserror::Error;

use crate::capped_lines::{Capped, Refill};

/// The most payloads any source yields (notes/m5-plan-fixes.md question 14).
pub const MAX_PAYLOADS: usize = 100_000;

/// The longest file line kept, in bytes. A longer line is skipped and counted.
pub const MAX_LINE_BYTES: usize = 4096;

/// The most bytes read from one file (or reader) in all: 64 MiB.
pub const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;

/// The directory name that holds a project's secrets; no payload file may be
/// inside it.
pub const PROJECT_DIR: &str = ".teapot";

/// One payload: bytes, not text.
pub type Payload = Vec<u8>;

const READ_BUFFER: usize = 8 * 1024;

/// Why a source could not be parsed or opened.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PayloadError {
    /// `--payloads ''`.
    #[error("--payloads is empty: give a file, range:A-B[:step], list:<name> or cmd:<name>")]
    Empty,
    /// A `range:` that does not parse.
    #[error(
        "bad range \"{spec}\": {why} (the form is range:A-B[:step], for example range:1-1000:5)"
    )]
    BadRange {
        /// The text after `range:`.
        spec: String,
        /// What is wrong.
        why: &'static str,
    },
    /// A `cmd:` or `list:` name that is empty or has odd characters.
    #[error("bad {kind} name \"{name}\": use letters, digits, `-`, `_` and `.`")]
    BadName {
        /// `cmd` or `list`.
        kind: &'static str,
        /// The name as given.
        name: String,
    },
    /// `list:<name>` of no bundled list.
    #[error("no bundled list named \"{name}\"{}; the lists are {}", did_you_mean(nearest.as_deref()), known.join(", "))]
    UnknownList {
        /// The name as given.
        name: String,
        /// The nearest bundled name, when one is close.
        nearest: Option<String>,
        /// Every bundled name.
        known: Vec<&'static str>,
    },
    /// `cmd:<name>` where no generator is available.
    #[error("cmd:{name} needs a Lua command named \"{name}\" and none is available here")]
    NoGenerator {
        /// The command name.
        name: String,
    },
    /// The generator failed.
    #[error("cmd:{name} failed: {message}")]
    Generator {
        /// The command name.
        name: String,
        /// What the generator said.
        message: String,
    },
    /// A file path inside the project's `.teapot/` directory.
    #[error("{}: payload files may not be inside {PROJECT_DIR}/ (it holds the project's secrets)", path.display())]
    SecretPath {
        /// The path as given.
        path: PathBuf,
    },
    /// The file could not be opened.
    #[error("cannot read payload file {}: {kind}", path.display())]
    File {
        /// The path as given.
        path: PathBuf,
        /// The kind of the I/O error (never file content).
        kind: io::ErrorKind,
    },
}

fn did_you_mean(nearest: Option<&str>) -> String {
    nearest.map_or_else(String::new, |n| format!(" (did you mean \"{n}\"?)"))
}

/// `range:A-B[:step]`, already checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeSpec {
    /// First value.
    pub start: u64,
    /// Last value allowed (inclusive).
    pub end: u64,
    /// Distance between values, at least 1.
    pub step: u64,
}

impl RangeSpec {
    /// How many values the range has (before any cap).
    #[must_use]
    pub fn values(&self) -> u128 {
        (u128::from(self.end - self.start) / u128::from(self.step)) + 1
    }

    fn parse(spec: &str) -> Result<Self, PayloadError> {
        let bad = |why| PayloadError::BadRange {
            spec: crate::redact::cut_for_message(spec, 64),
            why,
        };
        let (bounds, step) = match spec.split_once(':') {
            Some((b, s)) => (b, Some(s)),
            None => (spec, None),
        };
        let (a, b) = bounds.split_once('-').ok_or_else(|| bad("expected A-B"))?;
        let num = |s: &str, why| {
            if s.is_empty() || !s.bytes().all(|c| c.is_ascii_digit()) {
                return Err(bad(why));
            }
            s.parse::<u64>().map_err(|_| bad("a number is too large"))
        };
        let start = num(a, "A is not a whole number")?;
        let end = num(b, "B is not a whole number")?;
        let step = match step {
            Some(s) => num(s, "the step is not a whole number")?,
            None => 1,
        };
        if step == 0 {
            return Err(bad("the step must be at least 1"));
        }
        if start > end {
            return Err(bad("A must not be more than B"));
        }
        Ok(Self { start, end, step })
    }
}

/// A parsed `--payloads` value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PayloadSpec {
    /// A file, one payload per line.
    File(PathBuf),
    /// `range:A-B[:step]`.
    Range(RangeSpec),
    /// `list:<name>`, a bundled list (the name is checked when opened).
    List(String),
    /// `cmd:<name>`, a Lua-defined command.
    Cmd(String),
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
}

impl PayloadSpec {
    /// Parses a `--payloads` value. Pure: touches no file.
    ///
    /// # Errors
    ///
    /// [`PayloadError::Empty`], [`PayloadError::BadRange`],
    /// [`PayloadError::BadName`] or [`PayloadError::SecretPath`].
    pub fn parse(text: &str) -> Result<Self, PayloadError> {
        if text.is_empty() {
            return Err(PayloadError::Empty);
        }
        if let Some(rest) = text.strip_prefix("range:") {
            return RangeSpec::parse(rest).map(Self::Range);
        }
        for (prefix, kind) in [("list:", "list"), ("cmd:", "cmd")] {
            if let Some(name) = text.strip_prefix(prefix) {
                if !valid_name(name) {
                    return Err(PayloadError::BadName {
                        kind,
                        name: crate::redact::cut_for_message(name, 64),
                    });
                }
                return Ok(if kind == "list" {
                    Self::List(name.to_owned())
                } else {
                    Self::Cmd(name.to_owned())
                });
            }
        }
        let path = PathBuf::from(text);
        if is_project_secret_path(&path) {
            return Err(PayloadError::SecretPath { path });
        }
        Ok(Self::File(path))
    }

    /// Opens the source. `files` opens a file source, `generator` runs a
    /// `cmd:` source (`None` when the caller has no Lua).
    ///
    /// # Errors
    ///
    /// [`PayloadError::UnknownList`], [`PayloadError::NoGenerator`],
    /// [`PayloadError::Generator`], [`PayloadError::SecretPath`] or
    /// [`PayloadError::File`].
    pub fn open<'a>(
        &self,
        files: &'a dyn FileOpener,
        generator: Option<&'a dyn PayloadGenerator>,
    ) -> Result<Payloads<'a>, PayloadError> {
        match self {
            Self::File(path) => {
                if is_project_secret_path(path) {
                    return Err(PayloadError::SecretPath { path: path.clone() });
                }
                let input = files.open(path).map_err(|e| PayloadError::File {
                    path: path.clone(),
                    kind: e.kind(),
                })?;
                Ok(Payloads::from_reader(input.reader, input.len))
            }
            Self::Range(r) => Ok(Payloads::from_range(*r)),
            Self::List(name) => bundled(name).map_or_else(
                || {
                    let known: Vec<&'static str> = BUNDLED.iter().map(|l| l.name).collect();
                    Err(PayloadError::UnknownList {
                        name: name.clone(),
                        nearest: crate::filter::error::nearest(name, known.iter().copied())
                            .map(str::to_owned),
                        known,
                    })
                },
                |l| Ok(Payloads::from_bundled(l)),
            ),
            Self::Cmd(name) => {
                let generator =
                    generator.ok_or_else(|| PayloadError::NoGenerator { name: name.clone() })?;
                let items =
                    generator
                        .generate(name)
                        .map_err(|message| PayloadError::Generator {
                            name: name.clone(),
                            message,
                        })?;
                Ok(Payloads::from_items(items))
            }
        }
    }
}

impl fmt::Display for PayloadSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::File(p) => write!(f, "{}", p.display()),
            Self::Range(r) if r.step == 1 => write!(f, "range:{}-{}", r.start, r.end),
            Self::Range(r) => write!(f, "range:{}-{}:{}", r.start, r.end, r.step),
            Self::List(n) => write!(f, "list:{n}"),
            Self::Cmd(n) => write!(f, "cmd:{n}"),
        }
    }
}

/// True when `path` has a `.teapot` component: the project's secrets are
/// there and a payload file is never read from it.
///
/// A [`FileOpener`] must also call this on the resolved (symlink-free) path,
/// because a link outside `.teapot/` can point into it.
#[must_use]
pub fn is_project_secret_path(path: &Path) -> bool {
    path.components()
        .any(|c| matches!(c, Component::Normal(n) if n == PROJECT_DIR))
}

/// An opened file: a reader and, when known, its length in bytes.
pub struct FileInput<'a> {
    /// The content.
    pub reader: Box<dyn Read + Send + 'a>,
    /// The size on disk, for the count's upper bound.
    pub len: Option<u64>,
}

/// Opens payload files. The engine implements it with `std::fs`; tests use
/// readers made in memory.
///
/// Contract: open the path as given (no project-relative lookup); resolve
/// symlinks and refuse the result with [`is_project_secret_path`] (return
/// `PermissionDenied`); refuse what is not a regular file where the platform
/// can tell. The reader is bounded by this module anyway.
pub trait FileOpener {
    /// Opens `path`.
    ///
    /// # Errors
    ///
    /// Any I/O error; only its kind reaches the user.
    fn open<'a>(&'a self, path: &Path) -> io::Result<FileInput<'a>>;
}

/// Runs a Lua-defined command named by `cmd:<name>` and returns its payloads.
///
/// The engine implements it over `t.command` (bn-1hcj). An iterator keeps
/// a generator that builds its list lazily lazy; a list returned at once is
/// `vec.into_iter()`. This module takes at most the cap and drops the rest.
pub trait PayloadGenerator: Sync {
    /// Runs the command `name`.
    ///
    /// # Errors
    ///
    /// A message for the user: the command is unknown, raised or returned
    /// something that is not a list of strings or numbers.
    fn generate(&self, name: &str)
    -> Result<Box<dyn Iterator<Item = Payload> + Send + '_>, String>;
}

impl<F> PayloadGenerator for F
where
    F: Fn(&str) -> Result<Vec<Payload>, String> + Sync,
{
    fn generate(
        &self,
        name: &str,
    ) -> Result<Box<dyn Iterator<Item = Payload> + Send + '_>, String> {
        self(name).map(|v| Box::new(v.into_iter()) as Box<dyn Iterator<Item = Payload> + Send>)
    }
}

/// How many payloads a source will yield.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Count {
    /// The number, or its upper bound.
    pub n: usize,
    /// True when `n` is exactly what the source yields.
    pub exact: bool,
}

/// A bundled list.
#[derive(Debug, Clone, Copy)]
pub struct BundledList {
    /// The name `list:<name>` takes (the file name in `payloads/`).
    pub name: &'static str,
    text: &'static str,
}

macro_rules! bundled_list {
    ($name:literal) => {
        BundledList {
            name: $name,
            text: include_str!(concat!("../../payloads/", $name, ".txt")),
        }
    };
}

static BUNDLED: [BundledList; 5] = [
    bundled_list!("common-paths"),
    bundled_list!("numbers"),
    bundled_list!("sqli"),
    bundled_list!("traversal"),
    bundled_list!("xss"),
];

/// Every bundled list, in name order.
#[must_use]
pub fn bundled_lists() -> &'static [BundledList] {
    &BUNDLED
}

/// One bundled list by exact name.
#[must_use]
pub fn bundled(name: &str) -> Option<&'static BundledList> {
    BUNDLED.iter().find(|l| l.name == name)
}

impl BundledList {
    /// The header: the leading `#` lines, without the `# `.
    pub fn header(&self) -> impl Iterator<Item = &'static str> {
        self.text
            .lines()
            .take_while(|l| l.starts_with('#'))
            .map(|l| l.trim_start_matches('#').trim_start())
    }

    /// What the list is for: the first header line.
    #[must_use]
    pub fn purpose(&self) -> &'static str {
        self.header().next().unwrap_or("")
    }

    /// The payload lines (blank lines skipped).
    pub fn lines(&self) -> impl Iterator<Item = &'static str> {
        self.text
            .lines()
            .skip_while(|l| l.starts_with('#'))
            .map(|l| l.trim_end_matches('\r'))
            .filter(|l| !l.is_empty())
    }

    /// How many payloads the list has.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lines().count()
    }

    /// True when the list has no payloads (the tests say none is).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lines().next().is_none()
    }
}

/// Reads lines from a reader through a fixed buffer, with every bound. The
/// reads go through the shared capped reader ([`Capped`], bn-1ikr): none
/// asks for a byte past [`MAX_SCAN_BYTES`] and a line the cap cuts is not
/// a payload.
struct LineReader<'a> {
    reader: Box<dyn Read + Send + 'a>,
    chunks: Capped,
    eof: bool,
    skipped_long: u64,
    hit_scan_limit: bool,
    failed: Option<io::ErrorKind>,
}

impl<'a> LineReader<'a> {
    /// A reader that reads at most `scan_cap` bytes (never above
    /// [`MAX_SCAN_BYTES`]). The cap is fixed here, before any read.
    fn new(reader: Box<dyn Read + Send + 'a>, scan_cap: u64) -> Self {
        Self {
            reader,
            chunks: Capped::new(READ_BUFFER, scan_cap.min(MAX_SCAN_BYTES)),
            eof: false,
            skipped_long: 0,
            hit_scan_limit: false,
            failed: None,
        }
    }

    /// Refills the buffer; false at the end, a limit or an error.
    fn fill(&mut self) -> bool {
        if self.eof {
            return false;
        }
        match self.chunks.refill(&mut self.reader) {
            Ok(Refill::Data) => return true,
            Ok(Refill::End) => {}
            Ok(Refill::Cap) => self.hit_scan_limit = true,
            Err(kind) => self.failed = Some(kind),
        }
        self.eof = true;
        false
    }

    /// The next non-empty line that fits, or `None` at the end.
    fn next_line(&mut self) -> Option<Payload> {
        loop {
            let mut line: Vec<u8> = Vec::new();
            let mut too_long = false;
            let mut any = false;
            loop {
                if self.chunks.is_drained() && !self.fill() {
                    // A last line without a newline still counts, unless a
                    // limit or a read error cut it short.
                    if !any || self.hit_scan_limit || self.failed.is_some() {
                        return None;
                    }
                    break;
                }
                any = true;
                let (part, ended) = self.chunks.next_piece();
                if !too_long {
                    if line.len() + part.len() > MAX_LINE_BYTES {
                        too_long = true;
                        line = Vec::new();
                    } else {
                        line.extend_from_slice(part);
                    }
                }
                if ended {
                    break;
                }
            }
            if too_long {
                self.skipped_long += 1;
                continue;
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if !line.is_empty() {
                return Some(line);
            }
        }
    }
}

enum Inner<'a> {
    Lines(LineReader<'a>),
    Items(Box<dyn Iterator<Item = Payload> + Send + 'a>),
}

/// A lazy stream of payloads, at most the cap.
pub struct Payloads<'a> {
    inner: Inner<'a>,
    cap: usize,
    raw: Count,
    yielded: usize,
    more_after_cap: bool,
    past_cap: bool,
}

impl<'a> Payloads<'a> {
    const fn new(inner: Inner<'a>, raw: Count) -> Self {
        Self {
            inner,
            cap: MAX_PAYLOADS,
            raw,
            yielded: 0,
            more_after_cap: false,
            past_cap: false,
        }
    }

    /// A stream over any reader: lines, with every bound of a file source.
    /// `len` is the size in bytes when known.
    #[must_use]
    pub fn from_reader(reader: Box<dyn Read + Send + 'a>, len: Option<u64>) -> Self {
        Self::from_reader_capped(reader, len, MAX_SCAN_BYTES)
    }

    /// [`Self::from_reader`] with a byte cap of `scan_cap` (never above
    /// [`MAX_SCAN_BYTES`]) instead of the default. The cap is chosen here,
    /// before the first read, because a cap lowered later could not take
    /// back the bytes already buffered.
    #[must_use]
    pub fn from_reader_capped(
        reader: Box<dyn Read + Send + 'a>,
        len: Option<u64>,
        scan_cap: u64,
    ) -> Self {
        // Each payload is a non-empty line and lines are split by a newline,
        // so a file of `len` bytes has at most (len + 1) / 2 of them.
        let upper = len.map_or(usize::MAX, |l| {
            usize::try_from(l / 2 + l % 2).unwrap_or(usize::MAX)
        });
        Self::new(
            Inner::Lines(LineReader::new(reader, scan_cap)),
            Count {
                n: upper,
                exact: false,
            },
        )
    }

    fn from_range(r: RangeSpec) -> Self {
        let mut next = Some(r.start);
        let items = std::iter::from_fn(move || {
            let v = next?;
            next = v.checked_add(r.step).filter(|n| *n <= r.end);
            Some(v.to_string().into_bytes())
        });
        Self::new(
            Inner::Items(Box::new(items)),
            Count {
                n: usize::try_from(r.values()).unwrap_or(usize::MAX),
                exact: true,
            },
        )
    }

    fn from_bundled(list: &'static BundledList) -> Self {
        Self::new(
            Inner::Items(Box::new(list.lines().map(|l| l.as_bytes().to_vec()))),
            Count {
                n: list.len(),
                exact: true,
            },
        )
    }

    /// A stream over a generator's items.
    #[must_use]
    pub fn from_items(items: Box<dyn Iterator<Item = Payload> + Send + 'a>) -> Self {
        let (low, high) = items.size_hint();
        let raw = match high {
            Some(h) if h == low => Count { n: h, exact: true },
            Some(h) => Count { n: h, exact: false },
            None => Count {
                n: usize::MAX,
                exact: false,
            },
        };
        Self::new(Inner::Items(items), raw)
    }

    /// Lowers the cap (never above [`MAX_PAYLOADS`]).
    #[must_use]
    pub fn with_cap(mut self, cap: usize) -> Self {
        self.cap = cap.min(MAX_PAYLOADS);
        self
    }

    /// The most payloads the stream yields.
    #[must_use]
    pub const fn cap(&self) -> usize {
        self.cap
    }

    /// How many payloads the stream will yield, without reading anything:
    /// exact for a range, a bundled list and a generator that knows its size;
    /// an upper bound for a file. Never above the cap.
    #[must_use]
    pub const fn expected(&self) -> Count {
        if self.raw.n > self.cap {
            // At the cap the count is exact only when the source is known to
            // reach it.
            Count {
                n: self.cap,
                exact: self.raw.exact,
            }
        } else {
            self.raw
        }
    }

    /// What to tell the user about this source, as far as it is known now:
    /// call it before iterating for the plan and after for what happened.
    #[must_use]
    pub fn notes(&self) -> Vec<String> {
        let mut notes = Vec::new();
        if self.raw.exact && self.raw.n > self.cap {
            notes.push(format!(
                "the source has {} payloads; only the first {} are used",
                self.raw.n, self.cap
            ));
        } else if self.more_after_cap {
            notes.push(format!(
                "stopped at {} payloads; the source has more",
                self.cap
            ));
        }
        if let Inner::Lines(l) = &self.inner {
            if l.skipped_long > 0 {
                notes.push(format!(
                    "skipped {} line(s) longer than {MAX_LINE_BYTES} bytes",
                    l.skipped_long
                ));
            }
            if l.hit_scan_limit {
                notes.push(format!(
                    "stopped reading after {} bytes; the source has more",
                    l.chunks.cap()
                ));
            }
            if let Some(kind) = l.failed {
                notes.push(format!("stopped: the read failed ({kind})"));
            }
        }
        notes
    }

    /// How many payloads have been yielded.
    #[must_use]
    pub const fn yielded(&self) -> usize {
        self.yielded
    }

    /// How many bytes a file source has read so far (0 for other sources).
    #[must_use]
    pub const fn bytes_read(&self) -> u64 {
        match &self.inner {
            Inner::Lines(l) => l.chunks.bytes_read(),
            Inner::Items(_) => 0,
        }
    }
}

impl Iterator for Payloads<'_> {
    type Item = Payload;

    fn next(&mut self) -> Option<Payload> {
        if self.past_cap {
            return None;
        }
        let item = match &mut self.inner {
            Inner::Lines(l) => l.next_line(),
            Inner::Items(i) => i.next(),
        };
        if self.yielded >= self.cap {
            // Looking one past the cap says whether the cap cut anything.
            self.more_after_cap |= item.is_some();
            self.past_cap = true;
            return None;
        }
        if item.is_some() {
            self.yielded += 1;
        }
        item
    }
}

impl fmt::Debug for Payloads<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Payloads")
            .field("cap", &self.cap)
            .field("yielded", &self.yielded)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests;
