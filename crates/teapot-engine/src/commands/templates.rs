//! `templates list` handler (plan 9.10), offline and on the engine.
//!
//! Owner: bn-2c0uw. Types: `teapot_api::commands::templates`; a file is read and
//! judged by `teapot_core::nuclei`.
//!
//! # The directory
//!
//! DIR is opened once, part by part as it was typed, and everything under it from that
//! descriptor, one name at a time and never through a link (`openat`, `O_NOFOLLOW`),
//! so nothing outside it is read even if it changes meanwhile. A link in DIR itself is
//! refused as well: `checkout/templates` can be one that the collection brought. A
//! file is opened without waiting and has
//! to be a regular one. Names that start with a dot are left out. Files are
//! judged one after the other and dropped: what stays are the counts and the rows
//! asked for.
//!
//! [`Bounds`] limits files, names, bytes, levels and the work that patterns are. Past
//! one the call fails: counts of a part would look like those of the whole. Bytes are
//! counted by [`Metered`] as they are read, not by the size that a file says it has.
//!
//! On the engine this runs on a thread of its own. When the call is given up, it
//! ends before the next read.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsStr;
use std::fs::File;
use std::future::{Future, ready};
use std::io::{self, Read};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::fs::{Dir, FileType, Mode, OFlags};
use rustix::io::Errno;
use teapot_api::commands::templates::{
    MAX_LIMIT, NOT_RUNNABLE, ReasonCount, TemplateRow, TemplatesList, TemplatesListArgs,
    TemplatesListed, reasons,
};
use teapot_api::registry::{
    Advice, AdviceLevel, CommandError, Handler, Reply, clipped_for_record, reason,
};
use teapot_core::fuzz::payloads::{self, is_project_secret_path};
use teapot_core::nuclei::{self, Info, LIMITS, Reason, Severity, Why};

use super::Offline;
use super::flows_import::on_thread;
use super::projects::ProjectCtx;
use crate::engine::EngineCtx;

const FIX: &str = "teapot templates list --help";

/// What one call reads at most.
#[derive(Debug, Clone, Copy)]
struct Bounds {
    /// Template files.
    files: u64,
    /// Bytes of them and of the payload files they name.
    bytes: u64,
    /// Levels of directories, DIR counted.
    levels: usize,
    /// Names in all directories, of whatever kind.
    names: u64,
    /// What compiling the patterns costs ([`nuclei::Judged::cost`]).
    cost: u64,
}

const BOUNDS: Bounds = Bounds {
    files: 50_000,
    bytes: 512 << 20,
    levels: 16,
    names: 200_000,
    // The public collection needs 1 GiB; this takes some 15 s.
    cost: 4 << 30,
};

/// The checked arguments.
struct Wanted {
    dir: String,
    path: PathBuf,
    tags: HashSet<String>,
    severities: HashSet<&'static str>,
    unsupported: bool,
    limit: usize,
}

impl Wanted {
    fn new(ctx: &impl ProjectCtx, args: TemplatesListArgs) -> Result<Self, CommandError> {
        let usage =
            |message: String| CommandError::usage(reason::INVALID_ARGUMENTS, message).with_fix(FIX);
        let words = |all: &[String]| -> Vec<String> {
            let words = all.iter().flat_map(|some| some.split(','));
            let words = words.map(|word| word.trim().to_lowercase());
            words.filter(|word| !word.is_empty()).collect()
        };
        let mut severities = HashSet::new();
        for word in words(&args.severity) {
            let Some(severity) = Severity::named(&word) else {
                let names = Severity::ALL.map(Severity::as_str).join(", ");
                return Err(usage(format!(
                    "--severity takes {names}, not `{}`",
                    shown(&word)
                )));
            };
            severities.insert(severity.as_str());
        }
        if !(1..=MAX_LIMIT).contains(&args.limit) {
            return Err(usage(format!(
                "--limit takes 1 to {MAX_LIMIT}, not {}",
                args.limit
            )));
        }
        let path = PathBuf::from(&args.dir);
        if !path.is_absolute() && !ctx.relative_paths_ok() {
            return Err(CommandError::usage(
                "absolute-path-needed",
                format!(
                    "`{}` is relative, and the engine runs in another directory",
                    shown(&args.dir)
                ),
            )
            .with_fix("teapot templates list /absolute/path/to/nuclei-templates"));
        }
        Ok(Self {
            path,
            tags: words(&args.tags).into_iter().collect(),
            severities,
            unsupported: args.unsupported,
            limit: usize::try_from(args.limit).unwrap_or(usize::MAX),
            dir: args.dir,
        })
    }

    fn takes(&self, info: &Info) -> bool {
        (self.tags.is_empty() || info.tags.iter().any(|tag| self.tags.contains(tag)))
            && (self.severities.is_empty() || self.severities.contains(info.severity.as_str()))
    }
}

fn shown(text: &str) -> String {
    clipped_for_record(text, 256).escape_debug().to_string()
}

/// Opens a name in `dir`, and nothing that a link points to.
fn open_in(dir: &OwnedFd, name: &OsStr, flags: OFlags) -> Result<OwnedFd, Errno> {
    let flags = flags | OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    rustix::fs::openat(dir, name, flags, Mode::empty())
}

/// Opens a regular file in `dir` without waiting for one that is not.
fn open_file(dir: &OwnedFd, name: &OsStr) -> Result<File, &'static str> {
    let file = open_in(dir, name, OFlags::NONBLOCK | OFlags::NOCTTY).map_err(|e| match e {
        Errno::LOOP => "it is a link",
        Errno::NOENT => "it is not there",
        Errno::ACCESS => "it may not be read",
        _ => "it cannot be opened",
    })?;
    let file = File::from(file);
    match file.metadata() {
        Ok(meta) if meta.is_file() => Ok(file),
        _ => Err("it is not a regular file"),
    }
}

/// A file that is read out of what is left for the call.
struct Metered<'a, R> {
    from: R,
    /// Bytes that may still be read.
    left: &'a mut u64,
    /// More than that was there.
    over: &'a mut bool,
    cancel: &'a AtomicBool,
}

impl<R: Read> Read for Metered<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        // Whoever gets one of these errors asks the listing for the reason.
        if *self.over || self.cancel.load(Ordering::Relaxed) {
            return Err(io::Error::other("stopped"));
        }
        // With nothing left, one byte tells the end of the file from more of it.
        let most = (*self.left).max(1);
        let read = self.from.by_ref().take(most).read(buffer)?;
        let Some(left) = self.left.checked_sub(read as u64) else {
            *self.over = true;
            return Err(io::Error::other("stopped"));
        };
        *self.left = left;
        Ok(read)
    }
}

/// Opens DIR, and nothing that a link in it points to.
fn open_dir(wanted: &Wanted) -> Result<OwnedFd, CommandError> {
    // Passing through a directory does not need the right to list it.
    #[cfg(target_os = "linux")]
    const THROUGH: OFlags = OFlags::DIRECTORY.union(OFlags::PATH);
    #[cfg(not(target_os = "linux"))]
    const THROUGH: OFlags = OFlags::DIRECTORY;
    let failed = |error| unreadable(&wanted.dir, error);
    if wanted.dir.is_empty() {
        return Err(failed(Errno::NOENT));
    }
    let start = if wanted.path.is_absolute() { "/" } else { "." };
    let flags = THROUGH | OFlags::CLOEXEC;
    let mut dir = rustix::fs::open(start, flags, Mode::empty()).map_err(failed)?;
    let mut here = PathBuf::new();
    for part in wanted.path.components() {
        here.push(part);
        let name = match part {
            Component::Normal(_) | Component::ParentDir => part.as_os_str(),
            Component::RootDir | Component::CurDir | Component::Prefix(_) => continue,
        };
        dir = open_in(&dir, name, THROUGH).map_err(|error| {
            // Only a link can be read as one.
            rustix::fs::readlinkat(&dir, name, Vec::new()).map_or_else(
                |_| failed(error),
                |to| linked(&here, OsStr::from_bytes(to.to_bytes())),
            )
        })?;
    }
    open_in(&dir, OsStr::new("."), OFlags::DIRECTORY).map_err(failed)
}

/// `link` is a part of DIR. Says what the link itself says, and nothing of what is
/// there: not even whether anything is.
fn linked(link: &Path, to: &OsStr) -> CommandError {
    let message = format!(
        "`{}` is a link to `{}`, and links are not followed: give the directory it leads to \
         if you mean it",
        shown(&link.to_string_lossy()),
        shown(&to.to_string_lossy()),
    );
    CommandError::usage(reasons::UNREADABLE, message).with_fix(FIX)
}

struct Listing<'a> {
    wanted: &'a Wanted,
    bounds: Bounds,
    cancel: &'a AtomicBool,
    root: OwnedFd,
    names: u64,
    cost: u64,
    /// What is left of the bytes.
    left: u64,
    /// A file held more.
    over: bool,
    counts: BTreeMap<Why, u64>,
    out: TemplatesListed,
    /// The check IDs that are taken.
    checks: HashSet<String>,
    /// What was found of a payload file, for the next template that names it.
    payloads: HashMap<String, Option<String>>,
}

impl<'a> Listing<'a> {
    fn new(wanted: &'a Wanted, bounds: Bounds, cancel: &'a AtomicBool, root: OwnedFd) -> Self {
        Self {
            wanted,
            bounds,
            cancel,
            root,
            names: 0,
            cost: 0,
            left: bounds.bytes,
            over: false,
            counts: BTreeMap::new(),
            out: TemplatesListed {
                files: 0,
                supported: 0,
                unsupported: 0,
                filtered_out: 0,
                more: false,
                reasons: Vec::new(),
                rows: Vec::new(),
            },
            checks: HashSet::new(),
            payloads: HashMap::new(),
        }
    }

    fn too_many(&self, what: &str) -> CommandError {
        CommandError::usage(
            reasons::TOO_MANY,
            format!(
                "`{}` holds more than {what}, which is what one call reads: name a directory in it",
                shown(&self.wanted.dir)
            ),
        )
        .with_fix(FIX)
    }

    /// Unless the call was given up.
    fn go_on(&self) -> Result<(), CommandError> {
        if self.cancel.load(Ordering::Relaxed) {
            let message = "the call was given up";
            return Err(CommandError::system(reasons::CANCELLED, message));
        }
        Ok(())
    }

    const fn metered<R>(&mut self, from: R) -> Metered<'_, R> {
        Metered {
            from,
            left: &mut self.left,
            over: &mut self.over,
            cancel: self.cancel,
        }
    }

    /// Unless a read was stopped.
    fn read_whole(&self) -> Result<(), CommandError> {
        self.go_on()?;
        if self.over {
            let mib = self.bounds.bytes >> 20;
            return Err(self.too_many(&format!("{mib} MiB of templates and payload files")));
        }
        Ok(())
    }

    /// Goes through `dir`, whose path from DIR is `path`.
    fn directory(&mut self, dir: &OwnedFd, path: &Path, level: usize) -> Result<(), CommandError> {
        if level > self.bounds.levels {
            return Err(self.too_many(&format!("{} levels of directories", self.bounds.levels)));
        }
        let mut names = Vec::new();
        for entry in Dir::read_from(dir).map_err(|e| self.unreadable(path, e))? {
            self.go_on()?;
            let entry = entry.map_err(|e| self.unreadable(path, e))?;
            let name = entry.file_name().to_bytes();
            if matches!(name, b"." | b"..") {
                continue;
            }
            // Counted before they are kept: one directory can have millions.
            self.names += 1;
            if self.names > self.bounds.names {
                return Err(self.too_many(&format!("{} names", self.bounds.names)));
            }
            if name.starts_with(b".") {
                continue;
            }
            let name = OsStr::from_bytes(name).to_owned();
            let kind = match entry.file_type() {
                FileType::Unknown => {
                    let flags = rustix::fs::AtFlags::SYMLINK_NOFOLLOW;
                    rustix::fs::statat(dir, &name, flags).map_or(FileType::Unknown, |stat| {
                        FileType::from_raw_mode(stat.st_mode)
                    })
                }
                kind => kind,
            };
            if kind == FileType::Directory {
                names.push((name, kind));
            } else if name.as_bytes().ends_with(b".yaml") {
                self.out.files += 1;
                if self.out.files > self.bounds.files {
                    return Err(self.too_many(&format!("{} templates", self.bounds.files)));
                }
                names.push((name, kind));
            }
        }
        names.sort_by(|(a, _), (b, _)| a.cmp(b));
        for (name, kind) in names {
            let path = path.join(&name);
            if kind == FileType::Directory {
                let inner = open_in(dir, &name, OFlags::DIRECTORY)
                    .map_err(|e| self.unreadable(&path, e))?;
                self.directory(&inner, &path, level + 1)?;
            } else {
                self.file(dir, &name, &path)?;
            }
        }
        Ok(())
    }

    fn unreadable(&self, path: &Path, error: Errno) -> CommandError {
        let whole = Path::new(&self.wanted.dir).join(path);
        unreadable(&whole.to_string_lossy(), error)
    }

    fn file(&mut self, dir: &OwnedFd, name: &OsStr, path: &Path) -> Result<(), CommandError> {
        self.go_on()?;
        let mut row = TemplateRow {
            id: None,
            severity: None,
            name: None,
            tags: Vec::new(),
            path: path.to_string_lossy().into_owned(),
            check: None,
            requests: None,
            needs: Vec::new(),
            reason: None,
            detail: None,
        };
        let refused = self.judge(dir, name, &mut row)?;
        let Some(refused) = refused else {
            return Ok(());
        };
        let wanted = match refused {
            None => {
                self.out.supported += 1;
                !self.wanted.unsupported
            }
            Some(Reason { why, detail }) => {
                self.out.unsupported += 1;
                *self.counts.entry(why).or_default() += 1;
                row.reason = Some(why.as_str().to_owned());
                row.detail = Some(detail);
                self.wanted.unsupported
            }
        };
        if wanted {
            if self.out.rows.len() < self.wanted.limit {
                self.out.rows.push(row);
            } else {
                self.out.more = true;
            }
        }
        Ok(())
    }

    /// The reason against one file, if any. The outer `None`: the filters leave it
    /// out, which is counted here.
    #[allow(
        clippy::option_option,
        reason = "left out, supported and refused are three answers"
    )]
    fn judge(
        &mut self,
        dir: &OwnedFd,
        name: &OsStr,
        row: &mut TemplateRow,
    ) -> Result<Option<Option<Reason>>, CommandError> {
        let refused = |detail: &str| Ok(Some(Some(Reason::new(Why::Unreadable, detail))));
        let file = match open_file(dir, name) {
            Ok(file) => file,
            Err(why) => return refused(why),
        };
        let mut bytes = Vec::new();
        // One byte more shows a file that is too large.
        let most = LIMITS.max_bytes as u64 + 1;
        let read = self.metered(file).take(most).read_to_end(&mut bytes);
        self.read_whole()?;
        if read.is_err() {
            return refused("reading it failed");
        }
        let judged = nuclei::judge(&bytes);
        self.cost += judged.cost;
        if self.cost > self.bounds.cost {
            return Err(self.too_many("patterns that compile in some 15 s"));
        }
        if let Some(info) = &judged.info {
            if !self.wanted.takes(info) {
                self.out.filtered_out += 1;
                return Ok(None);
            }
            row.id = Some(info.id.clone());
            row.severity = Some(info.severity.as_str().to_owned());
            row.name = Some(info.name.clone());
            row.tags.clone_from(&info.tags);
        }
        let template = match judged.template {
            Ok(template) => template,
            Err(reason) => return Ok(Some(Some(reason))),
        };
        for path in template.payload_files() {
            if let Some(why) = self.payload_file(path)? {
                let path = teapot_core::redact::cut_for_message(path, 100);
                let reason = Reason::new(Why::PayloadFile, &format!("`{path}`: {why}"));
                return Ok(Some(Some(reason)));
            }
        }
        let check = judged.info.map_or_default(|info| info.check_id());
        if !self.checks.insert(check.clone()) {
            let detail = format!("`{check}` is the check ID of another");
            return Ok(Some(Some(Reason::new(Why::DuplicateId, &detail))));
        }
        row.check = Some(check);
        row.requests = Some(template.requests() as u64);
        for (needed, need) in [
            (template.changes_state(), "methods-all"),
            (template.oob, "oob"),
        ] {
            if needed {
                row.needs.push(need.to_owned());
            }
        }
        Ok(Some(None))
    }

    /// Why a payload file cannot be used, if it cannot. Its lines are counted by
    /// the reader of `fuzz --payloads`, under its limits; a list that these would
    /// cut is not used, as a run would not be what the template says.
    fn payload_file(&mut self, path: &str) -> Result<Option<String>, CommandError> {
        if let Some(known) = self.payloads.get(path) {
            return Ok(known.clone());
        }
        let why = match self.open_payload_file(path) {
            Ok(file) => self.payload_lines(file)?,
            Err(why) => Some(why.to_owned()),
        };
        self.payloads.insert(path.to_owned(), why.clone());
        Ok(why)
    }

    /// [`Self::payload_file`] for one that is open.
    fn payload_lines(&mut self, file: impl Read + Send) -> Result<Option<String>, CommandError> {
        let mut lines = payloads::Payloads::from_reader(Box::new(self.metered(file)), None);
        let count = lines.by_ref().count();
        let note = lines.notes().into_iter().next();
        drop(lines);
        self.read_whole()?;
        Ok(note.or_else(|| (count == 0).then(|| "it is empty".to_owned())))
    }

    fn open_payload_file(&self, path: &str) -> Result<File, &'static str> {
        const MISSING: &str = "there is no such file under DIR (give the whole checkout)";
        if is_project_secret_path(Path::new(path)) {
            return Err("it is in a `.teapot` directory");
        }
        let mut inner: Option<OwnedFd> = None;
        let mut names = path.split('/').peekable();
        while let Some(name) = names.next() {
            // `nuclei` takes no other names; this does not rely on it.
            if matches!(name, "" | "." | "..") {
                return Err("it is not inside DIR");
            }
            let dir = inner.as_ref().unwrap_or(&self.root);
            if names.peek().is_none() {
                return open_file(dir, OsStr::new(name)).map_err(|why| match why {
                    "it is not there" => MISSING,
                    other => other,
                });
            }
            let next = open_in(dir, OsStr::new(name), OFlags::DIRECTORY);
            inner = Some(next.map_err(|e| match e {
                Errno::NOENT => MISSING,
                _ => "a directory on the way is a link or cannot be opened",
            })?);
        }
        Err(MISSING)
    }
}

fn unreadable(path: &str, error: Errno) -> CommandError {
    CommandError::usage(
        reasons::UNREADABLE,
        format!(
            "cannot read the directory `{}`: {}",
            shown(path),
            std::io::Error::from(error).kind()
        ),
    )
    .with_fix(FIX)
}

fn list(
    wanted: &Wanted,
    bounds: Bounds,
    cancel: &AtomicBool,
) -> Result<TemplatesListed, CommandError> {
    let root = open_dir(wanted)?;
    let dir = root
        .try_clone()
        .map_err(|_| unreadable(&wanted.dir, Errno::MFILE))?;
    let mut listing = Listing::new(wanted, bounds, cancel, root);
    listing.directory(&dir, Path::new(""), 1)?;
    let mut out = listing.out;
    let counts = listing.counts.into_iter().map(|(why, count)| ReasonCount {
        reason: why.as_str().to_owned(),
        meaning: why.meaning().to_owned(),
        count,
    });
    out.reasons = counts.collect();
    // The most first; at a tie in the order in which they are judged.
    out.reasons
        .sort_by_key(|reason| std::cmp::Reverse(reason.count));
    Ok(out)
}

fn reply(out: TemplatesListed) -> Reply<TemplatesListed> {
    let info = |id, message: &str| Advice::new(AdviceLevel::Info, id, message.to_owned());
    let missing = Why::PayloadFile.as_str();
    let payload_files = out.reasons.iter().any(|reason| reason.reason == missing);
    let none = out.files == 0;
    let mut reply = Reply::new(out).advise(info(
        NOT_RUNNABLE,
        "this teapot lists templates and cannot run them yet",
    ));
    if none {
        reply = reply.advise(info(
            "no-templates",
            "no `*.yaml` file is under DIR; give a checkout of a template collection",
        ));
    }
    if payload_files {
        reply = reply.advise(info(
            "payload-files",
            "payload files are looked up from DIR: give the whole checkout, not a part of it, \
             and choose with --tags",
        ));
    }
    reply
}

impl Handler<Offline> for TemplatesList {
    fn run(
        ctx: &Offline,
        args: TemplatesListArgs,
    ) -> impl Future<Output = Result<Reply<TemplatesListed>, CommandError>> + Send {
        let wanted = Wanted::new(ctx, args);
        let listed = wanted.and_then(|wanted| list(&wanted, BOUNDS, &AtomicBool::new(false)));
        ready(listed.map(reply))
    }
}

/// Tells the thread to end when the call is over or given up.
struct CancelOnDrop(Arc<AtomicBool>);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Handler<EngineCtx> for TemplatesList {
    fn run(
        ctx: &EngineCtx,
        args: TemplatesListArgs,
    ) -> impl Future<Output = Result<Reply<TemplatesListed>, CommandError>> + Send {
        let wanted = Wanted::new(ctx, args);
        async move {
            let wanted = wanted?;
            let cancel = CancelOnDrop(Arc::default());
            let flag = Arc::clone(&cancel.0);
            let running = on_thread(move || list(&wanted, BOUNDS, &flag)).map_err(|e| {
                CommandError::system("thread-failed", format!("cannot start reading: {e}"))
            })?;
            let listed = running.await.map_err(|()| {
                CommandError::system(reason::INTERNAL, "reading the templates stopped")
            })?;
            listed.map(reply)
        }
    }
}

#[cfg(test)]
mod tests;
