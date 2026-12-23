//! Units drawn and never used, kept across engine runs (bn-3akz, bn-isq4).
//!
//! The allocator draws `requests` units from hallpass in blocks, and hallpass
//! spends are final: it has no refund or release. Units still in hand when
//! an engine stops therefore stay in the ledger's tally although no request
//! used them. So the engine writes what it never used to the project when it
//! stops ([`write`]), and the next engine of the same project bound to the
//! same pass (path and id) takes them over at start ([`take`]): it starts
//! with them in hand and draws from hallpass only when they run out. The
//! ledger already counts them, so this never lets the ceiling be passed.
//! With no engine running, `pass show` reports them as `unused` and as part
//! of `left` ([`read`]).
//!
//! The note is `requests-unused.json` in the project's `.teapot` directory,
//! owner-only, one entry per pass file (path and pass id), at most
//! [`MAX_ENTRIES`]. It names the project's store directory (canonical path)
//! and is ignored anywhere else, so a copy of the project does not use the
//! same units a second time.
//!
//! # The invariant, and every crash point
//!
//! Units handed to requests never exceed the units recorded in the hallpass
//! ledger. Per project `p` (engines of one project never overlap: the
//! engine lock is held from before [`take`] until after [`write`]):
//! `handed(p) + in_hand(p) + note(p) <= drawn(p)`, where `drawn(p)` is what
//! `p`'s engines drew from hallpass. Two projects sharing one pass each have
//! their own note, holding only units their own engines drew, so summing
//! over projects gives `handed <= ledger`: a unit is in at most one note,
//! and is taken from it once.
//!
//! The order that keeps it: [`take`] makes the note durable without the
//! entry (write a temporary file, fsync it, rename it over the note, fsync
//! the directory) and only then returns the units, which the allocator then
//! puts in hand. [`write`] at stop runs after the runtime is gone, when
//! nothing can reserve any more. Every crash loses units; none duplicates
//! one:
//!
//! | Crash (kill -9, power loss) | Outcome |
//! |---|---|
//! | before [`take`] writes anything | the note is intact; the next engine takes the units |
//! | in [`take`], before the rename | the note is intact (a stale temporary file is removed by the next write); no unit was handed out |
//! | in [`take`], after the rename, before the directory fsync | process crash: the entry is gone (lost). Power loss: the rename may be undone and the entry back; no unit was handed out, because [`take`] had not returned |
//! | after [`take`], units in hand or partly used | the entry is gone; the units in hand are lost (`pass show` counts them as spent) |
//! | in [`write`] at stop, before its rename | the old note stands, without this pass's entry (taken at start): the units in hand are lost |
//! | in [`write`], after the rename | the new note, or (power loss before the directory fsync) the old one without the entry: lost, never two |
//!
//! When [`take`] fails (the note cannot be rewritten), it says how many
//! units the entry held and the allocator does not put them in hand; they
//! may still be in the note, and [`write`] at stop records them again with
//! the units in hand. That is safe: no engine of this project used them.
//!
//! The note is the operator's own file: someone who edits it can make
//! teapot use, at most, units the ledger already counts (it is capped by
//! the ledger's tally), never more than the ceiling's total.
//!
//! Owner: bn-3akz (in bn-ppz's allocator).

use std::fs::{self, File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use teapot_store::project::ProjectDir;

/// The note's file name in the project's store directory.
pub const FILE: &str = "requests-unused.json";
/// Most passes the note keeps; the oldest entry goes first.
pub const MAX_ENTRIES: usize = 32;
/// Most bytes read from the note.
const MAX_BYTES: u64 = 64 * 1024;
/// The note's format: 2 names the project (bn-isq4). A note of format 1
/// names none and is ignored.
const FORMAT: u32 = 2;

/// The note.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Note {
    format: u32,
    /// The project's store directory, canonical. A note found under another
    /// path is a copy and is ignored.
    #[serde(default)]
    project: Option<String>,
    passes: Vec<Entry>,
}

/// One pass's unused units.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    /// The pass file, as the engine loaded it.
    pass: String,
    /// The pass's `id`.
    id: String,
    /// Units drawn for it and never used.
    units: u64,
}

/// Why the note could not be written.
#[derive(Debug, thiserror::Error)]
#[error("cannot write {}: {source}", path.display())]
pub struct WriteError {
    /// The note.
    pub path: PathBuf,
    /// Why.
    #[source]
    pub source: std::io::Error,
}

/// [`take`] found units but could not remove them from the note durably.
#[derive(Debug, thiserror::Error)]
#[error("{units} unused request unit(s) were not taken over: {source}")]
pub struct TakeError {
    /// The units the entry held. They must not be used: they may still be
    /// in the note.
    pub units: u64,
    /// Why.
    #[source]
    pub source: WriteError,
}

/// Where the note is.
#[must_use]
pub fn path(project: &ProjectDir) -> PathBuf {
    project.store().join(FILE)
}

/// The project's store directory as the note names it.
fn here(project: &ProjectDir) -> Option<String> {
    fs::canonicalize(project.store())
        .ok()
        .map(|p| p.display().to_string())
}

fn load(project: &ProjectDir) -> Note {
    let path = path(project);
    let Ok(meta) = path.symlink_metadata() else {
        return Note::default();
    };
    if !meta.is_file() {
        tracing::warn!(path = %path.display(), "the unused-units note is not a regular file; ignored");
        return Note::default();
    }
    let mut text = String::new();
    let read = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits().cast_signed())
        .open(&path)
        .and_then(|f| f.take(MAX_BYTES).read_to_string(&mut text));
    if let Err(error) = read {
        tracing::warn!(path = %path.display(), %error, "the unused-units note cannot be read; ignored");
        return Note::default();
    }
    let note: Note = serde_json::from_str(&text).unwrap_or_else(|error| {
        tracing::warn!(path = %path.display(), %error, "the unused-units note does not parse; ignored");
        Note::default()
    });
    if note.format != FORMAT || note.project.is_none() || note.project != here(project) {
        if !note.passes.is_empty() {
            tracing::warn!(path = %path.display(), "the unused-units note is of another format or another project (a copy); ignored");
        }
        return Note::default();
    }
    note
}

/// Units earlier engines of `project` drew for the pass at `pass` (with
/// `id`) and never used; 0 when the note has none. Reading takes nothing:
/// for `pass show` with no engine running.
#[must_use]
pub fn read(project: &ProjectDir, pass: &Path, id: &str) -> u64 {
    let key = pass.display().to_string();
    load(project)
        .passes
        .iter()
        .find(|e| e.pass == key && e.id == id)
        .map_or(0, |e| e.units)
}

/// Takes over the units the note holds for the pass at `pass` (with `id`).
///
/// Removes the entry durably and only then returns its units, which the
/// caller may then use. 0, and nothing written, when there is no entry.
/// Only the engine calls this, under the engine lock (module docs).
///
/// # Errors
///
/// [`TakeError`]: the note could not be rewritten durably; its units must
/// not be used.
pub fn take(project: &ProjectDir, pass: &Path, id: &str) -> Result<u64, TakeError> {
    let key = pass.display().to_string();
    let mut note = load(project);
    let Some(at) = note.passes.iter().position(|e| e.pass == key && e.id == id) else {
        return Ok(0);
    };
    let units = note.passes.remove(at).units;
    if units == 0 {
        return Ok(0);
    }
    persist(project, note).map_err(|source| TakeError { units, source })?;
    Ok(units)
}

/// Records the units of the pass at `pass` (with `id`) never used.
///
/// `units` of its ledger were drawn by this project's engines and never
/// used; this replaces what the note said for that pass file. At engine
/// stop, once nothing can reserve.
///
/// # Errors
///
/// The note cannot be written.
pub fn write(project: &ProjectDir, pass: &Path, id: &str, units: u64) -> Result<(), WriteError> {
    let key = pass.display().to_string();
    let mut note = load(project);
    note.passes.retain(|e| e.pass != key);
    if units > 0 {
        note.passes.push(Entry {
            pass: key,
            id: id.to_owned(),
            units,
        });
    }
    if note.passes.len() > MAX_ENTRIES {
        let extra = note.passes.len() - MAX_ENTRIES;
        note.passes.drain(..extra);
    }
    persist(project, note)
}

/// Replaces the note durably: a temporary file, fsynced, renamed over the
/// note, then the directory fsynced.
fn persist(project: &ProjectDir, mut note: Note) -> Result<(), WriteError> {
    let path = path(project);
    let error = |source| WriteError {
        path: path.clone(),
        source,
    };
    note.format = FORMAT;
    note.project = Some(here(project).ok_or_else(|| {
        error(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "the project's store directory cannot be resolved",
        ))
    })?);
    let text = serde_json::to_string(&note).map_err(|e| error(std::io::Error::other(e)))?;
    let tmp = project.store().join(format!(".{FILE}.tmp"));
    let _ = fs::remove_file(&tmp);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(error)?;
    file.write_all(text.as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(error)?;
    drop(file);
    fs::rename(&tmp, &path).map_err(error)?;
    File::open(project.store())
        .and_then(|dir| dir.sync_all())
        .map_err(error)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project() -> (tempfile::TempDir, ProjectDir) {
        let tmp = tempfile::tempdir().expect("tempdir");
        let dir = ProjectDir::new(tmp.path());
        fs::create_dir_all(dir.store()).expect("store");
        (tmp, dir)
    }

    #[test]
    fn a_note_round_trips_per_pass_and_id() {
        let (_tmp, dir) = project();
        let pass = Path::new("/x/engagement.pass.toml");
        assert_eq!(read(&dir, pass, "a"), 0);
        write(&dir, pass, "a", 3).expect("write");
        write(&dir, Path::new("/x/other.pass.toml"), "b", 5).expect("write");
        assert_eq!(read(&dir, pass, "a"), 3);
        assert_eq!(
            read(&dir, pass, "another id"),
            0,
            "a new pass in the same file"
        );
        write(&dir, pass, "a", 4).expect("replace");
        assert_eq!(read(&dir, pass, "a"), 4);
        let mode = fs::metadata(path(&dir)).expect("meta");
        assert_eq!(
            std::os::unix::fs::PermissionsExt::mode(&mode.permissions()) & 0o777,
            0o600
        );
        write(&dir, pass, "a", 0).expect("clear");
        assert_eq!(read(&dir, pass, "a"), 0);
        assert_eq!(read(&dir, Path::new("/x/other.pass.toml"), "b"), 5);
    }

    #[test]
    fn a_damaged_note_reads_as_none_and_is_replaced() {
        let (_tmp, dir) = project();
        fs::write(path(&dir), "{not json").expect("write");
        let pass = Path::new("/x/p.toml");
        assert_eq!(read(&dir, pass, "a"), 0);
        assert_eq!(take(&dir, pass, "a").expect("take"), 0);
        write(&dir, pass, "a", 2).expect("write");
        assert_eq!(read(&dir, pass, "a"), 2);
    }

    #[test]
    fn the_note_keeps_at_most_max_entries() {
        let (_tmp, dir) = project();
        for i in 0..=MAX_ENTRIES {
            write(&dir, Path::new(&format!("/x/{i}.toml")), "a", 1).expect("write");
        }
        assert_eq!(
            read(&dir, Path::new("/x/0.toml"), "a"),
            0,
            "the oldest went"
        );
        assert_eq!(
            read(&dir, Path::new(&format!("/x/{MAX_ENTRIES}.toml")), "a"),
            1
        );
    }

    /// bn-isq4: the entry is gone from the file on disk before `take`
    /// returns its units, so a crash after `take` (before or after a unit is
    /// used) can lose them but no later engine can take them again.
    #[test]
    fn take_removes_the_entry_on_disk_before_it_returns_the_units() {
        let (_tmp, dir) = project();
        let pass = Path::new("/x/p.toml");
        write(&dir, pass, "a", 3).expect("write");
        write(&dir, Path::new("/x/q.toml"), "b", 2).expect("write");
        assert_eq!(take(&dir, pass, "a").expect("take"), 3);
        // A crash here: nothing in memory survives. The file is what a next
        // engine sees.
        let on_disk = fs::read_to_string(path(&dir)).expect("note");
        assert!(!on_disk.contains("/x/p.toml"), "{on_disk}");
        assert_eq!(read(&dir, pass, "a"), 0);
        assert_eq!(take(&dir, pass, "a").expect("take"), 0, "taken once");
        assert_eq!(read(&dir, Path::new("/x/q.toml"), "b"), 2, "others kept");
    }

    /// A crash in a write before its rename leaves a temporary file and the
    /// old note: the old note is what counts, and the next write replaces
    /// the leftover.
    #[test]
    fn a_leftover_temporary_file_changes_nothing() {
        let (_tmp, dir) = project();
        let pass = Path::new("/x/p.toml");
        write(&dir, pass, "a", 3).expect("write");
        fs::write(dir.store().join(format!(".{FILE}.tmp")), "{\"half").expect("tmp");
        assert_eq!(read(&dir, pass, "a"), 3);
        assert_eq!(take(&dir, pass, "a").expect("take"), 3);
        assert_eq!(read(&dir, pass, "a"), 0);
    }

    /// A take that cannot write says how many units it found and leaves
    /// them unusable.
    #[test]
    fn a_take_that_cannot_write_returns_no_units() {
        let (_tmp, dir) = project();
        let pass = Path::new("/x/p.toml");
        write(&dir, pass, "a", 3).expect("write");
        // A directory where the temporary file goes: the create fails.
        fs::create_dir(dir.store().join(format!(".{FILE}.tmp"))).expect("block");
        let error = take(&dir, pass, "a").expect_err("cannot write");
        assert_eq!(error.units, 3);
        assert_eq!(read(&dir, pass, "a"), 3, "the note is as it was");
    }

    /// A copy of the project (its note included) does not take the units
    /// the original noted.
    #[test]
    fn a_copied_note_is_ignored() {
        let (_tmp, dir) = project();
        let pass = Path::new("/x/p.toml");
        write(&dir, pass, "a", 3).expect("write");
        let (_other_tmp, other) = project();
        fs::copy(path(&dir), path(&other)).expect("copy");
        assert_eq!(read(&other, pass, "a"), 0);
        assert_eq!(take(&other, pass, "a").expect("take"), 0);
        assert_eq!(read(&dir, pass, "a"), 3, "the original keeps them");
        // A note of format 1 (bn-3akz) names no project: ignored.
        fs::write(
            path(&other),
            r#"{"format":1,"passes":[{"pass":"/x/p.toml","id":"a","units":3}]}"#,
        )
        .expect("old");
        assert_eq!(read(&other, pass, "a"), 0);
    }

    /// bn-2025i: written through the held store, the note goes with a moved
    /// project and not to what is at its old path.
    #[test]
    fn a_moved_project_keeps_its_own_note() {
        let tmp = tempfile::tempdir().expect("tmp");
        let (root, moved) = (tmp.path().join("p"), tmp.path().join("moved"));
        let dir = ProjectDir::new(&root);
        let store = dir
            .acquire("one")
            .expect("acquire")
            .store_watch()
            .expect("watch");
        fs::rename(&root, &moved).expect("move");
        fs::create_dir_all(dir.store()).expect("another");
        let pass = Path::new("/pass");
        write(&store.held(), pass, "id", 7).expect("write");
        assert_eq!(read(&ProjectDir::new(&moved), pass, "id"), 7);
        assert!(!path(&dir).exists());
    }
}
