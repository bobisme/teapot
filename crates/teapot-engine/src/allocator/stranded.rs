//! Units drawn and never used, kept across engine runs (bn-3akz).
//!
//! The allocator draws `requests` units from hallpass in blocks, and hallpass
//! spends are final: it has no refund or release. Units still in hand when
//! an engine stops therefore stay in the ledger's tally although no request
//! used them. Without a note of them, `pass show` after the engine is gone
//! would count them as spent, which reads as "a refused request cost a
//! unit". So the engine writes what it never used to the project when it
//! stops, and `pass show` (and the next engine's status) reports them as
//! `unused` instead of `spent`.
//!
//! The note is advisory and errs safe: it only moves units from `spent` to
//! `unused`, never into `left` (they are not given back to anyone), and it
//! is capped by the ledger's tally. A lost or unreadable note means the
//! units show as spent, the old behaviour. An engine that dies without a
//! clean stop writes nothing.
//!
//! The note is `requests-unused.json` in the project's `.teapot` directory,
//! owner-only, one entry per pass file (path and pass id), at most
//! [`MAX_ENTRIES`].
//!
//! Owner: bn-3akz (in bn-ppz's allocator).

use std::fs::{self, OpenOptions};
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

/// The note.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Note {
    format: u32,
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

/// Where the note is.
#[must_use]
pub fn path(project: &ProjectDir) -> PathBuf {
    project.store().join(FILE)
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
    serde_json::from_str(&text).unwrap_or_else(|error| {
        tracing::warn!(path = %path.display(), %error, "the unused-units note does not parse; ignored");
        Note::default()
    })
}

/// Units earlier engines of `project` drew for the pass at `pass` (with
/// `id`) and never used; 0 when the note has none.
#[must_use]
pub fn read(project: &ProjectDir, pass: &Path, id: &str) -> u64 {
    let key = pass.display().to_string();
    load(project)
        .passes
        .iter()
        .find(|e| e.pass == key && e.id == id)
        .map_or(0, |e| e.units)
}

/// Records that `units` of the ledger of the pass at `pass` (with `id`) were
/// drawn by this project's engines and never used, replacing what the note
/// said for that pass (the caller adds what it read at start).
///
/// # Errors
///
/// The note cannot be written.
pub fn write(project: &ProjectDir, pass: &Path, id: &str, units: u64) -> Result<(), WriteError> {
    let key = pass.display().to_string();
    let mut note = load(project);
    note.format = 1;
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
    let path = path(project);
    let error = |source| WriteError {
        path: path.clone(),
        source,
    };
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
    fs::rename(&tmp, &path).map_err(error)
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
}
