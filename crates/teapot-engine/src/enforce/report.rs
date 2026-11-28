//! Read playpen's report after exit; keep the drop list for `pass show`.
//!
//! playpen writes a JSON summary with `--report FILE` for every outcome,
//! refusals included (playpen `docs/spec.md` 4.5). The fields read here are
//! the stable ones: `outcome`, `message`, `exit_code`, `signal`,
//! `stopped_by_until`, `stopped_by_pass`, `stop_reason`,
//! `playpen_exit_status`, `dropped` (`packets`, `destinations[] {address,
//! protocol, port, packets}`, `destinations_truncated`) and `dropped_error`.
//! Unknown fields are ignored, so a newer playpen's additions do not break
//! the launcher.
//!
//! # Where the report lives
//!
//! playpen creates (and so truncates) its report file when it starts and
//! fills it when it ends. The launcher reserves a private report file for
//! each launch. Once playpen exits and the file parses, the launcher
//! publishes those bytes atomically to [`LAST_REPORT`]. The kept file is
//! always a finished run's: the next engine reads its drop count at start
//! ([`last_drops`], the `pending.playpen_last_drops` health slot) and `teapot
//! pass show` (bn-2sh) prints its drop list with [`Report::drop_lines`].
//!
//! The report is read with a size bound and never through a symbolic link:
//! it sits in the project directory, which is the user's, but a bounded read
//! costs nothing.
//!
//! Owner: bn-wzw.

use std::fs::File;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use teapot_store::project::ProjectDir;
use thiserror::Error;

/// The last finished run's report, inside `.teapot/`: what `pass show` and
/// the health snapshot read.
pub const LAST_REPORT: &str = "playpen-report.json";

/// The largest report read. playpen's reports are a few kilobytes; its drop
/// list is bounded by playpen itself (`destinations_truncated`).
pub const MAX_REPORT_BYTES: u64 = 1024 * 1024;

/// At most this many destinations are printed; the rest are counted.
pub const MAX_DROP_LINES: usize = 64;

/// Open a regular exchange file without following a link or blocking on a FIFO.
pub(crate) fn open_regular(path: &Path) -> io::Result<Option<File>> {
    use rustix::fs::{Mode, OFlags, open};

    let fd = match open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::LOOP) => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let file = File::from(fd);
    Ok(file.metadata()?.is_file().then_some(file))
}

/// `.teapot/playpen-report.json` of `project`.
#[must_use]
pub fn last_report_path(project: &ProjectDir) -> PathBuf {
    project.store().join(LAST_REPORT)
}

/// What happened, in playpen's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The command ran; `exit_code` or `signal` says how it ended.
    Ran,
    /// playpen refused by policy; nothing was run (exit 2).
    Refused,
    /// The sandbox could not be built; nothing was run (exit 1).
    NotStarted,
    /// Something failed after the command started (exit 1).
    Error,
}

/// One destination playpen dropped packets to.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct DroppedDestination {
    /// The address, as playpen prints it.
    pub address: String,
    /// `tcp`, `udp`, `icmp`, `igmp`, ...
    pub protocol: String,
    /// The port, for TCP and UDP.
    pub port: Option<u16>,
    /// Packets dropped.
    pub packets: u64,
}

/// playpen's drop counters.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct Dropped {
    /// Packets to unapproved destinations.
    pub packets: u64,
    /// Where they went, largest first.
    pub destinations: Vec<DroppedDestination>,
    /// playpen recorded fewer destinations than there were.
    pub destinations_truncated: bool,
}

/// The fields of playpen's report the launcher uses.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Report {
    /// What happened.
    pub outcome: Outcome,
    /// Why, for anything but a clean run.
    #[serde(default)]
    pub message: Option<String>,
    /// The command's exit status when it exited.
    #[serde(default)]
    pub exit_code: Option<i32>,
    /// The signal that killed the command.
    #[serde(default)]
    pub signal: Option<i32>,
    /// playpen stopped the command because the approval ended.
    #[serde(default)]
    pub stopped_by_until: bool,
    /// playpen stopped the command after re-reading the pass (revoked,
    /// expired, unreadable, invalid, or a destination in use edited).
    #[serde(default)]
    pub stopped_by_pass: bool,
    /// Why playpen stopped the command.
    #[serde(default)]
    pub stop_reason: Option<String>,
    /// The status playpen exited with.
    pub playpen_exit_status: i32,
    /// The drop counters, when playpen could read them.
    #[serde(default)]
    pub dropped: Option<Dropped>,
    /// Why the drop counters could not be read.
    #[serde(default)]
    pub dropped_error: Option<String>,
    /// The version of playpen that wrote it.
    #[serde(default)]
    pub playpen_version: Option<String>,
}

/// The report could not be read.
#[derive(Debug, Error)]
pub enum ReportError {
    /// The file is missing or unreadable.
    #[error("cannot read playpen's report {}: {source}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// The error.
        source: io::Error,
    },
    /// The file is a symbolic link or not a regular file.
    #[error("playpen's report {} is not a regular file", path.display())]
    NotAFile {
        /// The file.
        path: PathBuf,
    },
    /// The file is larger than [`MAX_REPORT_BYTES`].
    #[error("playpen's report {} is larger than {MAX_REPORT_BYTES} bytes", path.display())]
    TooLarge {
        /// The file.
        path: PathBuf,
    },
    /// The file is not a playpen report.
    #[error("playpen's report {} does not parse: {source}", path.display())]
    Parse {
        /// The file.
        path: PathBuf,
        /// The error.
        source: serde_json::Error,
    },
}

impl Report {
    /// Parses a report.
    ///
    /// # Errors
    ///
    /// The JSON error.
    pub fn parse(text: &[u8]) -> Result<Self, serde_json::Error> {
        serde_json::from_slice(text)
    }

    /// Reads and parses the report at `path` (bounded, no symbolic links).
    ///
    /// # Errors
    ///
    /// [`ReportError`].
    pub fn read(path: &Path) -> Result<Self, ReportError> {
        let io_err = |source| ReportError::Io {
            path: path.to_owned(),
            source,
        };
        let file = open_regular(path).map_err(io_err)?;
        let Some(file) = file else {
            return Err(ReportError::NotAFile {
                path: path.to_owned(),
            });
        };
        Self::read_from(file, path).map(|(report, _)| report)
    }

    pub(super) fn read_from(
        file: impl io::Read,
        path: &Path,
    ) -> Result<(Self, Vec<u8>), ReportError> {
        let mut text = Vec::new();
        file.take(MAX_REPORT_BYTES + 1)
            .read_to_end(&mut text)
            .map_err(|source| ReportError::Io {
                path: path.to_owned(),
                source,
            })?;
        if text.len() as u64 > MAX_REPORT_BYTES {
            return Err(ReportError::TooLarge {
                path: path.to_owned(),
            });
        }
        let report = Self::parse(&text).map_err(|source| ReportError::Parse {
            path: path.to_owned(),
            source,
        })?;
        Ok((report, text))
    }

    /// Packets dropped, when playpen could count them.
    #[must_use]
    pub fn drops(&self) -> Option<u64> {
        self.dropped.as_ref().map(|d| d.packets)
    }

    /// True when the owner's approval stopped the run: playpen re-read the
    /// pass and withdrew it, or the window ended.
    #[must_use]
    pub const fn stopped_by_owner(&self) -> bool {
        self.stopped_by_pass || self.stopped_by_until
    }

    /// The drop list for the operator: one line for a clean run, or a count
    /// and one line per destination (`192.0.2.99 tcp port 8080: 1 packet(s)`).
    #[must_use]
    pub fn drop_lines(&self) -> Vec<String> {
        match (&self.dropped, &self.dropped_error) {
            (Some(d), _) if d.packets == 0 => {
                vec!["playpen dropped no packets: nothing went around teapot's gate".to_owned()]
            }
            (Some(d), _) => {
                let mut lines = vec![format!(
                    "playpen dropped {} packet(s) to destinations the pass does not allow:",
                    d.packets
                )];
                for dest in d.destinations.iter().take(MAX_DROP_LINES) {
                    let port = dest.port.map_or_else(String::new, |p| format!(" port {p}"));
                    lines.push(format!(
                        "  {} {}{port}: {} packet(s)",
                        dest.address, dest.protocol, dest.packets
                    ));
                }
                let hidden = d.destinations.len().saturating_sub(MAX_DROP_LINES);
                if hidden > 0 || d.destinations_truncated {
                    lines.push(format!(
                        "  (and more destinations: {hidden} not shown{})",
                        if d.destinations_truncated {
                            ", playpen recorded only some"
                        } else {
                            ""
                        }
                    ));
                }
                lines
            }
            (None, Some(e)) => vec![format!("playpen could not read its drop counters: {e}")],
            (None, None) => Vec::new(),
        }
    }
}

/// The drop count of the last finished enforced run of `project`
/// ([`LAST_REPORT`]), for the health snapshot. `None` when there is none, or
/// it does not parse, or playpen could not count.
#[must_use]
pub fn last_drops(project: &ProjectDir) -> Option<u64> {
    Report::read(&last_report_path(project))
        .ok()
        .and_then(|r| r.drops())
}

/// The last finished enforced run's report of `project`, for `pass show`
/// (bn-2sh).
///
/// # Errors
///
/// [`ReportError`]; `Io` with `NotFound` when no enforced run has finished.
pub fn last(project: &ProjectDir) -> Result<Report, ReportError> {
    Report::read(&last_report_path(project))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A report as playpen 0.1.0 writes it (spike 5, item 5).
    const STRAY: &str = r#"{
      "playpen_version": "0.1.0", "outcome": "ran", "message": null,
      "command": ["sh"], "allowed": ["10.99.1.1:8080/tcp"], "hosts": [],
      "until": "2030-01-01T00:00:00Z", "network": "pasta",
      "exit_code": 0, "signal": null, "stopped_by_until": false,
      "stopped_by_pass": false, "stop_reason": null,
      "pass": {"file": "p", "id": "x", "name": "x", "owner": "o",
               "digest": "sha256:00", "valid_until": "2030-01-01T00:00:00Z",
               "labels": ["origin"]},
      "playpen_exit_status": 0,
      "dropped": {"packets": 4, "destinations": [
          {"address": "10.99.1.1", "protocol": "tcp", "port": 8081, "packets": 3},
          {"address": "224.0.0.22", "protocol": "igmp", "port": null, "packets": 1}],
        "destinations_truncated": false},
      "dropped_error": null, "socket_guard": "landlock",
      "exposed": ["/run/user/1000/teapot/x"], "display": false,
      "new_session": false, "a_field_from_a_newer_playpen": 1
    }"#;

    #[test]
    fn a_report_parses_and_names_each_destination() {
        let r = Report::parse(STRAY.as_bytes()).expect("parse");
        assert_eq!(r.outcome, Outcome::Ran);
        assert_eq!(r.drops(), Some(4));
        assert!(!r.stopped_by_owner());
        assert_eq!(
            r.drop_lines(),
            [
                "playpen dropped 4 packet(s) to destinations the pass does not allow:",
                "  10.99.1.1 tcp port 8081: 3 packet(s)",
                "  224.0.0.22 igmp: 1 packet(s)",
            ]
        );
    }

    #[test]
    fn a_clean_run_says_nothing_went_around() {
        let text = r#"{"outcome":"ran","exit_code":0,"playpen_exit_status":0,
                       "dropped":{"packets":0,"destinations":[],"destinations_truncated":false}}"#;
        let r = Report::parse(text.as_bytes()).expect("parse");
        assert_eq!(r.drops(), Some(0));
        assert_eq!(r.drop_lines().len(), 1);
        assert!(r.drop_lines()[0].contains("no packets"));
    }

    #[test]
    fn stops_refusals_and_missing_counters() {
        let text = r#"{"outcome":"ran","signal":9,"stopped_by_pass":true,
            "stop_reason":"the pass no longer permits anything (revoked)",
            "playpen_exit_status":137,"dropped":null,"dropped_error":"nft: gone"}"#;
        let r = Report::parse(text.as_bytes()).expect("parse");
        assert!(r.stopped_by_owner());
        assert_eq!(r.drops(), None);
        assert_eq!(
            r.drop_lines(),
            ["playpen could not read its drop counters: nft: gone"]
        );
        let refused =
            r#"{"outcome":"refused","message":"refused: pass-expired","playpen_exit_status":2}"#;
        let r = Report::parse(refused.as_bytes()).expect("parse");
        assert_eq!(r.outcome, Outcome::Refused);
        assert_eq!(r.drop_lines(), Vec::<String>::new());
        assert!(Report::parse(br#"{"outcome":"exploded","playpen_exit_status":1}"#).is_err());
    }

    #[test]
    fn long_drop_lists_are_bounded() {
        let mut d = Dropped {
            packets: 100,
            destinations: Vec::new(),
            destinations_truncated: true,
        };
        for i in 0..100 {
            d.destinations.push(DroppedDestination {
                address: format!("192.0.2.{i}"),
                protocol: "tcp".into(),
                port: Some(80),
                packets: 1,
            });
        }
        let r = Report {
            outcome: Outcome::Ran,
            message: None,
            exit_code: Some(0),
            signal: None,
            stopped_by_until: false,
            stopped_by_pass: false,
            stop_reason: None,
            playpen_exit_status: 0,
            dropped: Some(d),
            dropped_error: None,
            playpen_version: None,
        };
        let lines = r.drop_lines();
        assert_eq!(lines.len(), 1 + MAX_DROP_LINES + 1);
        assert!(lines[lines.len() - 1].contains("36 not shown"));
    }

    #[test]
    fn read_refuses_links_and_huge_files_and_last_drops_reads_the_kept_one() {
        let tmp = tempfile::tempdir().expect("tmp");
        let project = ProjectDir::new(tmp.path());
        std::fs::create_dir_all(project.store()).expect("mkdir");
        assert_eq!(last_drops(&project), None);
        let last = last_report_path(&project);
        std::fs::write(&last, STRAY).expect("write");
        assert_eq!(last_drops(&project), Some(4));
        let link = tmp.path().join("link.json");
        std::os::unix::fs::symlink(&last, &link).expect("symlink");
        assert!(matches!(
            Report::read(&link),
            Err(ReportError::NotAFile { .. })
        ));
        let huge = tmp.path().join("huge.json");
        let blob = vec![b' '; usize::try_from(MAX_REPORT_BYTES).expect("fits") + 1];
        std::fs::write(&huge, blob).expect("write");
        assert!(matches!(
            Report::read(&huge),
            Err(ReportError::TooLarge { .. })
        ));
        std::fs::write(&last, b"").expect("truncate");
        assert_eq!(last_drops(&project), None, "an unfinished report");
    }
}
