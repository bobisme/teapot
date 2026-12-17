//! SIGTERM: stop traffic, flush the store, exit within 3 s; own stop before
//! `valid_until`.
//!
//! This is the inside half of `--enforce`: what an engine that runs under
//! playpen does differently. The launcher ([`super::launcher`]) sets
//! [`ENFORCED_ENV`] in the sandbox's environment to the socket directory it
//! exposed; an engine that finds it builds an [`Enforced`] and hands it to
//! `engine::run` through `EngineOptions::enforced`. The engine then:
//!
//! - binds its control socket in exactly that directory (it refuses to start
//!   if its own socket directory is another one, since a socket elsewhere
//!   would be unreachable from outside);
//! - caps the connection grace of its shutdown at [`ENFORCED_GRACE_MAX`]:
//!   playpen sends SIGKILL exactly 3 s after its SIGTERM (spike 5, item 7),
//!   and the store must be drained before that. The SIGTERM path itself is
//!   the engine's ordinary one (`engine::run`: stop accepting, cancel
//!   connections, drain the writer, remove the socket, release the lock), so
//!   it is complete on its own whoever sends the signal: playpen on
//!   revocation, playpen at the window end, the launcher passing on the
//!   operator's SIGTERM;
//! - stops itself [`SELF_STOP_LEAD`] before the pass's `valid_until`
//!   (`crate::gate::window::Window::self_stop`, bn-33l). playpen's window
//!   end is a timer (SIGTERM 38 ms after `valid_until` in spike 5), so a
//!   stop at `valid_until` would race it; 2 s early plus the capped grace
//!   ends the engine before playpen acts. The self-stop of originated
//!   traffic is engine-wide, enforced or not, and follows a re-read that
//!   moves `valid_until` earlier; only under playpen does it also shut the
//!   engine down.
//!
//! The marker only ever makes an engine stricter (relay forced to `block`,
//! sandbox errors read as `egress-blocked`, an earlier stop), so an engine
//! that finds it outside playpen loses nothing it should keep.
//!
//! Owner: bn-wzw.

use std::path::{Path, PathBuf};
use std::time::Duration;

use teapot_api::registry::Exit;
use teapot_core::dirs::Env;
use thiserror::Error;
use time::OffsetDateTime;

/// Set by the launcher in the sandbox's environment: the socket directory it
/// exposed. Its presence means "this process runs under playpen".
pub const ENFORCED_ENV: &str = "TEAPOT_ENFORCED";
/// The digest validated by the outer launcher before it starts Playpen.
pub(crate) const PASS_DIGEST_ENV: &str = "TEAPOT_ENFORCED_PASS_DIGEST";

/// The reason code of an engine that stopped because its pass's window
/// ended (exit 4).
pub const PASS_WINDOW_ENDED: &str = "pass-window-ended";

/// The process exit of an engine whose run ended with `self_stop`.
///
/// `self_stop` is `engine::Stopped::self_stop`. 4 when the engine stopped
/// itself for the window's end, so playpen passes 4 on to the launcher;
/// `None` otherwise (the caller's usual exit). bn-6vy's `proxy start` uses it, enforced or
/// not (bn-33l makes the self-stop engine-wide).
#[must_use]
pub const fn window_end_exit(self_stop: Option<&String>) -> Option<Exit> {
    match self_stop {
        Some(_) => Some(Exit::Refused),
        None => None,
    }
}

/// How long before `valid_until` the engine stops itself.
pub const SELF_STOP_LEAD: Duration = Duration::from_secs(2);

/// The longest connection grace of an enforced engine's shutdown.
///
/// playpen's SIGKILL comes 3 s after its SIGTERM; this leaves 1.5 s for
/// draining the store writer, removing the socket and releasing the lock.
pub const ENFORCED_GRACE_MAX: Duration = Duration::from_millis(1500);

/// How an engine under playpen runs (see the module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enforced {
    /// The directory the launcher exposed; the control socket goes here.
    pub socket_dir: PathBuf,
    /// The end of the pass's window, for the self-stop. `None` only in
    /// tests that run an enforced engine without a pass.
    pub valid_until: Option<OffsetDateTime>,
    broker: Option<super::broker::Broker>,
    start_digest: Option<hallpass::Digest>,
}

/// An engine that was started under playpen cannot run as asked.
#[derive(Debug, Error)]
pub enum InsideError {
    /// The marker is set but names no directory.
    #[error("{ENFORCED_ENV} is set but empty; it must name the exposed socket directory")]
    EmptyMarker,
    /// The engine was started under playpen without a pass.
    #[error(
        "this engine runs under playpen ({ENFORCED_ENV} is set) but no pass is attached; enforcement needs the pass"
    )]
    NoPass,
    /// The pass cannot be loaded inside the sandbox.
    #[error("the pass {} cannot be loaded inside the sandbox: {source}", path.display())]
    Pass {
        /// The pass file.
        path: PathBuf,
        /// hallpass's error.
        source: hallpass::Error,
    },
    /// The launcher did not bind startup to the pass it validated.
    #[error(
        "the Playpen pass changed during startup or the launcher did not supply its checked digest"
    )]
    PassChanged,
    /// The engine's own socket directory is not the exposed one.
    #[error(
        "the control socket would be in {}, but the launcher exposed {}; a socket elsewhere cannot be reached from outside the sandbox",
        ours.display(), exposed.display()
    )]
    SocketDir {
        /// Where this engine would bind.
        ours: PathBuf,
        /// What the launcher exposed.
        exposed: PathBuf,
    },
}

impl Enforced {
    /// The exposed socket directory named by [`ENFORCED_ENV`], if set.
    #[must_use]
    pub fn marker(env: &Env) -> Option<PathBuf> {
        env.get(ENFORCED_ENV).map(PathBuf::from)
    }

    /// The enforcement this process runs under: `None` outside playpen, or
    /// the exposed directory and the window end of `pass`.
    ///
    /// # Errors
    ///
    /// [`InsideError`] when the marker is set but empty, or there is no pass,
    /// or the pass cannot be loaded. Fail closed: such an engine does not
    /// start.
    pub fn inside(env: &Env, pass: Option<&Path>) -> Result<Option<Self>, InsideError> {
        let Some(socket_dir) = Self::marker(env) else {
            return Ok(None);
        };
        if socket_dir.as_os_str().is_empty() {
            return Err(InsideError::EmptyMarker);
        }
        let path = pass.ok_or(InsideError::NoPass)?;
        let load_error = |source| InsideError::Pass {
            path: path.to_owned(),
            source,
        };
        let path = std::path::absolute(path).map_err(|error| {
            load_error(hallpass::Error::Io {
                path: path.to_owned(),
                message: error.to_string(),
            })
        })?;
        let broker = super::broker::Broker::connect(env, &path).map_err(load_error)?;
        let loaded = broker.load(&path).map_err(load_error)?;
        let expected = env
            .get(PASS_DIGEST_ENV)
            .and_then(std::ffi::OsStr::to_str)
            .and_then(|text| text.parse::<hallpass::Digest>().ok());
        if expected != Some(loaded.digest) {
            return Err(InsideError::PassChanged);
        }
        Ok(Some(Self {
            socket_dir,
            valid_until: Some(loaded.pass.approval.valid_until),
            broker: Some(broker),
            start_digest: expected,
        }))
    }

    /// Loads the broker's pass and binds its rechecks to the same broker.
    ///
    /// # Errors
    ///
    /// The broker can no longer provide the pass.
    pub fn pass_gate(
        &self,
        settings: crate::gate::GateSettings,
        clock: crate::clock::SharedClock,
    ) -> Result<crate::gate::Gate, hallpass::Error> {
        let broker = self.broker.as_ref().ok_or_else(|| {
            hallpass::Error::Usage("an enforced engine requires a Playpen broker".to_owned())
        })?;
        let loaded = broker.load_bound()?;
        if self.start_digest != Some(loaded.digest) {
            return Err(broker.error("the Playpen pass changed before the engine bound to it"));
        }
        Ok(crate::gate::Gate::bound_snapshot(
            loaded,
            settings,
            clock,
            Some(broker.clone()),
        ))
    }

    /// The shutdown grace for connections: the configured one, at most
    /// [`ENFORCED_GRACE_MAX`].
    #[must_use]
    pub fn shutdown_grace(&self, configured: Duration) -> Duration {
        configured.min(ENFORCED_GRACE_MAX)
    }

    /// Checks that the engine's socket directory `ours` is the exposed one.
    ///
    /// # Errors
    ///
    /// [`InsideError::SocketDir`].
    pub fn check_socket_dir(&self, ours: &Path) -> Result<(), InsideError> {
        if ours == self.socket_dir {
            Ok(())
        } else {
            Err(InsideError::SocketDir {
                ours: ours.to_owned(),
                exposed: self.socket_dir.clone(),
            })
        }
    }
}

/// How long from `now` until the self-stop: `valid_until` less
/// [`SELF_STOP_LEAD`], or zero when that moment has passed.
#[must_use]
pub fn self_stop_delay(now: OffsetDateTime, valid_until: OffsetDateTime) -> Duration {
    let at = valid_until - SELF_STOP_LEAD;
    Duration::try_from(at - now).unwrap_or(Duration::ZERO)
}

/// The line printed when the engine stops itself.
#[must_use]
pub fn self_stop_message(valid_until: OffsetDateTime) -> String {
    let at = valid_until
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_else(|_| valid_until.unix_timestamp().to_string());
    format!(
        "the pass's window ends at {at}; teapot stops itself {} s early, before playpen's SIGTERM",
        SELF_STOP_LEAD.as_secs()
    )
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;

    #[test]
    fn the_self_stop_is_two_seconds_before_the_window_end() {
        let until = datetime!(2030-01-01 12:00:00 UTC);
        assert_eq!(
            self_stop_delay(datetime!(2030-01-01 11:59:00 UTC), until),
            Duration::from_secs(58)
        );
        assert_eq!(
            self_stop_delay(datetime!(2030-01-01 11:59:57.5 UTC), until),
            Duration::from_millis(500)
        );
        // At or past the self-stop moment: at once.
        for now in [
            datetime!(2030-01-01 11:59:58 UTC),
            datetime!(2030-01-01 11:59:59 UTC),
            datetime!(2030-01-01 12:30:00 UTC),
        ] {
            assert_eq!(self_stop_delay(now, until), Duration::ZERO, "{now}");
        }
        assert_eq!(window_end_exit(Some(&String::new())), Some(Exit::Refused));
        assert_eq!(window_end_exit(None), None);
        let msg = self_stop_message(until);
        assert!(
            msg.contains("2030-01-01T12:00:00Z") && msg.contains("2 s early"),
            "{msg}"
        );
    }

    #[test]
    fn grace_is_capped_so_the_exit_beats_sigkill() {
        let e = Enforced {
            socket_dir: PathBuf::from("/run/user/1000/teapot/x"), // skip-guard: test data: a path given to the code under test, never looked up here
            valid_until: None,
            broker: None,
            start_digest: None,
        };
        assert_eq!(e.shutdown_grace(Duration::from_secs(5)), ENFORCED_GRACE_MAX);
        assert_eq!(
            e.shutdown_grace(Duration::from_millis(200)),
            Duration::from_millis(200)
        );
        // Grace plus the self-stop lead's margin stays inside playpen's 3 s.
        assert!(ENFORCED_GRACE_MAX < SELF_STOP_LEAD);
        assert!(ENFORCED_GRACE_MAX < Duration::from_secs(3));
    }

    #[test]
    fn the_marker_needs_a_pass_and_names_the_socket_directory() {
        assert_eq!(Enforced::inside(&Env::new(), None).expect("outside"), None);
        let env = Env::new().with(ENFORCED_ENV, "");
        assert!(matches!(
            Enforced::inside(&env, None),
            Err(InsideError::EmptyMarker)
        ));
        // skip-guard: test data: a path given to the code under test, never looked up here
        let env = Env::new().with(ENFORCED_ENV, "/run/user/1000/teapot/abc");
        assert!(matches!(
            Enforced::inside(&env, None),
            Err(InsideError::NoPass)
        ));
        let err = Enforced::inside(&env, Some(Path::new("/nonexistent/p.pass.toml")))
            .expect_err("no such pass");
        assert!(matches!(err, InsideError::Pass { .. }), "{err}");

        let e = Enforced {
            socket_dir: PathBuf::from("/run/user/1000/teapot/abc"), // skip-guard: test data: a path given to the code under test, never looked up here
            valid_until: None,
            broker: None,
            start_digest: None,
        };
        e.check_socket_dir(Path::new("/run/user/1000/teapot/abc")) // skip-guard: test data: a path given to the code under test, never looked up here
            .expect("same");
        assert!(matches!(
            e.check_socket_dir(Path::new("/tmp/teapot/abc")),
            Err(InsideError::SocketDir { .. })
        ));
    }
}
