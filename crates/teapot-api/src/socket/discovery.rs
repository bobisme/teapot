//! Engine discovery by project ID; no path stored in the project is trusted.
//!
//! Owner: bn-2rt.
//!
//! From a project: read who holds the engine lock, derive the socket path
//! from the project ID, connect, handshake, and check that the engine
//! answering is the instance the lock names. The answers are kept apart
//! because the CLI acts on them differently (bn-1qi's routing):
//!
//! | Situation | Result | CLI |
//! |---|---|---|
//! | Nobody holds the lock | [`Discovered::NotRunning`] | read-only commands open the database |
//! | ... and a socket file is left over | `NotRunning { stale_socket: true }` | as above; the next engine removes it under the lock |
//! | Lock held, handshake answered and checked | [`Discovered::Running`] | send the command |
//! | Lock held, socket accepts but does not answer | [`DiscoveryError::Client`] with [`ClientError::Busy`] | exit 2 "busy", never "absent" |
//! | Lock held, no socket, or it refuses, past the start-up grace | [`DiscoveryError::Unreachable`] | exit 2 |
//! | Lock held, another instance answers | [`HandshakeError::WrongEngine`] | exit 2 |
//!
//! A client never removes a socket: only the engine does, while it holds the
//! lock ([`super::server::ControlServer::bind`]).
//!
//! teapot-api cannot depend on teapot-store (the store's audit sink depends
//! on this crate), so the caller reads the lock with
//! `teapot_store::lock::EngineLock::holder` and passes a closure:
//!
//! ```text
//! let probe = || EngineLock::holder(&dir.lock_path())
//!     .map(|h| h.map(|h| LockHolder { pid: h.pid, instance: h.instance }));
//! match discover(&paths, &key, ClientKind::Cli, probe, &DiscoveryConfig::default())? { ... }
//! ```

use std::io;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use thiserror::Error;

use super::client::{
    ClientConfig, ClientError, Connection, RelayedHello, deadline_after, remaining_until,
};
use super::dir::{ProjectKey, SocketDirError, SocketFile, SocketPaths, socket_file};
use super::handshake::check_welcome;
use super::protocol::{DirectoryId, Hello, reason};
use crate::registry::{ClientKind, CommandError};

/// Who holds the engine lock, as written in the lock file
/// (`teapot_store::lock::Holder`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LockHolder {
    /// The engine's pid.
    pub pid: u32,
    /// The engine's instance ID.
    pub instance: String,
}

/// How long discovery waits for an engine that holds the lock but has not
/// bound its socket yet (start-up and migrations run under the lock first).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveryConfig {
    /// The most time spent waiting for the socket of a locked project.
    pub start_grace: Duration,
    /// Time between attempts.
    pub retry: Duration,
    /// The client's own timeouts.
    pub client: ClientConfig,
}

impl Default for DiscoveryConfig {
    fn default() -> Self {
        Self {
            start_grace: Duration::from_secs(2),
            retry: Duration::from_millis(20),
            client: ClientConfig::default(),
        }
    }
}

/// What discovery found.
#[derive(Debug)]
pub enum Discovered {
    /// No engine holds the project.
    NotRunning {
        /// A socket file was left by an engine that died. Nothing removes it
        /// here; the next engine does, under the lock.
        stale_socket: bool,
    },
    /// The engine, connected and checked.
    Running(Box<Connection>),
}

/// An engine holds the project but could not be used.
#[derive(Debug, Error)]
pub enum DiscoveryError {
    /// The lock file could not be read.
    #[error("cannot tell whether an engine runs: {0}")]
    Lock(Box<dyn std::error::Error + Send + Sync>),
    /// The socket directory or socket is not safe to connect to.
    #[error(transparent)]
    Unsafe(#[from] SocketDirError),
    /// The lock is held, but the socket is missing or refuses connections.
    #[error(
        "an engine (pid {}, instance {}) holds this project, but its control socket {} {}",
        holder.pid, holder.instance, path.display(),
        source.as_ref().map_or_else(|| "does not exist".to_owned(), |e| format!("cannot be reached: {e}"))
    )]
    Unreachable {
        /// The lock holder.
        holder: LockHolder,
        /// The socket.
        path: PathBuf,
        /// The last connect error, if the socket existed.
        source: Option<io::Error>,
    },
    /// Connected, but the engine was busy, refused, or failed the checks.
    #[error("engine pid {}: {error}", holder.pid)]
    Client {
        /// The lock holder.
        holder: LockHolder,
        /// What went wrong.
        error: ClientError,
    },
}

impl From<DiscoveryError> for CommandError {
    fn from(error: DiscoveryError) -> Self {
        let message = error.to_string();
        match error {
            DiscoveryError::Lock(_) => Self::system("lock-unreadable", message),
            DiscoveryError::Unsafe(e) => e.into(),
            DiscoveryError::Unreachable { .. } => {
                Self::system(reason::ENGINE_UNREACHABLE, message).with_fix("teapot proxy status")
            }
            // The client error already names the socket; its reason and fix
            // are kept exactly.
            DiscoveryError::Client { error, .. } => error.into(),
        }
    }
}

/// Finds and connects to the engine of `project`.
///
/// `holder` reads the engine lock; it is called again on every retry, so an
/// engine that exits while discovery waits is seen as gone.
///
/// # Errors
///
/// [`DiscoveryError`]: the lock cannot be read; the socket is not safe; an
/// engine holds the lock but cannot be reached, is busy, or is not the one
/// the lock names.
pub fn discover<F, E>(
    paths: &SocketPaths,
    project: &ProjectKey,
    kind: ClientKind,
    holder: F,
    config: &DiscoveryConfig,
) -> Result<Discovered, DiscoveryError>
where
    F: FnMut() -> Result<Option<LockHolder>, E>,
    E: std::error::Error + Send + Sync + 'static,
{
    let hello = Hello::new(kind, Some(project.to_string()));
    discover_inner(paths, project, &Greeting::Own(hello), holder, config, None)
}

/// bn-3czy: [`discover`] for a relay (`teapot engine pipe`): the handshake
/// sends `hello`, the relayed client's own hello, unchanged, and the welcome
/// is checked against the project and the lock as for any client.
///
/// # Errors
/// As [`discover`].
pub fn discover_relayed<F, E>(
    paths: &SocketPaths,
    project: &ProjectKey,
    hello: &RelayedHello,
    holder: F,
    config: &DiscoveryConfig,
) -> Result<Discovered, DiscoveryError>
where
    F: FnMut() -> Result<Option<LockHolder>, E>,
    E: std::error::Error + Send + Sync + 'static,
{
    discover_inner(
        paths,
        project,
        &Greeting::Relayed(hello),
        holder,
        config,
        None,
    )
}

/// Like [`discover`], with an absolute limit for connecting and handshaking.
///
/// # Errors
/// As [`discover`], including when the deadline elapsed.
pub fn discover_until<F, E>(
    paths: &SocketPaths,
    project: &ProjectKey,
    kind: ClientKind,
    holder: F,
    config: &DiscoveryConfig,
    deadline: Instant,
) -> Result<Discovered, DiscoveryError>
where
    F: FnMut() -> Result<Option<LockHolder>, E>,
    E: std::error::Error + Send + Sync + 'static,
{
    let hello = Hello::new(kind, Some(project.to_string()));
    discover_inner(
        paths,
        project,
        &Greeting::Own(hello),
        holder,
        config,
        Some(deadline),
    )
}

/// bn-3n727: the engine that answers on `project`'s control socket.
///
/// For a caller that knows the project is held though its lock file names
/// nobody. The checks are [`discover`]'s: the directories and the socket are
/// this user's alone, and the engine serves `project`. A copy of a project has
/// the same ID and so the same socket, and no lock record names an instance to
/// tell the two engines apart: the engine must say that it holds `directory`.
/// One that does not say is not taken for it.
///
/// # Errors
/// Why no such engine answered before `deadline`.
pub fn answering(
    paths: &SocketPaths,
    project: &ProjectKey,
    directory: DirectoryId,
    config: &ClientConfig,
    deadline: Instant,
) -> Result<LockHolder, CommandError> {
    paths.check()?;
    if !matches!(socket_file(paths.socket())?, SocketFile::Socket { .. }) {
        return Err(CommandError::system(
            reason::ENGINE_UNREACHABLE,
            format!(
                "its control socket {} does not exist",
                paths.socket().display()
            ),
        ));
    }
    let hello = Hello::new(ClientKind::Cli, Some(project.to_string()));
    let conn = Connection::connect_until(paths.socket(), &hello, config, deadline)?;
    let welcome = conn.welcome();
    check_welcome(welcome, project, None).map_err(ClientError::from)?;
    if welcome.directory != Some(directory) {
        let which = if welcome.directory.is_some() {
            "is for another directory with the same project ID"
        } else {
            "does not say which directory it is for"
        };
        return Err(CommandError::system(
            reason::WRONG_ENGINE,
            format!(
                "the engine that answers on {} {which}",
                paths.socket().display()
            ),
        ));
    }
    Ok(LockHolder {
        pid: welcome.pid,
        instance: welcome.instance.clone(),
    })
}

/// The hello discovery sends.
enum Greeting<'a> {
    /// This client's own.
    Own(Hello),
    /// A relayed client's, as it sent it (bn-3czy).
    Relayed(&'a RelayedHello),
}

impl Greeting<'_> {
    fn connect(
        &self,
        path: &std::path::Path,
        config: &ClientConfig,
        deadline: Option<Instant>,
    ) -> Result<Connection, ClientError> {
        match (self, deadline) {
            (Self::Own(hello), None) => Connection::connect(path, hello, config),
            (Self::Own(hello), Some(until)) => {
                Connection::connect_until(path, hello, config, until)
            }
            (Self::Relayed(hello), None) => Connection::connect_relayed(path, hello, config),
            (Self::Relayed(hello), Some(until)) => {
                Connection::connect_relayed_until(path, hello, config, until)
            }
        }
    }
}

fn discover_inner<F, E>(
    paths: &SocketPaths,
    project: &ProjectKey,
    greeting: &Greeting<'_>,
    mut holder: F,
    config: &DiscoveryConfig,
    deadline: Option<Instant>,
) -> Result<Discovered, DiscoveryError>
where
    F: FnMut() -> Result<Option<LockHolder>, E>,
    E: std::error::Error + Send + Sync + 'static,
{
    let retry_until = deadline_after(config.start_grace);
    let retry_until = deadline.map_or(retry_until, |bound| bound.min(retry_until));
    loop {
        let Some(lock) = holder().map_err(|e| DiscoveryError::Lock(Box::new(e)))? else {
            let stale_socket = matches!(socket_file(paths.socket()), Ok(SocketFile::Socket { .. }));
            return Ok(Discovered::NotRunning { stale_socket });
        };
        let mut last = None;
        match paths.check() {
            Ok(()) => {}
            // Not made yet: the engine is still starting.
            Err(SocketDirError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        if let SocketFile::Socket { .. } = socket_file(paths.socket())? {
            let connected = greeting.connect(paths.socket(), &config.client, deadline);
            match connected {
                Ok(conn) => {
                    return match check_welcome(conn.welcome(), project, Some(&lock.instance)) {
                        Ok(()) => Ok(Discovered::Running(Box::new(conn))),
                        Err(e) => Err(DiscoveryError::Client {
                            holder: lock,
                            error: e.into(),
                        }),
                    };
                }
                // A full backlog: alive, but not keeping up.
                Err(ClientError::Connect { source, .. })
                    if source.kind() == io::ErrorKind::WouldBlock =>
                {
                    return Err(DiscoveryError::Client {
                        holder: lock,
                        error: ClientError::Busy {
                            path: paths.socket().to_owned(),
                            waited: Duration::ZERO,
                        },
                    });
                }
                // Not listening yet, or the socket of a dead engine that
                // the new one has not replaced yet.
                Err(ClientError::Connect { source, .. })
                    if matches!(
                        source.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
                {
                    last = Some(source);
                }
                Err(error) => {
                    return Err(DiscoveryError::Client {
                        holder: lock,
                        error,
                    });
                }
            }
        }
        let remaining = remaining_until(retry_until);
        if remaining.is_zero() {
            return Err(DiscoveryError::Unreachable {
                holder: lock,
                path: paths.socket().to_owned(),
                source: last,
            });
        }
        std::thread::sleep(config.retry.min(remaining));
    }
}
