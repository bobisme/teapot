//! Handshake: project ID, engine instance ID and protocol version, checked
//! before any command (plan 5.1).
//!
//! Owner: bn-2rt.
//!
//! The client speaks first with a [`Hello`]; the engine always answers with a
//! [`Welcome`] carrying its identity, then refuses the client with an `error`
//! frame if [`accept_hello`] says no. The client checks the welcome with
//! [`check_welcome`] against what it read from the project's lock file, so it
//! knows it reached the engine that holds this project and not, say, the
//! engine of a copied project with the same ID.

use thiserror::Error;

use super::dir::ProjectKey;
use super::protocol::{BUILD_VERSION, DirectoryId, Hello, PROTOCOL_VERSION, Welcome, reason};
use crate::registry::{ClientKind, CommandLine, ErrorClass, Failure};

/// Who the engine is, as it tells clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineIdentity {
    /// The project it serves.
    pub project: ProjectKey,
    /// Its instance ID: the value it wrote into the engine lock.
    pub instance: String,
    /// Its process ID.
    pub pid: u32,
    /// The project directory it holds locked, when known.
    pub directory: Option<DirectoryId>,
}

impl EngineIdentity {
    /// The identity of this process serving `project` as `instance`.
    #[must_use]
    pub fn this_process(project: ProjectKey, instance: impl Into<String>) -> Self {
        Self {
            project,
            instance: instance.into(),
            pid: std::process::id(),
            directory: None,
        }
    }

    /// Says which directory the engine holds locked.
    #[must_use]
    pub const fn holding(mut self, directory: Option<DirectoryId>) -> Self {
        self.directory = directory;
        self
    }

    /// The welcome frame.
    #[must_use]
    pub fn welcome(&self) -> Welcome {
        Welcome {
            protocol: PROTOCOL_VERSION,
            build: BUILD_VERSION.to_owned(),
            project: self.project.to_string(),
            instance: self.instance.clone(),
            pid: self.pid,
            directory: self.directory,
        }
    }
}

/// A handshake that failed, on either side.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum HandshakeError {
    /// The two sides speak different protocol versions.
    #[error(
        "this teapot (build {client_build}) speaks control protocol {client}, \
         but the running engine (build {engine_build}) speaks {engine}; \
         restart the engine with this build"
    )]
    ProtocolMismatch {
        /// The client's protocol version.
        client: u32,
        /// The client's build.
        client_build: String,
        /// The engine's protocol version.
        engine: u32,
        /// The engine's build.
        engine_build: String,
    },
    /// The engine serves another project.
    #[error(
        "the engine on this socket serves project {got}, not {expected}; \
         the socket directory is keyed by project ID, so this means a stray engine or a copied project"
    )]
    WrongProject {
        /// The project the client expects.
        expected: String,
        /// The project the engine serves.
        got: String,
    },
    /// The engine is not the one the lock file names.
    #[error(
        "the engine answering (instance {got}, pid {pid}) is not the one holding this project's \
         lock (instance {expected}); another project with the same ID (a copy) has an engine running"
    )]
    WrongEngine {
        /// The instance in the lock file.
        expected: String,
        /// The instance that answered.
        got: String,
        /// The pid that answered.
        pid: u32,
    },
    /// A socket client claimed to be the engine.
    #[error("a socket client cannot run commands as the {kind} itself")]
    ClientKindRefused {
        /// The kind it claimed.
        kind: &'static str,
    },
}

impl Failure for HandshakeError {
    fn class(&self) -> ErrorClass {
        match self {
            Self::ClientKindRefused { .. } => ErrorClass::Refused,
            _ => ErrorClass::System,
        }
    }

    fn reason(&self) -> &'static str {
        match self {
            Self::ProtocolMismatch { .. } => reason::PROTOCOL_MISMATCH,
            Self::WrongProject { .. } => reason::WRONG_PROJECT,
            Self::WrongEngine { .. } => reason::WRONG_ENGINE,
            Self::ClientKindRefused { .. } => reason::CLIENT_KIND_REFUSED,
        }
    }

    fn fix(&self) -> Option<CommandLine> {
        match self {
            Self::ProtocolMismatch { .. } => Some(CommandLine::fixed(
                "teapot proxy stop && teapot proxy start",
            )),
            Self::WrongProject { .. } | Self::WrongEngine { .. } => {
                Some(CommandLine::fixed("teapot proxy status"))
            }
            Self::ClientKindRefused { .. } => None,
        }
    }
}

/// The engine's check of a client's hello.
///
/// # Errors
///
/// [`HandshakeError::ProtocolMismatch`] for another protocol version,
/// [`HandshakeError::WrongProject`] when the hello names another project,
/// [`HandshakeError::ClientKindRefused`] for a client claiming to be the
/// engine.
pub fn accept_hello(hello: &Hello, engine: &EngineIdentity) -> Result<(), HandshakeError> {
    if hello.protocol != PROTOCOL_VERSION {
        return Err(HandshakeError::ProtocolMismatch {
            client: hello.protocol,
            client_build: teapot_core::redact::cut_for_message(&hello.build, 64),
            engine: PROTOCOL_VERSION,
            engine_build: BUILD_VERSION.to_owned(),
        });
    }
    if hello.client == ClientKind::Engine {
        return Err(HandshakeError::ClientKindRefused { kind: "engine" });
    }
    if let Some(project) = &hello.project
        && project != engine.project.as_str()
    {
        return Err(HandshakeError::WrongProject {
            expected: teapot_core::redact::cut_for_message(project, 64),
            got: engine.project.to_string(),
        });
    }
    Ok(())
}

/// The client's check of the engine's welcome: same protocol, the expected
/// project, and, when the lock file named one, the expected instance.
///
/// # Errors
///
/// [`HandshakeError::ProtocolMismatch`], [`HandshakeError::WrongProject`] or
/// [`HandshakeError::WrongEngine`].
pub fn check_welcome(
    welcome: &Welcome,
    project: &ProjectKey,
    instance: Option<&str>,
) -> Result<(), HandshakeError> {
    if welcome.protocol != PROTOCOL_VERSION {
        return Err(HandshakeError::ProtocolMismatch {
            client: PROTOCOL_VERSION,
            client_build: BUILD_VERSION.to_owned(),
            engine: welcome.protocol,
            engine_build: teapot_core::redact::cut_for_message(&welcome.build, 64),
        });
    }
    if welcome.project != project.as_str() {
        return Err(HandshakeError::WrongProject {
            expected: project.to_string(),
            got: teapot_core::redact::cut_for_message(&welcome.project, 64),
        });
    }
    if let Some(expected) = instance
        && welcome.instance != expected
    {
        return Err(HandshakeError::WrongEngine {
            expected: expected.to_owned(),
            got: teapot_core::redact::cut_for_message(&welcome.instance, 64),
            pid: welcome.pid,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::CommandError;

    fn engine() -> EngineIdentity {
        EngineIdentity {
            project: ProjectKey::parse("0123456789abcdef0123456789abcdef").expect("id"),
            instance: "inst-a".into(),
            pid: 42,
            directory: None,
        }
    }

    #[test]
    fn matching_hello_and_welcome_pass() {
        let e = engine();
        accept_hello(
            &Hello::new(ClientKind::Cli, Some(e.project.to_string())),
            &e,
        )
        .expect("ok");
        accept_hello(&Hello::new(ClientKind::Tui, None), &e).expect("no project named");
        check_welcome(&e.welcome(), &e.project, Some("inst-a")).expect("ok");
        check_welcome(&e.welcome(), &e.project, None).expect("no instance known");
    }

    #[test]
    fn version_mismatch_is_explained_on_both_sides() {
        let e = engine();
        let mut hello = Hello::new(ClientKind::Cli, None);
        hello.protocol = PROTOCOL_VERSION + 1;
        hello.build = "9.9.9".into();
        let err = accept_hello(&hello, &e).expect_err("mismatch");
        let msg = err.to_string();
        assert!(
            msg.contains(&format!("speaks control protocol {}", PROTOCOL_VERSION + 1))
                && msg.contains("9.9.9"),
            "{msg}"
        );
        let cmd = CommandError::from(err);
        assert_eq!(cmd.reason(), reason::PROTOCOL_MISMATCH);
        assert_eq!(cmd.exit().code(), 2);
        assert!(cmd.fix().is_some());

        let mut welcome = e.welcome();
        welcome.protocol = 0;
        assert!(matches!(
            check_welcome(&welcome, &e.project, None),
            Err(HandshakeError::ProtocolMismatch { engine: 0, .. })
        ));
    }

    #[test]
    fn version_one_peers_are_refused_with_restart_guidance() {
        let e = engine();
        let stale_hello = Hello {
            protocol: 1,
            build: "0.1.0-old-client".into(),
            client: ClientKind::Cli,
            project: None,
        };
        let server_error = accept_hello(&stale_hello, &e).expect_err("stale client");
        assert!(matches!(
            server_error,
            HandshakeError::ProtocolMismatch {
                client: 1,
                engine: PROTOCOL_VERSION,
                ..
            }
        ));
        let server_command = CommandError::from(server_error);
        assert_eq!(server_command.reason(), reason::PROTOCOL_MISMATCH);
        assert_eq!(
            server_command.fix(),
            Some("teapot proxy stop && teapot proxy start")
        );

        let stale_welcome = Welcome {
            protocol: 1,
            build: "0.1.0-old-engine".into(),
            project: e.project.to_string(),
            instance: e.instance.clone(),
            pid: e.pid,
            directory: None,
        };
        let client_error =
            check_welcome(&stale_welcome, &e.project, Some(&e.instance)).expect_err("stale engine");
        assert!(matches!(
            client_error,
            HandshakeError::ProtocolMismatch {
                client: PROTOCOL_VERSION,
                engine: 1,
                ..
            }
        ));
        let client_command = CommandError::from(client_error);
        assert_eq!(client_command.reason(), reason::PROTOCOL_MISMATCH);
        assert_eq!(
            client_command.fix(),
            Some("teapot proxy stop && teapot proxy start")
        );
    }

    #[test]
    fn wrong_project_and_wrong_engine_are_refused_with_the_reason() {
        let e = engine();
        let other = ProjectKey::parse("ffffffffffffffffffffffffffffffff").expect("id");
        let err = accept_hello(&Hello::new(ClientKind::Cli, Some(other.to_string())), &e)
            .expect_err("wrong project");
        assert_eq!(CommandError::from(err).reason(), reason::WRONG_PROJECT);
        let err = check_welcome(&e.welcome(), &other, None).expect_err("wrong project");
        assert!(err.to_string().contains("ffffffff"), "{err}");

        let err =
            check_welcome(&e.welcome(), &e.project, Some("inst-b")).expect_err("wrong engine");
        assert_eq!(
            err,
            HandshakeError::WrongEngine {
                expected: "inst-b".into(),
                got: "inst-a".into(),
                pid: 42
            }
        );
        assert_eq!(CommandError::from(err).reason(), reason::WRONG_ENGINE);
    }

    #[test]
    fn a_client_cannot_be_the_engine() {
        let err = accept_hello(&Hello::new(ClientKind::Engine, None), &engine()).expect_err("no");
        assert_eq!(CommandError::from(err).exit().code(), 4);
    }
}
