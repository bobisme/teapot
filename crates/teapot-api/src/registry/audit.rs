//! Audit record type and the audit-log middleware; secret arguments recorded as
//! references, not values.
//!
//! Every command that changes state or sends traffic is recorded (plan 7.2,
//! 13), whether it succeeded, failed or was refused, with the pass ID and
//! digest in force. Where records go is an [`AuditSink`]: the `events`-table
//! sink is `teapot-store::audit` (written once bn-2my's schema lands);
//! [`MemorySink`] is for tests.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;
use time::OffsetDateTime;

use super::Client;
use super::command::{Confirmation, Destructive};
use super::error::Exit;
use super::middleware::{Invocation, Middleware, Outcome};

/// The hallpass pass in force when a command ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PassInForce {
    /// The pass `id`.
    pub id: String,
    /// The digest of the pass file as read.
    pub digest: String,
}

/// One audit-log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// When the request was accepted.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// Dotted command name.
    pub command: String,
    /// Who asked.
    pub client: Client,
    /// The arguments, with every secret replaced by `{"secret": "<name>"}`.
    pub args: Value,
    /// The destructive level of these arguments.
    pub destructive: Destructive,
    /// The confirmation given.
    pub confirmation: Confirmation,
    /// The pass in force, if any.
    pub pass: Option<PassInForce>,
    /// The exit code.
    pub exit: Exit,
    /// The stable reason, for failures, refusals and failed gates.
    pub reason: Option<String>,
}

/// Why a record could not be written.
#[derive(Debug, Error)]
#[error("audit record not written: {0}")]
pub struct AuditError(pub String);

/// Where audit records go.
pub trait AuditSink: Send + Sync {
    /// Writes one record.
    ///
    /// # Errors
    ///
    /// [`AuditError`] when the record could not be written.
    fn write(&self, record: &AuditRecord) -> Result<(), AuditError>;
}

/// An in-memory sink, for tests.
#[derive(Debug, Default)]
pub struct MemorySink {
    records: Mutex<Vec<AuditRecord>>,
}

impl MemorySink {
    /// An empty sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The records written so far.
    #[must_use]
    pub fn records(&self) -> Vec<AuditRecord> {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl AuditSink for MemorySink {
    fn write(&self, record: &AuditRecord) -> Result<(), AuditError> {
        self.records
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(record.clone());
        Ok(())
    }
}

type PassFn = Box<dyn Fn() -> Option<PassInForce> + Send + Sync>;

/// Middleware that writes an [`AuditRecord`] after every audited invocation
/// (see [`Invocation::is_audited`]), including failures and refusals.
///
/// A failed write cannot undo the command. It is counted
/// ([`AuditLog::failed_writes`]) so that `proxy status` can show it.
pub struct AuditLog {
    sink: Arc<dyn AuditSink>,
    pass: PassFn,
    failed: AtomicU64,
}

impl AuditLog {
    /// Audit to `sink`, with no pass.
    #[must_use]
    pub fn new(sink: Arc<dyn AuditSink>) -> Self {
        Self {
            sink,
            pass: Box::new(|| None),
            failed: AtomicU64::new(0),
        }
    }

    /// Sets how to read the pass in force at the time of each record.
    #[must_use]
    pub fn with_pass(
        mut self,
        pass: impl Fn() -> Option<PassInForce> + Send + Sync + 'static,
    ) -> Self {
        self.pass = Box::new(pass);
        self
    }

    /// Records that could not be written since start.
    #[must_use]
    pub fn failed_writes(&self) -> u64 {
        self.failed.load(Ordering::Relaxed)
    }

    /// The record for one invocation.
    #[must_use]
    pub fn record(&self, invocation: &Invocation<'_>, outcome: Outcome<'_>) -> AuditRecord {
        AuditRecord {
            at: invocation.request.at,
            command: invocation.name().to_owned(),
            client: invocation.request.client.clone(),
            args: invocation.redacted_args(),
            destructive: invocation.destructive,
            confirmation: invocation.request.confirmation,
            pass: (self.pass)(),
            exit: outcome.exit(),
            reason: outcome.reason(),
        }
    }
}

impl std::fmt::Debug for AuditLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditLog")
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

impl Middleware for AuditLog {
    fn after(&self, invocation: &Invocation<'_>, outcome: Outcome<'_>) {
        if !invocation.is_audited() {
            return;
        }
        let record = self.record(invocation, outcome);
        if self.sink.write(&record).is_err() {
            self.failed.fetch_add(1, Ordering::Relaxed);
        }
    }
}
