//! Result envelope: an object with a named collection key and an `advice` array
//! (plan 7.2, CLI conventions "JSON envelope convention").
//!
//! ```json
//! {"flow": {"id": 431, "status": 500},
//!  "advice": [{"level": "info", "type": "next", "message": "teapot flows diff 412 431"}]}
//! ```
//!
//! Errors use the same shape with the collection key `error`; see
//! [`CommandError::to_envelope`](super::CommandError::to_envelope).

use std::borrow::Cow;

use schemars::JsonSchema;
use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Map, Value};
use thiserror::Error;

use super::error::{Exit, is_kebab};

/// How much an advice entry matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum AdviceLevel {
    /// Something to know or do next.
    Info,
    /// Something probably wrong or guessed.
    Warn,
    /// Something failed (a gate, a partial batch).
    Error,
}

/// One advice entry: a level, a short kebab-case `type` for programs to match
/// on, a message, and optionally the one command that follows it up.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct Advice {
    /// Level.
    pub level: AdviceLevel,
    /// Stable kebab-case identifier: `next`, `guessed-scope`, `gate-failed`.
    #[serde(rename = "type")]
    pub kind: Cow<'static, str>,
    /// One line for people. For `next`, the command itself.
    pub message: String,
    /// The command that acts on this advice, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
}

/// The command a UI offers as the default action for `advice` (Enter on a
/// result).
///
/// bn-wg0a, one rule: when the result has a `next`, the default is the
/// `next`; another advice's command (`flows replay N`, a recording, a
/// `--help`) is offered, never the default. Without a `next`, the first
/// command any advice has.
#[must_use]
pub fn default_command(advice: &[Advice]) -> Option<&str> {
    advice
        .iter()
        .find(|a| a.kind == "next")
        .and_then(|a| a.command.as_deref())
        .or_else(|| advice.iter().find_map(|a| a.command.as_deref()))
}

impl Advice {
    /// Advice with the given level, type and message.
    ///
    /// `kind` should be kebab-case; this is checked in debug builds.
    pub fn new(level: AdviceLevel, kind: &'static str, message: impl Into<String>) -> Self {
        debug_assert!(is_kebab(kind), "advice type {kind:?} is not kebab-case");
        Self {
            level,
            kind: Cow::Borrowed(kind),
            message: message.into(),
            command: None,
        }
    }

    /// The `Next:` advice: the command to run next.
    pub fn next(command: impl Into<String>) -> Self {
        let command = command.into();
        Self {
            level: AdviceLevel::Info,
            kind: Cow::Borrowed("next"),
            message: command.clone(),
            command: Some(command),
        }
    }

    /// Adds the command that acts on this advice.
    #[must_use]
    pub fn with_command(mut self, command: impl Into<String>) -> Self {
        self.command = Some(command.into());
        self
    }
}

/// A gate that failed: findings at or above `--fail-on`, or a run too
/// incomplete to judge. The result is still printed; the exit code is 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateFailed {
    /// Stable kebab-case reason, such as `findings-at-or-above-threshold`.
    pub reason: Cow<'static, str>,
    /// One line for people.
    pub message: String,
}

/// What a handler returns: the value for the collection key, advice, and
/// whether a gate failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply<T> {
    /// The value placed under the collection key.
    pub value: T,
    /// Advice, in order.
    pub advice: Vec<Advice>,
    /// Set when a gate failed (exit 3).
    pub gate: Option<GateFailed>,
}

impl<T> Reply<T> {
    /// A reply with no advice.
    pub const fn new(value: T) -> Self {
        Self {
            value,
            advice: Vec::new(),
            gate: None,
        }
    }

    /// Adds one advice entry.
    #[must_use]
    pub fn advise(mut self, advice: Advice) -> Self {
        self.advice.push(advice);
        self
    }

    /// Adds the `Next:` advice.
    #[must_use]
    pub fn next(self, command: impl Into<String>) -> Self {
        self.advise(Advice::next(command))
    }

    /// Marks a failed gate: exit 3, and an error advice entry of type
    /// `gate-failed` so the JSON says so too.
    #[must_use]
    pub fn fail_gate(mut self, reason: &'static str, message: impl Into<String>) -> Self {
        debug_assert!(is_kebab(reason), "gate reason {reason:?} is not kebab-case");
        let message = message.into();
        self.advice.push(Advice::new(
            AdviceLevel::Error,
            "gate-failed",
            format!("{reason}: {message}"),
        ));
        self.gate = Some(GateFailed {
            reason: Cow::Borrowed(reason),
            message,
        });
        self
    }
}

impl<T> From<T> for Reply<T> {
    fn from(value: T) -> Self {
        Self::new(value)
    }
}

/// A finished result: collection key, value and advice. This is what the CLI
/// prints with `--format json` and the socket sends back.
///
/// The exit code is not part of the JSON body (the CLI uses it as the process
/// status); a transport that needs it carries [`Envelope::exit`] beside the
/// body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Envelope {
    /// The named collection key.
    pub key: Cow<'static, str>,
    /// The value under the key.
    pub value: Value,
    /// Advice, in order.
    pub advice: Vec<Advice>,
    /// 0, or 3 when a gate failed. Errors are [`CommandError`](super::CommandError).
    pub exit: Exit,
}

/// Why a JSON value is not a valid envelope.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EnvelopeError {
    /// Not an object.
    #[error("an envelope must be a JSON object")]
    NotAnObject,
    /// No `advice` array.
    #[error("an envelope must have an `advice` array")]
    NoAdvice,
    /// Not exactly one key besides `advice`.
    #[error("an envelope must have exactly one collection key besides `advice`, found {0}")]
    CollectionKeys(usize),
    /// An advice entry did not parse.
    #[error("invalid advice entry: {0}")]
    Advice(String),
}

impl Envelope {
    /// The JSON body.
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut map = Map::with_capacity(2);
        map.insert(self.key.to_string(), self.value.clone());
        map.insert(
            "advice".to_owned(),
            Value::Array(self.advice.iter().map(advice_value).collect()),
        );
        Value::Object(map)
    }

    /// Parses a JSON body (as a socket client receives it). The exit code is
    /// not in the body, so it is set to 0, or 3 if an advice entry has type
    /// `gate-failed`.
    ///
    /// # Errors
    ///
    /// [`EnvelopeError`] when the value is not an object with exactly one
    /// collection key and an `advice` array.
    pub fn from_value(value: Value) -> Result<Self, EnvelopeError> {
        let Value::Object(mut map) = value else {
            return Err(EnvelopeError::NotAnObject);
        };
        let advice = map.remove("advice").ok_or(EnvelopeError::NoAdvice)?;
        let advice: Vec<Advice> =
            serde_json::from_value(advice).map_err(|e| EnvelopeError::Advice(e.to_string()))?;
        if map.len() != 1 {
            return Err(EnvelopeError::CollectionKeys(map.len()));
        }
        let Some((key, value)) = map.into_iter().next() else {
            return Err(EnvelopeError::CollectionKeys(0));
        };
        let exit = if advice.iter().any(|a| a.kind == "gate-failed") {
            Exit::GateFailed
        } else {
            Exit::Success
        };
        Ok(Self {
            key: Cow::Owned(key),
            value,
            advice,
            exit,
        })
    }
}

fn advice_value(advice: &Advice) -> Value {
    // Serializing a struct of strings cannot fail.
    serde_json::to_value(advice).unwrap_or(Value::Null)
}

impl Serialize for Envelope {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry(self.key.as_ref(), &self.value)?;
        map.serialize_entry("advice", &self.advice)?;
        map.end()
    }
}
