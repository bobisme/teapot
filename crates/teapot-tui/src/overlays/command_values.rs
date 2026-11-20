//! [`ValueSource`] over the command client: completion values from
//! `flows.values`.
//!
//! Owner: bn-24ts.
//!
//! The filter bar asks for the tags, sessions and hosts of the project on a
//! worker thread (never the UI's). This source answers by calling
//! `flows.values` through the same [`SharedClient`] the rest of the app uses,
//! so it works over a socket to a running engine or over a registry in this
//! process, and the engine audits nothing extra (the command is read-only).
//!
//! Whoever starts the TUI installs it (bn-1nb):
//!
//! ```ignore
//! app.with_filter_values(CommandValues::new(shared_client.clone()))
//! ```

use serde_json::json;
use teapot_api::commands::flows_values::MAX_VALUES_LIMIT;

use super::completion::{ValueField, ValueSource};
use crate::app::client::{Call, SharedClient};

/// Completion values from the `flows.values` command.
#[derive(Debug, Clone)]
pub struct CommandValues {
    client: SharedClient,
}

impl CommandValues {
    /// A source that asks through `client`.
    #[must_use]
    pub const fn new(client: SharedClient) -> Self {
        Self { client }
    }
}

impl ValueSource for CommandValues {
    fn values(&self, field: ValueField, max: usize) -> Result<Vec<String>, String> {
        // The command's own bound; the filter bar's set bound is applied by
        // the caller as the values arrive.
        let limit = max.clamp(1, MAX_VALUES_LIMIT as usize);
        let call = Call::new(
            "flows.values",
            json!({"field": field.name(), "limit": limit}),
        );
        let envelope = self.client.call(&call).map_err(|e| e.to_string())?;
        let rows = envelope
            .value
            .as_array()
            .ok_or_else(|| "flows.values answered something that is not a list".to_owned())?;
        Ok(rows
            .iter()
            .filter_map(|row| row.get("value")?.as_str().map(str::to_owned))
            .collect())
    }
}
