//! The one budget an inference runs under (module docs of [`super`],
//! "Bounds").
//!
//! Every flow, every body byte and every piece of the description (an
//! operation, a parameter, a schema node, a media type, an origin) is
//! charged *before* it is made or walked. A charge past a limit is an
//! [`InferError`] and the whole run is refused; nothing is ever evicted, so
//! what is charged only grows, and the totals of a capture are the same
//! whatever order its flows are read in.

use super::{InferError, Limits};

/// Running totals of one inference, checked against its limits.
#[derive(Debug)]
pub(super) struct Budget {
    limits: Limits,
    /// Flows admitted.
    flows: u64,
    /// Body bytes read (request and response).
    body_bytes: u64,
    /// Bytes of description made.
    bytes: u64,
}

impl Budget {
    pub(super) const fn new(limits: Limits) -> Self {
        Self {
            limits,
            flows: 0,
            body_bytes: 0,
            bytes: 0,
        }
    }

    pub(super) const fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Bytes of description charged so far.
    pub(super) const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// One more flow.
    pub(super) const fn flow(&mut self) -> Result<(), InferError> {
        if self.flows >= self.limits.max_flows {
            return Err(InferError::TooManyFlows {
                limit: self.limits.max_flows,
            });
        }
        self.flows += 1;
        Ok(())
    }

    /// `len` more body bytes read.
    pub(super) const fn body(&mut self, len: usize) -> Result<(), InferError> {
        let total = self.body_bytes.saturating_add(len as u64);
        if total > self.limits.max_body_bytes {
            return Err(InferError::TooMuchBody {
                limit: self.limits.max_body_bytes,
            });
        }
        self.body_bytes = total;
        Ok(())
    }

    /// `cost` more bytes of description, before they are made.
    pub(super) const fn spend(&mut self, cost: usize) -> Result<(), InferError> {
        let total = self.bytes.saturating_add(cost as u64);
        if total > self.limits.max_bytes {
            return Err(InferError::TooLarge {
                limit: self.limits.max_bytes,
            });
        }
        self.bytes = total;
        Ok(())
    }
}
