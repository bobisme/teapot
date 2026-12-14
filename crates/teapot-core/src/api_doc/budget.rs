//! The one budget a document is read under (module docs of [`super`],
//! "Input is hostile").
//!
//! [`super::parse`] makes one [`Budget`] from its [`Limits`] and every step
//! of reading is charged to it *before* the step is taken: each value the
//! JSON or YAML tree builder makes, each copy a YAML alias makes, each
//! string, each substituted variable, each `$ref` step, each value a reader
//! looks at, each operation and parameter a reader emits. A charge past a limit is a [`DocError`] and
//! the document is refused; there is no other path that skips a charge.
//!
//! The budget is shared by reference (its counters are [`Cell`]s), so the
//! tree builders, the reference resolver and the readers all charge the
//! same totals.

use std::cell::Cell;

use super::{DocError, Limits};

/// Running totals of one document, checked against its limits.
#[derive(Debug)]
pub(super) struct Budget {
    limits: Limits,
    /// Values made, YAML aliases counted as the copies they make.
    nodes: Cell<u64>,
    /// Values kept in YAML anchors (anchors inside anchors would otherwise
    /// multiply what is held).
    held: Cell<u64>,
    /// Bytes made: strings and keys of the tree, substituted variables,
    /// decoded reference pointers, and the operations and parameters made.
    bytes: Cell<u64>,
    /// Local `$ref` steps.
    refs: Cell<u32>,
    /// Values the readers looked at.
    steps: Cell<u64>,
    /// Operations emitted, a repeated method and path counted each time.
    operations: Cell<usize>,
}

impl Budget {
    pub(super) const fn new(limits: Limits) -> Self {
        Self {
            limits,
            nodes: Cell::new(0),
            held: Cell::new(0),
            bytes: Cell::new(0),
            refs: Cell::new(0),
            steps: Cell::new(0),
            operations: Cell::new(0),
        }
    }

    pub(super) const fn limits(&self) -> &Limits {
        &self.limits
    }

    /// Values charged so far.
    pub(super) const fn nodes(&self) -> u64 {
        self.nodes.get()
    }

    /// Bytes charged so far.
    pub(super) const fn bytes(&self) -> u64 {
        self.bytes.get()
    }

    /// `level` levels of objects and arrays (a collection counts itself).
    pub(super) const fn depth(&self, level: usize) -> Result<(), DocError> {
        if level > self.limits.max_depth {
            return Err(DocError::TooDeep {
                limit: self.limits.max_depth,
            });
        }
        Ok(())
    }

    /// `count` more values.
    pub(super) fn values(&self, count: u64) -> Result<(), DocError> {
        let nodes = self.nodes.get().saturating_add(count);
        if nodes > self.limits.max_nodes {
            return Err(DocError::TooManyNodes {
                limit: self.limits.max_nodes,
            });
        }
        self.nodes.set(nodes);
        Ok(())
    }

    /// `count` more bytes made.
    pub(super) fn spend(&self, count: u64) -> Result<(), DocError> {
        let bytes = self.bytes.get().saturating_add(count);
        if bytes > self.limits.max_expanded {
            return Err(DocError::Expansion {
                limit: self.limits.max_expanded,
            });
        }
        self.bytes.set(bytes);
        Ok(())
    }

    /// A collection at `level` (itself counted): one value.
    pub(super) fn collection(&self, level: usize) -> Result<(), DocError> {
        self.depth(level)?;
        self.values(1)
    }

    /// A scalar of `len` bytes of text (0 for a number, a boolean or null):
    /// one value, one string.
    pub(super) fn scalar(&self, len: usize) -> Result<(), DocError> {
        self.string(len)?;
        self.values(1)
    }

    /// A string of `len` bytes.
    pub(super) fn string(&self, len: usize) -> Result<(), DocError> {
        if len > self.limits.max_scalar {
            return Err(DocError::ScalarTooLarge {
                limit: self.limits.max_scalar,
            });
        }
        self.spend(len as u64)
    }

    /// A string of `have` bytes about to grow by `add` (a variable
    /// substituted): the whole must stay within one string's limit, and
    /// the added bytes are made.
    pub(super) fn grow(&self, have: usize, add: usize) -> Result<(), DocError> {
        if have.saturating_add(add) > self.limits.max_scalar {
            return Err(DocError::ScalarTooLarge {
                limit: self.limits.max_scalar,
            });
        }
        self.spend(add as u64)
    }

    /// A copy of a subtree of `nodes` values, `bytes` bytes of text and
    /// `height` levels, placed under `level` levels (a YAML alias).
    pub(super) fn copy(
        &self,
        nodes: u64,
        bytes: u64,
        height: usize,
        level: usize,
    ) -> Result<(), DocError> {
        self.depth(level.saturating_add(height))?;
        self.values(nodes)?;
        self.spend(bytes)
    }

    /// `count` more values kept in an anchor.
    pub(super) fn hold(&self, count: u64) -> Result<(), DocError> {
        let held = self.held.get().saturating_add(count);
        if held > self.limits.max_nodes {
            return Err(DocError::TooManyNodes {
                limit: self.limits.max_nodes,
            });
        }
        self.held.set(held);
        Ok(())
    }

    /// One `$ref` step, whose pointer has `len` bytes to decode and look up.
    pub(super) fn reference(&self, len: usize) -> Result<(), DocError> {
        let refs = self.refs.get().saturating_add(1);
        if refs > self.limits.max_ref_follows {
            return Err(DocError::TooComplex {
                limit: self.limits.max_ref_follows,
            });
        }
        self.refs.set(refs);
        self.spend(len as u64)
    }

    /// `count` more values a reader looks at (one it looks into, or the
    /// items of a list it searches).
    pub(super) fn steps(&self, count: usize) -> Result<(), DocError> {
        let steps = self.steps.get().saturating_add(count as u64);
        if steps > self.limits.max_steps {
            return Err(DocError::TooMuchWork {
                limit: self.limits.max_steps,
            });
        }
        self.steps.set(steps);
        Ok(())
    }

    /// One more operation, before it is read.
    pub(super) fn operation(&self) -> Result<(), DocError> {
        let operations = self.operations.get().saturating_add(1);
        if operations > self.limits.max_operations {
            return Err(DocError::TooManyOperations {
                limit: self.limits.max_operations,
            });
        }
        self.operations.set(operations);
        Ok(())
    }

    /// One more parameter entry of an operation that has read `read` so
    /// far, before it is read.
    pub(super) const fn parameter(&self, read: &mut usize) -> Result<(), DocError> {
        *read = read.saturating_add(1);
        if *read > self.limits.max_parameters {
            return Err(DocError::TooManyParameters {
                limit: self.limits.max_parameters,
            });
        }
        Ok(())
    }
}
