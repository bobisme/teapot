//! Widget state a render mutates.
//!
//! `view` takes `&self`, but several ftui widgets change their state while
//! drawing: `VirtualizedListState` clamps its scroll offset to the rows that
//! fit, `TabsState` and `JsonViewState` remember what is visible, scrollbars
//! clamp their position. ftui's `StatefulWidget::render` therefore takes
//! `&mut State`. Such state lives in a [`RenderCell`] inside the model:
//!
//! - in `update` (which has `&mut self`) use [`RenderCell::get_mut`]: no
//!   runtime check, no way to fail;
//! - in `view` use [`RenderCell::with`], which lends the state for the
//!   length of one closure.
//!
//! Rules that keep this safe: borrow only inside a widget adapter's render
//! call, never hold the borrow across another `with` on the same cell, and
//! never call back into the model from inside the closure. Breaking the rule
//! skips that draw (`with` returns `None`) instead of panicking the TUI.
//!
//! Plain values recorded during `view` for the next `update` (a list's
//! rectangle, how many rows fitted) need no `RenderCell`: use
//! `std::cell::Cell<T>` for `Copy` values.
//!
//! Each widget adapter (`list.rs`, `chrome.rs`, `highlight.rs`, ...) keeps
//! its ftui state type private and exposes a teapot type that holds a
//! `RenderCell` of it.
//!
//! Owner: bn-12r.

use std::cell::RefCell;

/// State that `view(&self)` may change while drawing. See the module docs.
#[derive(Debug, Default)]
pub struct RenderCell<T> {
    inner: RefCell<T>,
}

impl<T> RenderCell<T> {
    /// Wraps a state.
    #[must_use]
    pub const fn new(value: T) -> Self {
        Self {
            inner: RefCell::new(value),
        }
    }

    /// The state, from `update` (exclusive access, no runtime check).
    pub fn get_mut(&mut self) -> &mut T {
        self.inner.get_mut()
    }

    /// Lends the state to `draw` for one call, from `view`. Returns `None`
    /// (and draws nothing) if the state is already lent, which is a bug: see
    /// the module docs.
    pub fn with<R>(&self, draw: impl FnOnce(&mut T) -> R) -> Option<R> {
        let mut state = self.inner.try_borrow_mut().ok()?;
        Some(draw(&mut state))
    }

    /// The state, unwrapped.
    pub fn into_inner(self) -> T {
        self.inner.into_inner()
    }
}

impl<T: Clone> Clone for RenderCell<T> {
    fn clone(&self) -> Self {
        Self::new(self.inner.borrow().clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_can_change_state_and_update_sees_it() {
        struct Model {
            scroll: RenderCell<u16>,
        }
        impl Model {
            // Stands in for a widget that clamps its offset while drawing.
            fn view(&self, rows_that_fit: u16) {
                self.scroll.with(|s| *s = (*s).min(rows_that_fit));
            }
        }
        let mut m = Model {
            scroll: RenderCell::new(40),
        };
        m.view(10);
        assert_eq!(*m.scroll.get_mut(), 10);
        *m.scroll.get_mut() = 3;
        m.view(10);
        assert_eq!(m.scroll.into_inner(), 3);
    }
}
