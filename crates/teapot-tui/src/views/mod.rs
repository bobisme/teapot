//! The views behind the tabs bar. M2 has Flows only; later milestones add a
//! line each to [`View`] and to [`View::ALL`].
//!
//! The shell (`crate::shell`) owns which view has the focus and the area it
//! draws in; a view is a field of `App` with a `draw(surface, area)` method
//! (notes/m2-layout.md, "Writing a view against `render_backend`").
//!
//! Owner: bn-2kd.

use crate::app::actions;

pub mod flows;
// bn-1904 (M3, notes/m3-layout.md): the Scripts view.
pub mod scripts;
// bn-1upj (M4, notes/m4-layout.md): the Sessions view.
pub mod sessions;
// bn-1ygk (M4, notes/m4-layout.md): the Sitemap view.
pub mod sitemap;

/// A view that has a tab.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum View {
    /// The flow list with the message pane beside it.
    #[default]
    Flows,
    // M3 and later: Sitemap, Leads, Findings, Jobs, Sessions, Scripts add a
    // variant here, a line in `ALL`, `title` and `context`.
    // bn-1904: Scripts.
    /// The scripts, their state and the trust command.
    Scripts,
    // M4 (notes/m4-layout.md): one variant per bone, under its own slot.
    // bn-1ygk: Sitemap.
    /// The site map: hosts, paths and endpoints, with an endpoint's flows.
    Sitemap,
    // bn-1upj: Sessions.
    /// The sessions, the authorization matrix and the macros.
    Sessions,
}

impl View {
    /// Every view that has a tab, in tab order.
    pub const ALL: &'static [Self] = &[
        // The tab order is the order of the view keys (bn-shc9): Flows 1,
        // Scripts 2, Sitemap 3, Sessions 4, so the bar read left to right
        // is the number row. A new view takes the next key and the next
        // place.
        Self::Flows,
        Self::Scripts,
        // bn-1ygk: Sitemap.
        Self::Sitemap,
        // bn-1upj: Sessions.
        Self::Sessions,
    ];

    /// The tab's text.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Flows => "Flows",
            Self::Scripts => "Scripts",
            // M4 (notes/m4-layout.md): one arm per bone, under its own slot.
            // bn-1ygk: Sitemap.
            Self::Sitemap => "Sitemap",
            // bn-1upj: Sessions.
            Self::Sessions => "Sessions",
        }
    }

    /// The keymap context active while the view has the focus.
    #[must_use]
    pub const fn context(self) -> &'static str {
        match self {
            Self::Flows => actions::FLOWS,
            Self::Scripts => actions::SCRIPTS,
            // M4 (notes/m4-layout.md): one arm per bone, under its own slot.
            // bn-1ygk: actions::SITEMAP.
            Self::Sitemap => actions::SITEMAP,
            // bn-1upj: actions::SESSIONS.
            Self::Sessions => actions::SESSIONS,
        }
    }
}
