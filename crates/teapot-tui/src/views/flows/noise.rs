//! Noise hidden by default in the flow table (plan 4; bn-2dne).
//!
//! The table shows `noise:none` beneath the user's own filter, so static
//! assets, telemetry and the browser's own calls are captured but not listed.
//! One key (`n`, action `flows.noise`) turns the hiding off and on. The
//! status line shows how many flows are hidden, and the key.
//!
//! - **Where the hiding is.** [`effective`] turns the user's filter text into
//!   the text the engine is asked for: `noise:none (<user filter>)`. The
//!   filter bar's query (`overlays::filter_bar`) and the flow stream
//!   (`app::attach::App::follow_filter`) both ask through it, so the rows,
//!   the counts and the rows that arrive later agree. The CLI hides nothing.
//! - **The user's filter wins.** When the user's own filter names noise
//!   (`noise:` or `is:noise`, in any form, also negated), the hiding is off
//!   for that filter: the person said what they want.
//! - **The hidden count** is one `flows list --count` of `is:noise (<user
//!   filter>)`: the flows the hiding keeps out. Flows hidden never reach the
//!   store, so no event says one arrived. The count is read again on a toggle,
//!   when the filter in force changes, on the first tick after flows changed
//!   (one read per tick however many flows stream in) and every
//!   [`POLL_EVERY`] on the tick. A reply for a filter that is no longer in
//!   force is dropped.
//! - **One count, one place** (bn-2w4y). The noise line is the only place the
//!   hidden count lives, and only in the flows view; the filter line says how
//!   many flows match and nothing about hidden. A count that fails puts
//!   `noise count failed: <reason>` on the status line (once per distinct
//!   reason) and the noise line says the count is unknown, not an old number.
//! - **Kept per project.** The choice is written to a small file in the
//!   project directory ([`App::with_noise_file`]); a file that is missing or
//!   unreadable means the default (hidden).
//!
//! Owner: bn-2dne.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde_json::json;
use teapot_api::commands::flows::{FlowCount, FlowsListArgs};

use crate::app::actions::{ActionId, FLOWS};
use crate::app::client::Call;
use crate::app::{App, Msg};
use crate::render_backend::cols::display_cols;
use crate::render_backend::{Cmd, Role, Surface};
use crate::shell::toasts::Level;

/// The action the key runs.
pub const TOGGLE: ActionId = "flows.noise";
/// The action that takes in a finished count.
pub const REFRESH: ActionId = "flows.noise-refresh";

/// How often the tick reads the hidden count again.
pub const POLL_EVERY: Duration = Duration::from_secs(2);

/// The file in the project directory that keeps the choice.
pub const FILE_NAME: &str = "tui-noise.json";

/// The key when the keymap has none for the toggle.
const DEFAULT_KEY: &str = "n";

/// Whether `user`'s own filter says anything about noise.
#[must_use]
pub fn names_noise(user: &str) -> bool {
    let lower = user.to_ascii_lowercase();
    lower.contains("noise:") || lower.contains("is:noise")
}

/// The filter text to ask the engine for: `user` with noise hidden beneath it
/// when `hide` is set and `user` does not name noise. `None` means every flow.
#[must_use]
pub fn effective(user: &str, hide: bool) -> Option<String> {
    if user.trim().is_empty() {
        return hide.then(|| "noise:none".to_owned());
    }
    if !hide || names_noise(user) {
        return Some(user.to_owned());
    }
    Some(format!("noise:none ({})", user.trim()))
}

/// The hidden count one worker read, and what it was a count of.
#[derive(Debug)]
struct Counted {
    user: String,
    result: Result<FlowCount, String>,
}

#[derive(Debug)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "four independent flags: the choice, a read running, one wanted after it, flows changed"
)]
struct State {
    /// Noise is hidden (the choice; the default).
    hide: bool,
    /// Flows the hiding keeps out of the table, as last counted.
    hidden: Option<FlowCount>,
    /// The user filter the count in `hidden` is for.
    counted_for: Option<String>,
    /// The filter generation the last count was started for.
    generation: u64,
    since_poll: Option<Duration>,
    poll_every: Duration,
    counting: bool,
    again: bool,
    file: Option<PathBuf>,
    /// Why the last count failed; `None` after one that worked.
    failure: Option<String>,
    /// The reason the status line already said, so it says each once.
    said: Option<String>,
    /// Flows changed since the count started: the next tick reads it again.
    stale: bool,
    inbox: Arc<Mutex<Vec<Counted>>>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            hide: true,
            hidden: None,
            counted_for: None,
            generation: 0,
            since_poll: None,
            poll_every: POLL_EVERY,
            counting: false,
            again: false,
            file: None,
            failure: None,
            said: None,
            stale: false,
            inbox: Arc::default(),
        }
    }
}

/// The app's noise state: shared cell, UI thread only.
#[derive(Debug, Clone, Default)]
pub struct NoiseHandle(Rc<RefCell<State>>);

impl NoiseHandle {
    /// Whether noise is hidden (the choice, whatever the user's filter says).
    #[must_use]
    pub fn hiding(&self) -> bool {
        self.0.borrow().hide
    }

    /// The hidden count as last read; `None` before the first.
    #[must_use]
    pub fn hidden(&self) -> Option<u64> {
        self.0.borrow().hidden.map(|c| c.matched)
    }

    /// Why the last count failed; `None` when it worked (or none ran).
    #[must_use]
    pub fn failure(&self) -> Option<String> {
        self.0.borrow().failure.clone()
    }

    fn save(&self) -> Result<(), String> {
        let s = self.0.borrow();
        let Some(path) = &s.file else { return Ok(()) };
        write_file(path, s.hide)
    }
}

/// What the project's file says: `Some(true)` for hidden, `Some(false)` for
/// shown, `None` when there is no usable file (the default is hidden).
#[must_use]
pub fn stored_choice(path: &Path) -> Option<bool> {
    read_file(path)
}

fn read_file(path: &Path) -> Option<bool> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<serde_json::Value>(&text)
        .ok()?
        .get("hide")?
        .as_bool()
}

/// Writes the choice atomically (a temporary file, then a rename), mode 0600
/// like everything in the project directory.
fn write_file(path: &Path, hide: bool) -> Result<(), String> {
    write_json(path, &json!({ "hide": hide }))
}

/// Writes `value` to `path` atomically, mode 0600 (shared with the scope
/// offer's file, bn-11e7, and the session offer's, bn-oy72).
///
/// The new text goes to a temporary file beside `path` with a name no one
/// can guess, made with `create_new` and `O_NOFOLLOW`: a file, symlink or
/// hard link already at any name is never opened, so a planted link cannot
/// make this write to another file. It is written, synced, renamed over
/// `path`, and the directory is synced. On an error the temporary file
/// made here, and only that one, is removed.
pub(crate) fn write_json(path: &Path, value: &serde_json::Value) -> Result<(), String> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| format!("{}: not a file name", path.display()))?
        .to_string_lossy()
        .into_owned();
    let nofollow = rustix::fs::OFlags::NOFOLLOW.bits().cast_signed();
    let mut made = None;
    for _ in 0..8 {
        let tmp = dir.join(format!(".{name}.{:016x}.tmp", unguessable()));
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(nofollow)
            .open(&tmp)
        {
            Ok(file) => {
                made = Some((tmp, file));
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("{}: {e}", tmp.display())),
        }
    }
    let Some((tmp, mut file)) = made else {
        return Err(format!("{}: no free temporary name", dir.display()));
    };
    let written = file
        .write_all(value.to_string().as_bytes())
        .and_then(|()| file.sync_all())
        .map_err(|e| format!("{}: {e}", tmp.display()))
        .and_then(|()| std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display())));
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("{}: {e}", dir.display()))
}

/// 64 bits no other process can predict: the standard library's random
/// hash keys, mixed with the process, a counter and the time.
fn unguessable() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    h.write_u64(NEXT.fetch_add(1, Ordering::Relaxed));
    h.write_u128(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos()),
    );
    h.finish()
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

impl App {
    /// Keeps the noise choice in `path` (the project directory's
    /// [`FILE_NAME`]) and starts from what is there. Call it before
    /// [`App::with_tail_filter`], so the flow stream starts with the choice.
    #[must_use]
    pub fn with_noise_file(self, path: PathBuf) -> Self {
        {
            let mut s = self.noise.0.borrow_mut();
            if let Some(hide) = read_file(&path) {
                s.hide = hide;
            }
            s.file = Some(path);
        }
        self
    }

    /// Starts with noise hidden or shown (the default is hidden), before the
    /// project's file, if any, says otherwise.
    #[must_use]
    pub fn with_noise_hidden(self, hide: bool) -> Self {
        self.noise.0.borrow_mut().hide = hide;
        self
    }

    /// The noise state: whether it is hidden and how many flows that hides.
    #[must_use]
    pub const fn noise(&self) -> &NoiseHandle {
        &self.noise
    }

    /// The filter text the flow table follows: the filter bar's applied text
    /// with the noise hiding beneath it.
    #[must_use]
    pub fn effective_filter(&self) -> Option<String> {
        effective(&self.user_filter(), self.noise.hiding())
    }

    fn user_filter(&self) -> String {
        self.filter().applied().map_or_default(|a| a.text)
    }
}

/// Sets the period of the count's fallback read (default [`POLL_EVERY`]); a
/// test sets it to zero so each tick reads.
pub fn set_poll_every(app: &App, every: Duration) {
    app.noise.0.borrow_mut().poll_every = every;
}

/// `n`: hides or shows noise, reloads the table and counts again.
pub fn toggle(app: &mut App) -> Cmd<Msg> {
    let hide = {
        let mut s = app.noise.0.borrow_mut();
        s.hide = !s.hide;
        s.hidden = None;
        s.counted_for = None;
        s.hide
    };
    if let Err(e) = app.noise.save() {
        tracing::warn!("noise choice not saved: {e}");
        app.toast(Level::Error, &format!("noise choice not saved: {e}"));
    }
    if hide && names_noise(&app.user_filter()) {
        app.toast(
            Level::Info,
            "your filter names noise, so it decides; hiding applies to other filters",
        );
    }
    let rerun = crate::overlays::filter_bar::rerun(app);
    Cmd::Batch(vec![rerun, start_count(app)])
}

/// Reads the hidden count, unless the hiding is off or the user's filter
/// decides (then there is nothing hidden to count), or one read runs (then one
/// more follows it).
fn start_count(app: &App) -> Cmd<Msg> {
    let user = app.user_filter();
    let Some(client) = app.client.clone() else {
        return Cmd::None;
    };
    let mut s = app.noise.0.borrow_mut();
    s.since_poll = Some(Duration::ZERO);
    s.stale = false;
    s.generation = app.filter().generation();
    if !s.hide || names_noise(&user) {
        s.hidden = None;
        s.counted_for = None;
        return Cmd::None;
    }
    if s.counting {
        s.again = true;
        return Cmd::None;
    }
    s.counting = true;
    let inbox = Arc::clone(&s.inbox);
    drop(s);
    Cmd::task(move || {
        let text = user.trim();
        let query = if text.is_empty() {
            "is:noise".to_owned()
        } else {
            format!("is:noise ({text})")
        };
        let args = FlowsListArgs {
            filter: vec![query],
            count: true,
            ..FlowsListArgs::default()
        };
        let result = serde_json::to_value(&args)
            .map_err(|e| e.to_string())
            .and_then(|args| {
                client
                    .call(&Call::new("flows.list", args))
                    .map_err(|e| e.message().to_owned())
            })
            .and_then(|envelope| {
                teapot_api::registry::from_wire::<FlowCount>(envelope.value)
                    .map_err(|e| e.to_string())
            });
        lock(&inbox).push(Counted {
            user: user.clone(),
            result,
        });
        Msg::Action(REFRESH)
    })
}

/// [`REFRESH`]: takes in the counts the worker finished.
pub fn refresh(app: &mut App) -> Cmd<Msg> {
    let arrived: Vec<Counted> = {
        let s = app.noise.0.borrow();
        std::mem::take(&mut *lock(&s.inbox))
    };
    let user = app.user_filter();
    let mut say = None;
    let again = {
        let mut s = app.noise.0.borrow_mut();
        s.counting = false;
        for counted in arrived {
            // A count for a filter that is no longer in force says nothing.
            if counted.user != user {
                s.again = true;
                continue;
            }
            match counted.result {
                Ok(count) => {
                    s.hidden = Some(count);
                    s.counted_for = Some(counted.user);
                    s.failure = None;
                    s.said = None;
                }
                Err(e) => {
                    // No old number stands in for a count that failed.
                    s.hidden = None;
                    s.counted_for = None;
                    if s.said.as_deref() != Some(e.as_str()) {
                        say = Some(format!("noise count failed: {e}"));
                        s.said = Some(e.clone());
                    }
                    s.failure = Some(e);
                }
            }
        }
        std::mem::take(&mut s.again)
    };
    if let Some(text) = say {
        app.set_status(Role::Error, &text);
    }
    if again { start_count(app) } else { Cmd::None }
}

/// After every message: a newly applied filter needs its own hidden count.
pub(crate) fn after_update(app: &App) -> Cmd<Msg> {
    let changed = app.noise.0.borrow().generation != app.filter().generation();
    if changed { start_count(app) } else { Cmd::None }
}

/// The tick: the first one counts, then every [`POLL_EVERY`].
pub(crate) fn on_tick(app: &App, dt: Duration) -> Cmd<Msg> {
    let due = {
        let mut s = app.noise.0.borrow_mut();
        match s.since_poll {
            None => true,
            Some(since) => {
                let since = since.saturating_add(dt);
                s.since_poll = Some(since);
                (since >= s.poll_every || s.stale) && !s.counting
            }
        }
    };
    if due { start_count(app) } else { Cmd::None }
}

/// Flows arrived or changed: the next tick reads the count again. One read
/// per tick at most, however many flows stream in.
pub(crate) fn on_flows_changed(app: &App) {
    app.noise.0.borrow_mut().stale = true;
}

/// `1234567` as `1,234,567`.
fn grouped(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// The key the toggle has now, for the status line.
fn key_label(app: &App) -> String {
    app.keymap()
        .footer(&[FLOWS])
        .into_iter()
        .find(|k| k.hint == "noise")
        .map_or_else(|| DEFAULT_KEY.to_owned(), |k| k.chord)
}

/// What the status line says about noise, with its look.
#[must_use]
pub fn status_text(app: &App) -> Option<(Role, String)> {
    let key = key_label(app);
    let user = app.user_filter();
    let s = app.noise.0.borrow();
    if names_noise(&user) {
        return Some((Role::Muted, format!("noise: your filter decides ({key})")));
    }
    if !s.hide {
        return Some((Role::Warning, format!("noise shown · {key} hides it")));
    }
    if s.failure.is_some() {
        return Some((Role::Warning, format!("noise count unknown · {key} shows")));
    }
    let hidden = s.hidden?;
    let more = if hidden.complete { "" } else { "+" };
    let n = grouped(hidden.matched);
    Some((
        if hidden.matched == 0 {
            Role::Muted
        } else {
            Role::Accent
        },
        format!("{n}{more} hidden (noise) · {key} shows"),
    ))
}

/// Draws the noise line at the right of the status line `area`, in the flows
/// view only (the toggle is a flows key; bn-2w4y).
pub fn draw(app: &App, surface: &mut Surface<'_, '_>, area: crate::render_backend::Rect) {
    if app.shell().view() != crate::views::View::Flows {
        return;
    }
    let Some((role, text)) = status_text(app) else {
        return;
    };
    let text = format!("{text} ");
    let width = u16::try_from(display_cols(&text)).unwrap_or(u16::MAX);
    let x = area.right().saturating_sub(width).max(area.x);
    surface.print(x, area.y, &text, role.style());
}

#[cfg(test)]
mod tests {
    // bn-oy72 review: a link planted at the old temporary name, or at any
    // name, is never written through.
    #[test]
    fn a_link_planted_beside_the_file_is_never_written_through() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let sentinel = dir.path().join("victim");
        std::fs::write(&sentinel, "keep me").expect("sentinel");
        let path = dir.path().join("tui-session-offer.json");
        let old_tmp = dir.path().join("tui-session-offer.json.tmp");
        std::os::unix::fs::symlink(&sentinel, &old_tmp).expect("symlink");
        super::write_json(&path, &serde_json::json!({"dismissed": ["a"]})).expect("written");
        assert_eq!(std::fs::read_to_string(&sentinel).expect("read"), "keep me");
        std::fs::remove_file(&old_tmp).expect("unlink");
        std::fs::hard_link(&sentinel, &old_tmp).expect("hard link");
        super::write_json(&path, &serde_json::json!({"dismissed": ["b"]})).expect("written");
        assert_eq!(std::fs::read_to_string(&sentinel).expect("read"), "keep me");
        assert_eq!(
            std::fs::read_to_string(&path).expect("read"),
            r#"{"dismissed":["b"]}"#
        );
        // Nothing of ours is left beside it.
        let mut names: Vec<String> = std::fs::read_dir(dir.path())
            .expect("dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "tui-session-offer.json",
                "tui-session-offer.json.tmp",
                "victim"
            ]
        );
        // A temporary file made with `create_new` is a new file: mode 0600.
        let mode = std::fs::metadata(&path).expect("meta").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    use super::*;

    #[test]
    fn hiding_goes_beneath_the_users_filter() {
        assert_eq!(effective("", true).as_deref(), Some("noise:none"));
        assert_eq!(effective("  ", true).as_deref(), Some("noise:none"));
        assert_eq!(
            effective("host:a or host:b", true).as_deref(),
            Some("noise:none (host:a or host:b)")
        );
        assert_eq!(effective("", false), None);
        assert_eq!(effective("host:a", false).as_deref(), Some("host:a"));
    }

    #[test]
    fn a_filter_that_names_noise_turns_the_hiding_off() {
        for text in [
            "noise:any",
            "is:noise",
            "-is:noise",
            "not NOISE:static host:a",
        ] {
            assert!(names_noise(text), "{text}");
            assert_eq!(effective(text, true).as_deref(), Some(text));
        }
        assert!(!names_noise("host:noisy.example"));
    }
}
