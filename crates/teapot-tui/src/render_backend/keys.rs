//! Key bindings: chords, contexts and the dispatcher, over teapot's own
//! [`Key`] (the one place the backend's keymap types appear).
//!
//! A [`Keys`] maps chords to an action type `A` of the caller's choice. A
//! binding is global or belongs to a named context (`"flows"`, `"help"`); a
//! context binding beats a global one for the same chord, and among equals
//! the one bound last wins. Several keys make a chord (`"g g"`,
//! `"Ctrl+x Ctrl+s"`); a prefix waits for the next key until the chord
//! timeout, which [`Keys::tick`] enforces.
//!
//! Chord text is `Ctrl+x`, `Alt+Enter`, `F5`, `g`, `?`, `Space`. Upper case
//! letters mean Shift (`Q` is `Shift+q`). Shift on a symbol is not part of
//! the chord: a terminal that reports `?` as Shift plus `/` still matches a
//! binding written `?`.
//!
//! Escape is never held back to wait for a second Escape: an unbound Escape
//! is [`Dispatch::Unbound`] at once, so a view or overlay that wants it gets
//! it without delay.
//!
//! Owner: bn-1vd.

use std::fmt;
use std::time::Instant;

use ftui_core::keybinding as kb;

use super::event::{Key, KeyCode, Mods, key_from_ftui, key_to_ftui};

/// A chord that does not parse.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct ChordError(String);

/// One or more keys pressed in turn, as text.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Chord(kb::Chord);

impl Chord {
    /// Parses `"r"`, `"Ctrl+p"`, `"g g"`.
    ///
    /// # Errors
    ///
    /// [`ChordError`] naming what is wrong (unknown key or modifier, empty,
    /// too many keys).
    pub fn parse(text: &str) -> Result<Self, ChordError> {
        kb::Chord::parse(text)
            .map(Self)
            .map_err(|e| ChordError(e.to_string()))
    }

    /// The keys to press, in order, to type this chord.
    #[must_use]
    pub fn keys(&self) -> Vec<Key> {
        self.0
            .combos()
            .iter()
            .filter_map(|c| {
                key_from_ftui(&ftui_core::event::KeyEvent::new(c.code).with_modifiers(c.modifiers))
            })
            .collect()
    }

    /// The chord of one key press.
    #[must_use]
    pub fn of(key: Key) -> Self {
        Self(kb::Chord::single(combo(key)))
    }
}

impl fmt::Display for Chord {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// The key as the dispatcher compares it: Shift on a symbol dropped.
fn normalized(key: Key) -> Key {
    match key.code {
        KeyCode::Char(c) if !c.is_alphabetic() && key.mods.contains(Mods::SHIFT) => {
            let mods = [Mods::ALT, Mods::CTRL, Mods::SUPER]
                .into_iter()
                .filter(|m| key.mods.contains(*m))
                .fold(Mods::NONE, Mods::union);
            Key {
                code: key.code,
                mods,
            }
        }
        _ => key,
    }
}

fn combo(key: Key) -> kb::KeyCombo {
    kb::KeyCombo::from_event(&key_to_ftui(normalized(key)))
}

/// What one key (or the clock) did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Dispatch<A> {
    /// A binding fired.
    Action(A),
    /// The key began or extended a chord; the text is what has been pressed.
    Pending(String),
    /// A chord waited too long, or the next key did not extend it.
    Expired(String),
    /// Nothing is bound to the key: it belongs to the view with the focus.
    Unbound,
}

/// A binding as help and the footer list it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindingInfo<A> {
    /// The chord as text (`"Ctrl+p"`).
    pub chord: String,
    /// The context it is limited to, or `None` for a global binding.
    pub context: Option<String>,
    /// What the binding is for.
    pub label: Option<String>,
    /// The action it fires.
    pub action: A,
}

/// Key bindings and the dispatcher that applies them.
pub struct Keys<A: Clone> {
    dispatcher: kb::KeyDispatcher<A>,
}

impl<A: Clone> fmt::Debug for Keys<A> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Keys")
            .field("bindings", &self.dispatcher.map().len())
            .field("pending", &self.dispatcher.pending_prefix())
            .finish_non_exhaustive()
    }
}

impl<A: Clone> Default for Keys<A> {
    fn default() -> Self {
        Self::new()
    }
}

impl<A: Clone> Keys<A> {
    /// No bindings, no active context.
    #[must_use]
    pub fn new() -> Self {
        let esc = kb::SequenceConfig::default().disable_sequences();
        let config = kb::KeyMapConfig::default().with_esc(esc);
        Self {
            dispatcher: kb::KeyDispatcher::new(kb::KeyMap::with_config(config)),
        }
    }

    /// Binds `chord` to `action`, limited to `context` if given, and labels
    /// it for help.
    pub fn bind(&mut self, chord: &Chord, context: Option<&str>, action: A, label: &str) {
        let map = self.dispatcher.map_mut();
        let context = context.map(|name| map.context(name));
        let id = map.bind_in(chord.0.clone(), action, kb::Priority::Global, context);
        map.set_label(id, label);
    }

    /// Removes every binding of exactly `chord` in `context` (`None` is the
    /// global bindings). Returns how many were removed.
    pub fn unbind(&mut self, chord: &Chord, context: Option<&str>) -> usize {
        let map = self.dispatcher.map_mut();
        let context = context.map(|name| map.context(name));
        let doomed: Vec<kb::BindingId> = map
            .bindings()
            .iter()
            .filter(|b| b.chord == chord.0 && b.context == context)
            .map(|b| b.id)
            .collect();
        for id in &doomed {
            map.unbind(*id);
        }
        doomed.len()
    }

    /// Whether any binding or [`Keys::set_active`] has named `context`.
    #[must_use]
    pub fn knows_context(&self, name: &str) -> bool {
        let map = self.dispatcher.map();
        (0..)
            .map_while(|i| map.context_name(kb::ContextId(i)))
            .any(|known| known == name)
    }

    /// Sets which contexts are active: the view with the focus. Global
    /// bindings are always active.
    pub fn set_active(&mut self, contexts: &[&str]) {
        let map = self.dispatcher.map_mut();
        let ids: Vec<kb::ContextId> = contexts.iter().map(|name| map.context(name)).collect();
        self.dispatcher.set_active_contexts(&ids);
    }

    /// Feeds one key press.
    pub fn feed(&mut self, key: Key, now: Instant) -> Vec<Dispatch<A>> {
        let event = key_to_ftui(normalized(key));
        let out = self.dispatcher.feed(&event, now);
        out.into_iter().map(Self::convert).collect()
    }

    /// Lets a waiting chord expire. Call on every tick.
    pub fn tick(&mut self, now: Instant) -> Vec<Dispatch<A>> {
        let out = self.dispatcher.tick(now);
        out.into_iter().map(Self::convert).collect()
    }

    fn convert(dispatch: kb::Dispatch<A>) -> Dispatch<A> {
        match dispatch {
            kb::Dispatch::Action { action, .. } => Dispatch::Action(action),
            kb::Dispatch::Pending { prefix } => Dispatch::Pending(prefix.to_string()),
            kb::Dispatch::Expired { prefix } => Dispatch::Expired(prefix.to_string()),
            kb::Dispatch::Unbound(_) | kb::Dispatch::Esc(_) => Dispatch::Unbound,
        }
    }

    /// What a single key does in `context` (plus the global bindings), with
    /// no chord state. For an overlay that resolves its own keys.
    #[must_use]
    pub fn lookup(&self, context: &str, key: Key) -> Option<&A> {
        let map = self.dispatcher.map();
        let active: Vec<kb::ContextId> = (0..)
            .map_while(|i| map.context_name(kb::ContextId(i)).map(|n| (i, n)))
            .filter(|(_, n)| *n == context)
            .map(|(i, _)| kb::ContextId(i))
            .collect();
        map.lookup(&Chord::of(key).0, &active)
            .exact
            .map(|b| &b.action)
    }

    /// The chord waiting for its next key, as text.
    #[must_use]
    pub fn pending(&self) -> Option<String> {
        self.dispatcher.pending_prefix().map(|c| c.to_string())
    }

    /// Drops a waiting chord.
    pub fn reset(&mut self) {
        self.dispatcher.reset();
    }

    /// Every binding, in bind order, for help and the footer.
    #[must_use]
    pub fn bindings(&self) -> Vec<BindingInfo<A>> {
        let map = self.dispatcher.map();
        map.bindings()
            .iter()
            .map(|b| BindingInfo {
                chord: b.chord.to_string(),
                context: b
                    .context
                    .and_then(|id| map.context_name(id))
                    .map(str::to_owned),
                label: b.label.clone(),
                action: b.action.clone(),
            })
            .collect()
    }

    /// The number of bindings.
    #[must_use]
    pub fn len(&self) -> usize {
        self.dispatcher.map().len()
    }

    /// Whether nothing is bound.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.dispatcher.map().is_empty()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn chord(text: &str) -> Chord {
        Chord::parse(text).expect("chord")
    }

    #[test]
    fn a_context_binding_beats_a_global_one_and_only_while_active() {
        let mut keys = Keys::new();
        keys.bind(&chord("r"), None, "global", "g");
        keys.bind(&chord("r"), Some("flows"), "flows", "f");
        let now = Instant::now();
        assert_eq!(keys.feed(Key::char('r'), now), [Dispatch::Action("global")]);
        keys.set_active(&["flows"]);
        assert_eq!(keys.feed(Key::char('r'), now), [Dispatch::Action("flows")]);
    }

    #[test]
    fn a_shifted_symbol_matches_the_bare_symbol_and_upper_case_is_shift() {
        let mut keys = Keys::new();
        keys.bind(&chord("?"), None, "help", "h");
        keys.bind(&chord("Q"), None, "big", "b");
        let now = Instant::now();
        let shifted = Key::char('?').with(Mods::SHIFT);
        assert_eq!(keys.feed(shifted, now), [Dispatch::Action("help")]);
        assert_eq!(keys.feed(Key::char('Q'), now), [Dispatch::Action("big")]);
        assert_eq!(keys.feed(Key::char('q'), now), [Dispatch::Unbound]);
    }

    #[test]
    fn a_chord_waits_then_fires_or_expires() {
        let mut keys = Keys::new();
        keys.bind(&chord("g g"), None, "top", "t");
        let t0 = Instant::now();
        assert_eq!(
            keys.feed(Key::char('g'), t0),
            [Dispatch::Pending("g".to_owned())]
        );
        assert_eq!(keys.pending().as_deref(), Some("g"));
        assert_eq!(keys.feed(Key::char('g'), t0), [Dispatch::Action("top")]);
        keys.feed(Key::char('g'), t0);
        let later = t0 + Duration::from_secs(10);
        assert_eq!(keys.tick(later), [Dispatch::Expired("g".to_owned())]);
        assert_eq!(keys.pending(), None);
    }

    #[test]
    fn escape_is_not_held_back() {
        let mut keys: Keys<&str> = Keys::new();
        assert_eq!(
            keys.feed(Key::new(KeyCode::Esc), Instant::now()),
            [Dispatch::Unbound]
        );
        keys.bind(&chord("Esc"), Some("flows"), "clear", "c");
        keys.set_active(&["flows"]);
        assert_eq!(
            keys.feed(Key::new(KeyCode::Esc), Instant::now()),
            [Dispatch::Action("clear")]
        );
    }

    #[test]
    fn unbind_removes_only_that_chord_in_that_context_and_lookup_is_stateless() {
        let mut keys = Keys::new();
        keys.bind(&chord("x"), None, "a", "a");
        keys.bind(&chord("x"), Some("help"), "b", "b");
        assert_eq!(keys.lookup("help", Key::char('x')), Some(&"b"));
        assert_eq!(keys.lookup("other", Key::char('x')), Some(&"a"));
        assert_eq!(keys.unbind(&chord("x"), Some("help")), 1);
        assert_eq!(keys.lookup("help", Key::char('x')), Some(&"a"));
        assert_eq!(keys.len(), 1);
    }

    #[test]
    fn a_chord_gives_back_the_keys_that_type_it() {
        assert_eq!(chord("Ctrl+p").keys(), [Key::ctrl('p')]);
        assert_eq!(chord("g g").keys(), [Key::char('g'), Key::char('g')]);
        let mut keys = Keys::new();
        for text in ["Q", "?", "Alt+Enter", "F5", "Space"] {
            let c = chord(text);
            keys.bind(&c, None, text, text);
            let fed = c
                .keys()
                .into_iter()
                .map(|k| keys.feed(k, Instant::now()))
                .last();
            assert_eq!(fed, Some(vec![Dispatch::Action(text)]), "{text}");
        }
    }

    #[test]
    fn bad_chords_say_why() {
        assert!(Chord::parse("").is_err());
        assert!(Chord::parse("Hyper+x").is_err());
        assert!(Chord::parse("Ctrl+nokey").is_err());
    }
}
