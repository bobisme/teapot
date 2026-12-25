//! What `authz compare` knows of each session's own identity (bn-28z2).
//!
//! The classifier masks these values before it compares
//! (`teapot_core::authz::identity`): a page that differs between two users
//! only in each one's own name is `own-data`, and one user's name in the
//! other's answer is still flagged. This module derives the values from
//! what the project already holds; nothing is sent.
//!
//! # Sources, per session
//!
//! Each value is *declared* (the operator asserted it) or *derived* (the
//! target could have put it there). Only declared values prove `own-data`
//! (`teapot_core::authz::identity::Masker::mask_own`); derived values feed
//! the leak signal (`other-identity`) only (review cr-uxh733 of bn-28z2: a
//! target can set a session a token cookie naming a victim). Declared
//! values come first, so a full identity keeps them.
//!
//! 0. **Declared: the session's identity list** (`[sessions.<name>]
//!    identity`, `sessions set NAME --identity`).
//! 1. **Derived: tokens the session sends.** Every JWT in the session's extra headers
//!    (`Authorization: Bearer ...`, the scheme in any case) and cookie jar, decoded (never
//!    verified): the claims named as identities ([`is_identity_key`]:
//!    `email`, `username`, `sub`, `uid`, ...) in the payload and in its
//!    objects, three levels deep.
//! 2. **Derived: the login macro's inputs.** The literal values of the
//!    user-name fields (`teapot_core::session::login::role_of` says `user`:
//!    `username`, `email`, `login`, ...) of every step's form or JSON body.
//!    A reference (`{{secret:...}}`, a variable) is not read. A macro body
//!    can come from a captured browser request, and a target can put a
//!    hidden or script-made user-name field in its login form, so these are
//!    the target's word too (review cr-uxh733 of bn-28z2, th-15oyzi). The
//!    names of these fields are kept ([`Derived::macro_user_fields`]): for
//!    a session with nothing declared, `authz compare` names the field in
//!    its notice, never the value. A name is kept only when its value is
//!    one of the session's values, and at most [`MAX_NOTICE_FIELDS`] names
//!    are kept; the rest are only counted ([`MacroFields`], th-254jsq: a
//!    captured body can hold tens of thousands of fields).
//! 3. **Derived: its own "who am I" answers.** The newest [`MAX_OWN_FLOWS`] flows
//!    sent as the session (`session:<name>`; never this command's own, tag
//!    `authz-compare`, nor a scan's), whose path ends in a word like `me`,
//!    `whoami`, `userinfo` or `profile` ([`WHOAMI`]) and whose 2xx answer is
//!    a JSON object: its identity-named values, as for a token.
//!
//! What is read is bounded ([`MAX_BODY`] per answer, [`MAX_DEPTH`] levels,
//! `teapot_core::authz::identity::MAX_VALUES` values, [`MAX_NOTICE_FIELDS`]
//! field names). Nothing kept grows with the target's input: each value
//! goes into the capped `Identity` and each field name into the capped
//! [`MacroFields`]; the rest is a pass over what was read. A session with
//! none of these has no values, and its cells are judged as before.
//!
//! # Truncation
//!
//! Every bound that stops reading a possible source makes the session's
//! identity truncated (`Identity::truncated`, review cr-2htawl of
//! bn-28z2, bn-cp2b): what was not read may be the value that names the
//! user, so every cell with that session is flagged `identity_partial`
//! (beside its class and reason, never in their place: the scan's controls
//! and findings stand, review cr-2htawl round 20). The flag is set by:
//!
//! - a usable value past the value cap (from a token, a macro field or a
//!   "who am I" answer; the declared values come first and always fit);
//! - a token whose segment is past [`MAX_TOKEN`];
//! - a token the shared token reader refuses (a key twice, as
//!   `{"sub":"alice","sub":"admin"}`, or nesting too deep; the refusal of
//!   `token decode`, bn-1yzh): it gives no value, never one of the two, and
//!   the run says why ([`Live::refused`], `authz compare`'s
//!   `identity-token-refused` notice);
//! - an object past [`MAX_DEPTH`] (in a token, a "who am I" answer or a
//!   login macro's JSON body) that holds a value the walk would take and
//!   the identity lacks ([`unread_value`]). An unread object with no such
//!   value (no identity-named key, or only values already held) sets
//!   nothing: the bound dropped no possible value. Arrays are not read at
//!   any depth (a list of something, not who asks), so the depth bound
//!   never drops one;
//! - a "who am I" answer cut at [`MAX_BODY`], not captured whole, or that
//!   could not be read;
//! - a qualifying "who am I" answer past [`MAX_WHOAMI`] answers that gave
//!   values, when it holds a value the identity lacks (an answer that
//!   repeats known values, such as the same `/me` read on every page,
//!   adds nothing and does not count), and any qualifying answer left past
//!   [`MAX_WHOAMI_BYTES`] read;
//! - a full [`MAX_OWN_FLOWS`] window (the store's page says more flows
//!   match): older answers were not looked at. The window counts the
//!   session's 2xx JSON flows only, the ones that can be an answer.
//! - a token version the session registry's history dropped before
//!   [`Live`] read it (module doc, "A session that changes").
//!
//! A duplicate or an unusable value never sets it.
//!
//! # A session that changes
//!
//! A send can change a session: it learns a `Set-Cookie`, or logs in
//! again and gets new tokens (review cr-2htawl of bn-28z2). The session
//! registry keeps each session's token versions: a count of its own, and
//! a bounded history (`MAX_TOKEN_HISTORY`, 32
//! versions) to which every change of the session in memory that changes
//! its token-bearing header or cookie values appends those values, under
//! the same lock as the change. The count goes on across a removal and a
//! read back, so a version is never given twice. Each derived identity is
//! bound to the version its tokens were read at ([`Live`]). After each
//! send as a session, and before a flow's cells are judged, every version
//! past that one is read and what each names is added to what was known:
//! the union, so a token learned by one send and replaced by another
//! before the read is still read, and a leak of any of them is caught.
//! Removing a session (or a read back that finds its row deleted) purges
//! its token values, each `Secret` zeroed as it is dropped, and keeps only
//! its count: every version it had counts as dropped (round 21). The
//! cap and truncation rules hold for the union; a version the history
//! dropped before it was read makes the identity truncated. A session not
//! in memory has its identity truncated for the cells judged then. The declared
//! values never change, and the login macro and the stored "who am I"
//! answers do not change with a send (a job's own sends are never read
//! as "who am I" answers), so only the tokens are read again.
//!
//! # No value leaves
//!
//! The values stay in memory for the run: never printed, stored, logged
//! or put in a job row.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::{Map, Value};
use teapot_core::authz::{Added, Identity};
use teapot_core::codec_text::CodecError;
use teapot_core::codec_text::jwt::{self, Refusal};
use teapot_core::filter::Filter;
use teapot_core::flow::FlowId;
use teapot_core::macros::{Body, Macro};
use teapot_core::session::login::{Role, bearer_rest, role_of};
use teapot_core::session::{Secret, Session, SessionName, SessionRef};
use teapot_store::export::redact::Redactor;
use teapot_store::macros::MacroDir;
use teapot_store::project::ProjectDir;
use teapot_store::query::{BodyRead, FlowReader, ListOptions, Order, SortKey};
use teapot_store::record::MessageKind;

use super::TAG;

/// Each session's identity, by session name (`anon` has none).
pub type Identities = Arc<BTreeMap<String, Identity>>;

/// What [`derive`] finds.
#[derive(Debug, Default)]
pub struct Derived {
    /// Each session's identity values, as derived.
    pub identities: Identities,
    /// The same, kept in step with each session's token versions (module
    /// doc, "A session that changes").
    pub live: Arc<Live>,
    /// The names (never the values) of the literal user-name fields of
    /// each session's login macro (source 2), by session name.
    pub macro_user_fields: BTreeMap<String, MacroFields>,
}

/// The most field names kept per session for the notice.
pub const MAX_NOTICE_FIELDS: usize = 4;

/// The literal user-name fields of a login macro, for the notice: at most
/// [`MAX_NOTICE_FIELDS`] names, then a count.
///
/// A field counts only when its value is one of the session's values (it
/// was added, or was already there); a field whose name is not plain
/// ([`plain_field_name`]) counts but is never named. Past the cap a field
/// is counted in [`MacroFields::more`] without its name, so a name met
/// again in another step counts again.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MacroFields {
    /// The names, in the order met, without duplicates.
    pub names: Vec<String>,
    /// Fields past the names (or not plain).
    pub more: usize,
}

impl MacroFields {
    /// True when no field counted.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.names.is_empty() && self.more == 0
    }

    /// Counts the field `name`: kept while there is room, else counted.
    fn note(&mut self, name: &str) {
        if self.names.iter().any(|n| n == name) {
            return;
        }
        if self.names.len() < MAX_NOTICE_FIELDS && plain_field_name(name) {
            self.names.push(name.to_owned());
        } else {
            self.more = self.more.saturating_add(1);
        }
    }
}

/// The longest field name a notice names.
const MAX_FIELD_NAME: usize = 64;

/// Whether `name` is a plain field name a notice may print: ASCII letters,
/// digits, `_`, `-`, `.`, `[` and `]`, at most [`MAX_FIELD_NAME`] bytes. A
/// target names the fields of its own login form; nothing else is printed.
#[must_use]
pub fn plain_field_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_FIELD_NAME
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'[' | b']'))
}

/// A user-name field of the login macro: its value is derived; the field
/// counts ([`MacroFields::note`]) only when its value is one of the
/// session's values (an unusable value, or one past the full identity, does
/// not: that one makes the identity truncated).
fn user_field(name: &str, value: &str, into: &mut Identity, fields: &mut MacroFields) {
    match into.push(value) {
        Added::New => fields.note(name),
        Added::Skipped if into.holds(value) => fields.note(name),
        Added::Skipped | Added::Capped => {}
    }
}

/// The newest flows of a session read for its "who am I" answers.
pub const MAX_OWN_FLOWS: usize = 500;
/// The most "who am I" answers whose values are taken per session (an
/// answer that adds no value does not count).
pub const MAX_WHOAMI: usize = 8;
/// The most bytes of "who am I" answers read per session.
pub const MAX_WHOAMI_BYTES: usize = 1024 * 1024;
/// The most bytes of an answer read.
pub const MAX_BODY: usize = 64 * 1024;
/// How deep into a JSON object values are read.
pub const MAX_DEPTH: usize = 3;
/// The most bytes of a token segment decoded.
pub(crate) const MAX_TOKEN: usize = 16 * 1024;

/// Last path segments of a "who am I" answer, compared without case.
pub const WHOAMI: &[&str] = &[
    "me",
    "whoami",
    "userinfo",
    "user",
    "profile",
    "account",
    "session",
    "current",
    "self",
    "currentuser",
    "current_user",
    "current-user",
    "myself",
    "identity",
];

/// Whether a JSON key names who the user is (`email`, `user_name`,
/// `preferred_username`, `sub`, ...), compared without case, `_` or `-`.
#[must_use]
pub fn is_identity_key(key: &str) -> bool {
    let k: String = key
        .chars()
        .filter(|c| *c != '_' && *c != '-')
        .flat_map(char::to_lowercase)
        .collect();
    matches!(
        k.as_str(),
        "email"
            | "mail"
            | "umail"
            | "emailaddress"
            | "username"
            | "user"
            | "login"
            | "userid"
            | "uid"
            | "sub"
            | "upn"
            | "preferredusername"
            | "nickname"
            | "handle"
            | "name"
            | "displayname"
            | "fullname"
            | "id"
    )
}

/// What a walk takes from a key and its value, if anything.
type Pick = fn(&str, &Value) -> Option<String>;

/// A token's or a "who am I" answer's value: an identity-named
/// ([`is_identity_key`]) string or number.
fn identity_value(key: &str, value: &Value) -> Option<String> {
    if !is_identity_key(key) {
        return None;
    }
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// A login macro's JSON value: a literal (no `{{`) string of a user-name
/// field (`role_of` says `user`).
fn macro_value(key: &str, value: &Value) -> Option<String> {
    match value {
        Value::String(s) if role_of(key) == Role::User && !s.contains("{{") => Some(s.clone()),
        _ => None,
    }
}

/// The values `pick` takes from `map` and the objects in it, [`MAX_DEPTH`]
/// levels deep (objects only: an array is a list of something, not who
/// asks), each given to `take`; false (and the walk stops) when `take`
/// says stop. An object past the depth limit is not read: once every
/// value within the limit is taken, when one holds a value `pick` takes
/// and `into` still lacks ([`unread_value`]), `into` is truncated (review
/// cr-2htawl of bn-28z2).
fn walk(
    map: &Map<String, Value>,
    depth: usize,
    pick: Pick,
    into: &mut Identity,
    take: &mut dyn FnMut(&str, &str, &mut Identity) -> bool,
) -> bool {
    let mut unread = Vec::new();
    if !walk_within(map, depth, pick, into, take, &mut unread) {
        return false;
    }
    if unread.iter().any(|m| unread_value(m, pick, into)) {
        into.mark_truncated();
    }
    true
}

/// [`walk`] within the depth limit; the objects past it go to `unread`.
fn walk_within<'a>(
    map: &'a Map<String, Value>,
    depth: usize,
    pick: Pick,
    into: &mut Identity,
    take: &mut dyn FnMut(&str, &str, &mut Identity) -> bool,
    unread: &mut Vec<&'a Map<String, Value>>,
) -> bool {
    for (key, value) in map {
        if let Some(found) = pick(key, value) {
            if !take(key, &found, into) {
                return false;
            }
            continue;
        }
        let Value::Object(inner) = value else {
            continue;
        };
        if depth + 1 < MAX_DEPTH {
            if !walk_within(inner, depth + 1, pick, into, take, unread) {
                return false;
            }
        } else {
            unread.push(inner);
        }
    }
    true
}

/// Whether `map`, or an object in it at any depth, holds a value `pick`
/// takes that `into` lacks (`Identity::lacks`: usable and not held). The
/// JSON parser bounds the nesting (128 levels).
fn unread_value(map: &Map<String, Value>, pick: Pick, into: &Identity) -> bool {
    map.iter().any(|(key, value)| {
        pick(key, value).map_or_else(
            || matches!(value, Value::Object(inner) if unread_value(inner, pick, into)),
            |found| into.lacks(&found),
        )
    })
}

/// The identity-named values of a JSON object ([`walk`]). Stops at the
/// first value the full identity refuses ([`Added::Capped`]: the identity
/// is then truncated, review cr-2htawl of bn-28z2); false then.
fn from_object(map: &Map<String, Value>, depth: usize, into: &mut Identity) -> bool {
    walk(
        map,
        depth,
        identity_value,
        into,
        &mut |_, found, into| match into.push(found) {
            Added::Capped => false,
            Added::New | Added::Skipped => true,
        },
    )
}

/// The claims of a JWT in `value`: a bare token, or what follows the
/// scheme of a `Bearer <token>` value ([`bearer_rest`]: the scheme in any
/// case, as HTTP has it; review cr-2htawl of bn-28z2). Both take the same
/// limit, [`MAX_TOKEN`] per segment decoded: a longer token gives no
/// claims, whichever way it came.
///
/// False once the identity is full ([`from_object`]); a token past the
/// decode limit was dropped at a size bound and makes it truncated (a
/// claim it holds may be the one that names the user: review cr-2htawl of
/// bn-28z2).
///
/// bn-1yzh: the header and claims are read by the shared token reader
/// (`jwt::parse`, as `token decode` reads them). A token it refuses (a key
/// twice: a server reading the first `sub` names another user than one
/// reading the last; or nesting too deep) gives no value at all, never one
/// of the two. The identity is then truncated, and the refusal goes to
/// `refused` so the run can say why ([`Live::refused`]).
fn from_token(value: &str, into: &mut Identity, refused: &mut Option<Refusal>) -> bool {
    let token = token_of(value);
    if !jwt::looks_like(token) {
        return true;
    }
    match jwt::parse(token, MAX_TOKEN) {
        Ok(decoded) => from_object(&decoded.payload, 0, into),
        Err(CodecError::TooLarge { .. }) => {
            into.mark_truncated();
            true
        }
        Err(CodecError::Refused(refusal)) => {
            into.mark_truncated();
            Refusal::keep(refused, refusal);
            true
        }
        // Not a token after all: nothing in it.
        Err(_) => true,
    }
}

/// The token in a header or cookie value: past a `Bearer` scheme (any
/// case), else the value trimmed.
fn token_of(value: &str) -> &str {
    bearer_rest(value.as_bytes())
        .and_then(|t| std::str::from_utf8(t).ok())
        .unwrap_or_else(|| value.trim())
}

/// The values of `session` that carry a token (source 1: a JWT), every
/// extra header then every cookie: what the registry keeps per token
/// version (`crate::sessions::Sessions::tokens_since`, review cr-2htawl of
/// bn-28z2).
pub(crate) fn token_values(session: &Session) -> Vec<Secret> {
    session
        .headers()
        .iter()
        .map(teapot_core::session::ExtraHeader::value)
        .chain(session.jar.iter().map(|c| &c.value))
        .filter(|v| jwt::looks_like(token_of(v.expose_secret())))
        .cloned()
        .collect()
}

/// Source 1 over the values one token version held ([`token_values`]).
fn from_values(values: &[Secret], into: &mut Identity, refused: &mut Option<Refusal>) {
    for value in values {
        if !from_token(value.expose_secret(), into, refused) {
            return;
        }
    }
}

/// Source 1: the tokens the session sends, every header then every cookie,
/// until the identity is full (it is then truncated, and the rest would
/// add nothing).
fn from_session(session: &Session, into: &mut Identity, refused: &mut Option<Refusal>) {
    for header in session.headers() {
        if !from_token(header.value().expose_secret(), into, refused) {
            return;
        }
    }
    for cookie in &session.jar {
        if !from_token(cookie.value.expose_secret(), into, refused) {
            return;
        }
    }
}

/// `%XX` and `+` of a form value; `None` when it is not UTF-8.
fn form_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        match b {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = bytes
                    .get(i + 1..i + 3)
                    .and_then(|h| std::str::from_utf8(h).ok())
                    .and_then(|h| u8::from_str_radix(h, 16).ok());
                if let Some(v) = hex {
                    out.push(v);
                    i += 3;
                    continue;
                }
                out.push(b'%');
            }
            _ => out.push(b),
        }
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// The user-name fields of a JSON object ([`walk`], [`macro_value`]):
/// every one is read, a value past the cap only making the identity
/// truncated.
fn user_fields(map: &Map<String, Value>, into: &mut Identity, fields: &mut MacroFields) {
    let read_all = walk(map, 0, macro_value, into, &mut |key, found, into| {
        user_field(key, found, into, fields);
        true
    });
    debug_assert!(read_all, "the macro walk never stops");
}

/// Source 2: the literal user-name fields of the login macro's bodies:
/// their values into `into` (derived), their names into `fields`.
fn from_macro(mac: &Macro, into: &mut Identity, fields: &mut MacroFields) {
    for step in &mac.steps {
        let Some(Body::Text(template)) = &step.request.body else {
            continue;
        };
        let text = template.as_str().trim();
        if text.starts_with('{') {
            if let Ok(Value::Object(map)) = serde_json::from_str::<Value>(text) {
                user_fields(&map, into, fields);
            }
            continue;
        }
        for pair in text.split('&') {
            let Some((name, value)) = pair.split_once('=') else {
                continue;
            };
            let (Some(name), Some(value)) = (form_decode(name), form_decode(value)) else {
                continue;
            };
            if role_of(&name) == Role::User && !value.contains("{{") {
                user_field(&name, &value, into, fields);
            }
        }
    }
}

/// Whether `path` ends in a [`WHOAMI`] word.
fn is_whoami(path: &str) -> bool {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .is_some_and(|last| WHOAMI.iter().any(|w| w.eq_ignore_ascii_case(last)))
}

/// Whether `flow` can be a "who am I" answer: not a scan's, a 2xx JSON
/// answer to a path ending in a [`WHOAMI`] word.
fn is_whoami_answer(flow: &teapot_store::query::Summary) -> bool {
    flow.origin != "scan"
        && matches!(flow.status, Some(200..=299))
        && flow.path.as_deref().is_some_and(is_whoami)
        && flow
            .content_type
            .as_deref()
            .is_some_and(|t| t.contains("json"))
}

/// Source 3: the session's own "who am I" answers, newest first (module
/// doc, "Truncation": the window, [`MAX_WHOAMI`] and
/// [`MAX_WHOAMI_BYTES`]).
fn from_own_flows(reader: &FlowReader, name: &SessionName, into: &mut Identity) {
    // A session name is letters, digits, `_` and `-`: no glob character.
    // The window holds the flows that can be an answer only: 2xx, JSON.
    let Ok(filter) = Filter::parse(&format!(
        "session:{name} and not tag:{TAG} and status:2xx and type:json"
    )) else {
        into.mark_truncated();
        return;
    };
    let opts = ListOptions {
        sort: SortKey::Id,
        order: Order::NewestFirst,
        after: None,
        limit: MAX_OWN_FLOWS,
        scan: teapot_store::query::ScanLimits::default(),
        // teapot's own active traffic carries payloads: never a "who am I"
        // answer, and it must not fill the page (bn-3a33's skip).
        skip_origins: teapot_core::flow::Origin::ACTIVE,
    };
    let Ok(page) = reader.list(&filter, &opts) else {
        into.mark_truncated();
        return;
    };
    let answers = page
        .flows
        .iter()
        .filter(|f| is_whoami_answer(f))
        .map(|f| f.id);
    // A full page: older answers were not looked at (or the store's scan
    // limit stopped it).
    let more = page.next.is_some();
    from_answers(answers, more, &mut |id| stored_answer(reader, id), into);
}

/// A stored "who am I" answer, as source 3 reads it.
#[derive(Debug)]
enum Stored {
    /// No body: nothing in it.
    Nothing,
    /// The store could not give it.
    Unreadable,
    /// The decoded body, at most [`MAX_BODY`] bytes; `whole` when it is all
    /// of it, captured whole.
    Body { bytes: Vec<u8>, whole: bool },
}

fn stored_answer(reader: &FlowReader, id: FlowId) -> Stored {
    let read = reader.read_body(
        id,
        MessageKind::Response,
        BodyRead {
            decode: true,
            max_bytes: MAX_BODY,
        },
    );
    match read {
        Ok(Some(body)) => Stored::Body {
            whole: !body.cut && body.completeness == teapot_core::flow::Completeness::Complete,
            bytes: body.bytes,
        },
        // Of one that had not ended, or was lost, it is not known what it names.
        Ok(None) => match reader.get(id) {
            Ok(Some(flow)) if flow.response_gap().is_none() => Stored::Nothing,
            _ => Stored::Unreadable,
        },
        Err(_) => Stored::Unreadable,
    }
}

/// Source 3's rules over the qualifying answers, newest first, `more` when
/// the window was full (module doc, "Truncation"; review cr-2htawl of
/// bn-28z2): every bound that leaves an answer unread, or a part of one,
/// makes `into` truncated.
fn from_answers(
    answers: impl Iterator<Item = FlowId>,
    more: bool,
    read: &mut dyn FnMut(FlowId) -> Stored,
    into: &mut Identity,
) {
    if more {
        into.mark_truncated();
    }
    let mut taken = 0;
    let mut bytes = 0;
    for id in answers {
        if bytes >= MAX_WHOAMI_BYTES {
            into.mark_truncated();
            return;
        }
        let map = match read(id) {
            Stored::Nothing => continue,
            Stored::Unreadable => {
                into.mark_truncated();
                continue;
            }
            Stored::Body { bytes: body, whole } => {
                bytes += body.len();
                if !whole {
                    into.mark_truncated();
                    continue;
                }
                match serde_json::from_slice::<Value>(&body) {
                    Ok(Value::Object(map)) => map,
                    _ => continue,
                }
            }
        };
        if taken < MAX_WHOAMI {
            let before = into.len();
            if !from_object(&map, 0, into) {
                // Full: the identity is truncated, and no later answer fits.
                return;
            }
            if into.len() > before {
                taken += 1;
            }
        } else if unread_value(&map, identity_value, into) {
            // An answer past the limit names a value not known.
            into.mark_truncated();
            return;
        }
    }
}

/// The identities of `sessions` (module doc). `reader` is the project's
/// flows (source 3; `None` skips it).
#[must_use]
pub fn derive(
    registry: &crate::sessions::Sessions,
    project: &ProjectDir,
    reader: Option<&FlowReader>,
    sessions: &[SessionRef],
) -> Derived {
    let mut out = BTreeMap::new();
    let mut macro_user_fields = BTreeMap::new();
    let macros = MacroDir::of(project);
    // Source 0: a config that does not load declares nothing.
    let declared = teapot_store::config::Config::load(&project.config_path())
        .and_then(|c| c.section::<teapot_store::config::sessions::Sessions>())
        .unwrap_or_default();
    let rules = Redactor::standard();
    let mut versions = BTreeMap::new();
    let mut refusals = BTreeMap::new();
    for session in sessions {
        let SessionRef::Named(name) = session else {
            continue;
        };
        if out.contains_key(name.as_str()) {
            continue;
        }
        let mut id = Identity::default();
        if let Some(table) = declared.get(name) {
            for value in &table.identity {
                // Past the cap the identity is truncated; nothing more fits.
                if id.declare(value) == Added::Capped {
                    break;
                }
            }
        }
        let mut derived = Identity::default();
        let mut refused = None;
        // The tokens, bound to the token version they were read at.
        let login = registry.with_token_version(name, |s| {
            from_session(s, &mut derived, &mut refused);
            s.login.clone()
        });
        let Some((login, version)) = login else {
            continue;
        };
        versions.insert(name.as_str().to_owned(), version);
        if let Some(refusal) = refused {
            refusals.insert(name.as_str().to_owned(), refusal);
        }
        if let Some(login) = login
            && let Ok(loaded) = macros.load(login.as_str(), &rules)
        {
            let mut fields = MacroFields::default();
            from_macro(&loaded.mac, &mut derived, &mut fields);
            if !fields.is_empty() {
                macro_user_fields.insert(name.as_str().to_owned(), fields);
            }
        }
        // Declared values came first and always survive; a derived value
        // past the cap leaves `id` truncated, and then no "who am I"
        // answer fits either.
        let full = id.extend_derived(&derived) == Added::Capped;
        if let Some(reader) = reader
            && !full
        {
            from_own_flows(reader, name, &mut id);
        }
        out.insert(name.as_str().to_owned(), id);
    }
    let live = Live::new(
        out.iter()
            .filter_map(|(name, id)| Some((name.clone(), (id.clone(), *versions.get(name)?))))
            .collect(),
    );
    {
        let mut kept = live.lock();
        for (name, refusal) in refusals {
            if let Some(entry) = kept.get_mut(&name) {
                entry.refused = Some(refusal);
            }
        }
    }
    Derived {
        identities: Arc::new(out),
        live: Arc::new(live),
        macro_user_fields,
    }
}

/// The identity a token with `claims` gives (for the scan's tests, review
/// cr-2htawl of bn-28z2).
#[cfg(test)]
pub(crate) fn derived_from_token_for_test(claims: &Value) -> Identity {
    use base64::Engine as _;
    let part = |v: &Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v.to_string());
    let token = format!(
        "{}.{}.c2ln",
        part(&serde_json::json!({"alg": "HS256", "typ": "JWT"})),
        part(claims)
    );
    let mut id = Identity::default();
    let room = from_token(&token, &mut id, &mut None);
    assert!(room || id.truncated(), "a refused value truncates");
    id
}

/// The identity "who am I" answers give, newest first: `Some((body,
/// whole))` a stored answer, `None` one the store cannot give; `more` when
/// the window was full (for the scan's tests, review cr-2htawl of bn-28z2).
#[cfg(test)]
pub(crate) fn whoami_for_test(answers: &[Option<(&[u8], bool)>], more: bool) -> Identity {
    let mut id = Identity::default();
    let ids = (1..=answers.len() as u64).map(FlowId);
    from_answers(
        ids,
        more,
        &mut |at: FlowId| {
            let n = usize::try_from(at.0 - 1).expect("an index");
            match answers.get(n) {
                Some(Some((body, whole))) => Stored::Body {
                    bytes: body.to_vec(),
                    whole: *whole,
                },
                Some(None) => Stored::Unreadable,
                None => Stored::Nothing,
            }
        },
        &mut id,
    );
    id
}

/// Each session's identity, kept in step with the session (module doc, "A
/// session that changes"; review cr-2htawl of bn-28z2). One per run, shared
/// by its tasks.
#[derive(Debug, Default)]
pub struct Live {
    kept: Mutex<BTreeMap<String, Kept>>,
}

/// One session's identity and the token version it has read through.
#[derive(Debug, Clone)]
struct Kept {
    identity: Identity,
    version: u64,
    /// The session was not in memory at its last refresh.
    unread: bool,
    /// bn-1yzh: a token of the session the shared token reader refused, at
    /// any version read: it gave no value, and the identity is truncated.
    refused: Option<Refusal>,
}

impl Live {
    /// The identities as derived, each with the token version its tokens
    /// were read at.
    #[must_use]
    pub fn new(identities: BTreeMap<String, (Identity, u64)>) -> Self {
        Self {
            kept: Mutex::new(
                identities
                    .into_iter()
                    .map(|(name, (identity, version))| {
                        (
                            name,
                            Kept {
                                identity,
                                version,
                                unread: false,
                                refused: None,
                            },
                        )
                    })
                    .collect(),
            ),
        }
    }

    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, Kept>> {
        self.kept.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Reads every token version of `name`'s session past the one last
    /// read (`crate::sessions::Sessions::tokens_since`), and adds what each
    /// names to what was known (the union; `Identity::extend_derived`
    /// applies the cap and keeps the truncation), so a token a later one
    /// replaced before this read is still read. A version the history
    /// dropped before it was read makes the identity truncated. A session
    /// with no kept identity (`anon`, or one not derived) is left alone;
    /// one not in memory is noted, and [`Self::current`] truncates its
    /// identity.
    pub fn refresh(&self, sessions: &crate::sessions::Sessions, name: &str) {
        let Some(since) = self.lock().get(name).map(|k| k.version) else {
            return;
        };
        let Ok(session) = SessionName::new(name) else {
            return;
        };
        let read = sessions.tokens_since(&session, since);
        let mut fresh = Identity::default();
        let mut refused = None;
        for values in &read.tokens {
            from_values(values, &mut fresh, &mut refused);
        }
        if read.lost {
            fresh.mark_truncated();
        }
        if let Some(entry) = self.lock().get_mut(name) {
            match entry.identity.extend_derived(&fresh) {
                // Past the cap: the union is truncated already.
                Added::Capped | Added::New | Added::Skipped => {}
            }
            if let Some(refusal) = refused {
                Refusal::keep(&mut entry.refused, refusal);
            }
            entry.version = entry.version.max(read.version);
            entry.unread = !read.present;
        }
    }

    /// Every identity after [`Self::refresh`] of `names`: one whose
    /// session could not be read again is truncated here, so the cells
    /// judged with it are flagged `identity_partial`.
    #[must_use]
    pub fn current<'a>(
        &self,
        sessions: &crate::sessions::Sessions,
        names: impl IntoIterator<Item = &'a str>,
    ) -> Identities {
        for name in names {
            self.refresh(sessions, name);
        }
        Arc::new(
            self.lock()
                .iter()
                .map(|(name, kept)| {
                    let mut identity = kept.identity.clone();
                    if kept.unread {
                        identity.mark_truncated();
                    }
                    (name.clone(), identity)
                })
                .collect(),
        )
    }

    /// bn-1yzh: each session with a token the shared token reader refused
    /// (a key twice, nesting too deep), by session name, with the refusal:
    /// such a token gave no value, and the session's identity is truncated.
    /// No byte of the token.
    #[must_use]
    pub fn refused(&self) -> BTreeMap<String, Refusal> {
        self.lock()
            .iter()
            .filter_map(|(name, kept)| Some((name.clone(), kept.refused?)))
            .collect()
    }

    /// The identities as known now, nothing read again.
    #[must_use]
    pub fn snapshot(&self) -> Identities {
        Arc::new(
            self.lock()
                .iter()
                .map(|(name, kept)| (name.clone(), kept.identity.clone()))
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_json::json;

    use super::*;

    fn token(claims: &Value) -> String {
        let part = |v: &Value| URL_SAFE_NO_PAD.encode(v.to_string());
        format!(
            "{}.{}.{}",
            part(&json!({"alg": "HS256", "typ": "JWT"})),
            part(claims),
            URL_SAFE_NO_PAD.encode(b"sig")
        )
    }

    #[test]
    fn a_bearer_tokens_identity_claims_are_read_and_nothing_else() {
        let mut id = Identity::default();
        let claims = json!({
            "status": "success",
            "data": {"id": 2, "email": "jim@juice-sh.op", "password": "0192023a7bbd73250516f069df18b500", "role": "customer"},
            "iat": 1_700_000_000
        });
        from_token(&format!("Bearer {}", token(&claims)), &mut id, &mut None);
        assert_eq!(id, Identity::new(["jim@juice-sh.op"]), "{id:?}");
        // Not a token: nothing.
        from_token("sess-0001", &mut id, &mut None);
        assert_eq!(id.len(), 1);
        // An unverified token is the target's word: derived, never declared.
        assert_eq!(id.declared(), 0);
    }

    /// Review cr-2htawl of bn-28z2: the `Bearer` scheme is read in any
    /// case and with any spaces after it, as `bearer_value` reads it; a
    /// bare token still counts, and a `Basic` value or a placeholder token
    /// gives nothing.
    #[test]
    fn a_bearer_scheme_in_any_case_gives_the_tokens_claims() {
        let jwt = token(&json!({"email": "jim@juice-sh.op"}));
        for value in [
            format!("Bearer {jwt}"),
            format!("bearer {jwt}"),
            format!("BEARER {jwt}"),
            format!("BeArEr {jwt}"),
            format!("  Bearer    {jwt}  "),
            format!("BEARER   {jwt}"),
            jwt.clone(),
        ] {
            let mut id = Identity::default();
            from_token(&value, &mut id, &mut None);
            assert_eq!(id, Identity::new(["jim@juice-sh.op"]), "{}", value.len());
        }
        let basic = URL_SAFE_NO_PAD.encode("jim@juice-sh.op:secret");
        for value in [
            format!("Basic {basic}"),
            format!("Basic {jwt}"),
            "Bearer undefined".to_owned(),
            "Bearer".to_owned(),
        ] {
            let mut id = Identity::default();
            from_token(&value, &mut id, &mut None);
            assert!(id.is_empty(), "{}", value.len());
        }
    }

    /// Review cr-2htawl: a Bearer token takes the same size limit as a bare
    /// one. A ~12 KiB `BEARER` token (over `bearer_value`'s 8 KiB) gives
    /// its claims; one past [`MAX_TOKEN`] gives what the same bare token
    /// gives: nothing.
    #[test]
    fn a_bearer_token_takes_the_bare_tokens_size_limit() {
        let sized =
            |pad: usize| token(&json!({"email": "jim@juice-sh.op", "pad": "x".repeat(pad)}));
        let derive = |value: &str| {
            let mut id = Identity::default();
            from_token(value, &mut id, &mut None);
            id
        };
        let mid = sized(9 * 1024);
        assert!((11 * 1024..13 * 1024).contains(&mid.len()), "{}", mid.len());
        assert!(mid.len() > teapot_core::session::login::MAX_BEARER_TOKEN);
        for value in [format!("BEARER {mid}"), format!("Bearer {mid}"), mid] {
            assert_eq!(
                derive(&value),
                Identity::new(["jim@juice-sh.op"]),
                "{}",
                value.len()
            );
        }
        let over = sized(MAX_TOKEN + 1024);
        let bare = derive(&over);
        // Dropped at the decode limit: no value, and the identity says one
        // may be missing (review cr-2htawl).
        assert!(bare.is_empty() && bare.truncated(), "{bare:?}");
        for value in [format!("BEARER {over}"), format!("bearer   {over}")] {
            assert_eq!(derive(&value), bare, "{}", value.len());
        }
    }

    /// Review cr-2htawl of bn-28z2: one token with 20 distinct
    /// identity-named claims, the real e-mail last, fills the identity at
    /// its cap and leaves it truncated: never a silent clean.
    #[test]
    fn a_token_with_more_claims_than_the_cap_truncates_the_identity() {
        let decoys = |prefix: &str| {
            json!({
                "email": format!("{prefix}-1@decoy.test"),
                "username": format!("{prefix}-user"),
                "login": format!("{prefix}-login"),
                "upn": format!("{prefix}-upn"),
                "nickname": format!("{prefix}-nick"),
            })
        };
        let claims = json!({
            "a": decoys("a"),
            "b": decoys("b"),
            "c": decoys("c"),
            "d": decoys("d"),
            "zz": {"email": "real.user@shop.test"},
        });
        let mut id = Identity::default();
        assert!(!from_token(
            &format!("BEARER {}", token(&claims)),
            &mut id,
            &mut None
        ));
        assert_eq!(id.len(), teapot_core::authz::identity::MAX_VALUES);
        assert!(id.truncated(), "{id:?}");
        assert!(!id.holds("real.user@shop.test"));
    }

    /// Review cr-2htawl: several cookies together fill the cap; the
    /// session's identity is truncated.
    #[test]
    fn several_token_cookies_together_fill_the_cap() {
        let mut session = Session::new(
            SessionName::new("crowd").expect("name"),
            time::macros::datetime!(2026-01-01 0:00 UTC),
        );
        let request = teapot_core::cookie::CookieRequest::new("https", b"app.example", b"/")
            .expect("request");
        for n in 0..5 {
            let claims = json!({
                "email": format!("c{n}@decoy.test"),
                "username": format!("c{n}-user"),
                "login": format!("c{n}-login"),
                "upn": format!("c{n}-upn"),
            });
            session
                .jar
                .set_cookie(
                    format!("t{n}={}", token(&claims)).as_bytes(),
                    &request,
                    time::macros::datetime!(2026-01-01 0:00 UTC),
                )
                .expect("cookie");
        }
        let mut id = Identity::default();
        from_session(&session, &mut id, &mut None);
        assert_eq!(id.len(), teapot_core::authz::identity::MAX_VALUES);
        assert!(id.truncated(), "{id:?}");
        // Four cookies fit: not truncated.
        let mut fits = Identity::default();
        for cookie in session.jar.iter().take(4) {
            assert!(from_token(
                cookie.value.expose_secret(),
                &mut fits,
                &mut None
            ));
        }
        assert!(!fits.truncated() && fits.len() == 16, "{fits:?}");
    }

    /// Review cr-2htawl: token and macro values that fill the identity
    /// crowd out the "who am I" values; the identity is truncated, and the
    /// declared values survive.
    #[test]
    fn token_and_macro_values_crowding_out_who_am_i_truncate() {
        let mut derived = Identity::default();
        let claims = json!({
            "a": {"email": "a@decoy.test", "username": "a-user", "login": "a-login", "upn": "a-upn"},
            "b": {"email": "b@decoy.test", "username": "b-user", "login": "b-login", "upn": "b-upn"},
        });
        assert!(from_token(&token(&claims), &mut derived, &mut None));
        let mut fields = MacroFields::default();
        from_macro(
            &text(
                "user1=m1-user&user2=m2-user&user3=m3-user&user4=m4-user&user5=m5-user&user6=m6-user&user7=m7-user",
            ),
            &mut derived,
            &mut fields,
        );
        assert_eq!(derived.len(), 15);
        assert!(!derived.truncated());
        let mut id = Identity::of(["me@shop.test", "me-user"], Vec::<&str>::new());
        assert_eq!(id.extend_derived(&derived), Added::Capped);
        assert!(id.truncated());
        assert!(id.holds("me@shop.test") && id.holds("me-user") && id.declared() == 2);
        // The "who am I" answer finds no room: its value is missing.
        let whoami = json!({"email": "real.user@shop.test"});
        let Value::Object(map) = whoami else {
            unreachable!("an object")
        };
        assert!(!from_object(&map, 0, &mut id));
        assert!(!id.holds("real.user@shop.test"));
    }

    /// Review cr-2htawl of bn-28z2 (decision 1): a value at the depth
    /// limit is read; one level deeper is not, and makes the identity
    /// truncated. An unread object with nothing to take (no identity-named
    /// key, an unusable value, a value already held) sets nothing: the
    /// bound dropped no possible value. Arrays are not read at any depth.
    #[test]
    fn a_value_one_level_past_the_depth_limit_truncates_the_identity() {
        let read = |claims: &Value| {
            let mut id = Identity::default();
            assert!(from_token(&token(claims), &mut id, &mut None));
            id
        };
        let at = read(&json!({"a": {"b": {"email": "deep@shop.test"}}}));
        assert!(at.holds("deep@shop.test") && !at.truncated(), "{at:?}");
        let past = read(&json!({"a": {"b": {"c": {"email": "deeper@shop.test"}}}}));
        assert!(
            !past.holds("deeper@shop.test") && past.truncated(),
            "{past:?}"
        );
        for quiet in [
            json!({"a": {"b": {"c": {"color": "red-and-blue", "d": {"size": "large"}}}}}),
            json!({"a": {"b": {"c": {"email": "x"}}}}),
            json!({"email": "deep@shop.test", "a": {"b": {"c": {"email": "DEEP@shop.test"}}}}),
            json!({"a": {"b": {"c": [{"email": "listed@shop.test"}]}}}),
            json!({"list": [{"email": "listed@shop.test"}]}),
        ] {
            let id = read(&quiet);
            assert!(!id.truncated(), "{quiet} {id:?}");
        }
        // The same for a login macro's JSON body.
        let mut fields = MacroFields::default();
        let mut id = Identity::default();
        from_macro(
            &text(r#"{"a": {"b": {"username": "m-at-limit"}}}"#),
            &mut id,
            &mut fields,
        );
        assert!(id.holds("m-at-limit") && !id.truncated(), "{id:?}");
        let mut id = Identity::default();
        from_macro(
            &text(r#"{"a": {"b": {"c": {"username": "m-past-limit"}}}}"#),
            &mut id,
            &mut fields,
        );
        assert!(!id.holds("m-past-limit") && id.truncated(), "{id:?}");
        let mut id = Identity::default();
        from_macro(
            &text(r#"{"a": {"b": {"c": {"username": "{{secret:alice.user}}"}}}}"#),
            &mut id,
            &mut fields,
        );
        assert!(!id.truncated(), "a reference is not a value: {id:?}");
    }

    /// Source 3 over `bodies` (newest first), the window full or not.
    fn whoami(start: Identity, bodies: &[Value], more: bool) -> Identity {
        let mut id = start;
        let stored: Vec<Vec<u8>> = bodies.iter().map(|b| b.to_string().into_bytes()).collect();
        let ids = (1..=stored.len() as u64).map(FlowId);
        from_answers(
            ids,
            more,
            &mut |at: FlowId| {
                let n = usize::try_from(at.0 - 1).expect("an index");
                stored.get(n).map_or(Stored::Nothing, |b| Stored::Body {
                    bytes: b.clone(),
                    whole: true,
                })
            },
            &mut id,
        );
        id
    }

    /// Review cr-2htawl (decision 1): eight "who am I" answers that give
    /// values are read; a ninth that names a value not known makes the
    /// identity truncated. Answers that repeat known values (the same
    /// `/me` read on every page) do not count; declared values stay.
    #[test]
    fn a_ninth_who_am_i_answer_with_a_new_value_truncates_and_repeats_do_not() {
        let answer = |n: usize| json!({"email": format!("user-{n}@shop.test")});
        let eight: Vec<Value> = (0..MAX_WHOAMI).map(answer).collect();
        let id = whoami(Identity::default(), &eight, false);
        assert_eq!(id.len(), MAX_WHOAMI);
        assert!(!id.truncated(), "{id:?}");
        let nine: Vec<Value> = (0..=MAX_WHOAMI).map(answer).collect();
        let id = whoami(Identity::default(), &nine, false);
        assert_eq!(id.len(), MAX_WHOAMI);
        assert!(id.truncated() && !id.holds("user-8@shop.test"), "{id:?}");
        // A ninth that repeats a known value, and twenty identical answers.
        let mut repeat = eight;
        repeat.push(answer(0));
        assert!(!whoami(Identity::default(), &repeat, false).truncated());
        let same = vec![answer(0); 20];
        let id = whoami(Identity::default(), &same, false);
        assert!(id.len() == 1 && !id.truncated(), "{id:?}");
        // Declared values are kept whatever the answers do.
        let declared = Identity::of(["me@shop.test"], Vec::<&str>::new());
        let id = whoami(declared, &nine, false);
        assert!(id.holds("me@shop.test") && id.declared() == 1 && id.truncated());
    }

    /// Review cr-2htawl (decision 1): a full window (the store's page says
    /// more of the session's 2xx JSON flows match, so older answers were
    /// not looked at) makes the identity truncated, even with no answer in
    /// it; so do an answer the store cannot give, one cut or not captured
    /// whole, and answers past [`MAX_WHOAMI_BYTES`].
    #[test]
    fn a_full_window_or_an_unread_answer_truncates_the_identity() {
        let one = [json!({"email": "user-0@shop.test"})];
        assert!(!whoami(Identity::default(), &one, false).truncated());
        assert!(whoami(Identity::default(), &one, true).truncated());
        assert!(whoami(Identity::default(), &[], true).truncated());
        for stored in [
            Stored::Unreadable,
            Stored::Body {
                bytes: br#"{"email":"cut@shop.test"}"#.to_vec(),
                whole: false,
            },
        ] {
            let mut id = Identity::default();
            let mut pending = Some(stored);
            from_answers(
                std::iter::once(FlowId(1)),
                false,
                &mut |_| pending.take().unwrap_or(Stored::Nothing),
                &mut id,
            );
            assert!(id.truncated() && id.is_empty(), "{id:?}");
        }
        // Answers of 64 KiB that repeat one value: past 1 MiB read, the
        // next is not read.
        let big = json!({"email": "user-0@shop.test", "pad": "x".repeat(MAX_BODY - 64)});
        let fit = MAX_WHOAMI_BYTES / big.to_string().len();
        let id = whoami(Identity::default(), &vec![big.clone(); fit], false);
        assert!(!id.truncated(), "{id:?}");
        let id = whoami(Identity::default(), &vec![big; fit + 2], false);
        assert!(id.truncated(), "{id:?}");
    }

    /// alice's session in a registry, with no token yet, and how sends
    /// learn into it (decision 2 of review cr-2htawl, round 20).
    struct Alice {
        sessions: crate::sessions::Sessions,
        name: SessionName,
    }

    impl Alice {
        const AT: time::OffsetDateTime = time::macros::datetime!(2026-01-01 0:00 UTC);

        fn new() -> Self {
            let sessions = crate::sessions::Sessions::new(crate::clock::SystemClock::shared());
            let name = SessionName::new("alice").expect("name");
            sessions.insert(Session::new(name.clone(), Self::AT));
            Self { sessions, name }
        }

        /// The identity as `derive` reads it now (one declared value), and
        /// a `Live` over it.
        fn live(&self) -> Live {
            let mut first = Identity::of(["alice@shop.test"], Vec::<&str>::new());
            let ((), version) = self
                .sessions
                .with_token_version(&self.name, |s| from_session(s, &mut first, &mut None))
                .expect("alice");
            Live::new(BTreeMap::from([("alice".to_owned(), (first, version))]))
        }

        /// A send whose answer sets the cookie `line`, learned as the proxy
        /// and the replay paths learn it.
        fn learn(&self, line: &str) {
            use teapot_core::codec::event::Event;
            use teapot_core::codec::limits::Limits;
            use teapot_core::codec::reader::{MessageReader, Step};
            let text =
                format!("HTTP/1.1 200 OK\r\nSet-Cookie: {line}\r\nContent-Length: 0\r\n\r\n");
            let mut reader = MessageReader::responses(b"GET", Limits::default());
            let response = match reader.feed(text.as_bytes()) {
                Step::Event {
                    event: Event::Head(head),
                    ..
                } => head.into_response(teapot_core::flow::Timing::starting(Self::AT)),
                other => panic!("{other:?}"),
            };
            let destination = teapot_core::flow::Destination {
                scheme: teapot_core::flow::Scheme::Https,
                host: "app.example".to_owned(),
                port: 443,
            };
            self.sessions
                .learn(&self.name, b"/passes", &response, &destination);
        }

        fn request() -> teapot_core::cookie::CookieRequest {
            teapot_core::cookie::CookieRequest::new("https", b"app.example", b"/").expect("request")
        }

        fn version(&self) -> u64 {
            self.sessions.tokens_since(&self.name, 0).version
        }
    }

    fn pass(sub: &str) -> String {
        format!("t={}; Path=/", token(&json!({ "sub": sub })))
    }

    /// A token whose header and claims are the JSON text given, as written
    /// (a key twice stays twice).
    fn raw_token(header: &str, claims: &str) -> String {
        format!(
            "{}.{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(claims),
            URL_SAFE_NO_PAD.encode(b"sig")
        )
    }

    /// bn-1yzh: a token with a key twice (a claim, or a header key) gives
    /// no identity value, never the first or the last of the two, and
    /// leaves the identity truncated with the refusal kept, read at the
    /// start or after a send. Before, the last `sub` was taken.
    #[test]
    fn a_token_with_a_duplicate_key_gives_no_identity_and_says_why() {
        let dup_claim = raw_token(
            r#"{"alg":"HS256"}"#,
            r#"{"sub":"alice","email":"alice@shop.test","sub":"admin"}"#,
        );
        let dup_header = raw_token(
            r#"{"alg":"HS256","alg":"none"}"#,
            r#"{"sub":"alice","email":"alice@shop.test"}"#,
        );
        for (what, text, part) in [
            ("claim", &dup_claim, teapot_core::token::Part::Payload),
            ("header", &dup_header, teapot_core::token::Part::Header),
        ] {
            let mut id = Identity::default();
            let mut refused = None;
            assert!(from_token(&format!("Bearer {text}"), &mut id, &mut refused));
            assert!(id.is_empty(), "{what}: {id:?}");
            assert!(id.truncated(), "{what}: {id:?}");
            let refusal = refused.expect("refused");
            assert_eq!(refusal.part, part, "{what}");
            assert_eq!(refusal.kind(), "duplicate-key");
            // `token decode`'s words.
            assert_eq!(
                refusal.to_string(),
                teapot_core::token::decode(text)
                    .expect_err("refused")
                    .to_string()
            );
        }
        // Read after a send: the same, and `refused` says so for the run.
        let alice = Alice::new();
        let live = alice.live();
        assert!(live.refused().is_empty());
        alice.learn(&format!("t={dup_claim}; Path=/"));
        let now = live.current(&alice.sessions, ["alice"]);
        let id = &now["alice"];
        // Only the declared value (`Alice::live`); nothing of the token.
        assert!(!id.holds("alice") && !id.holds("admin"), "{id:?}");
        assert_eq!(id.len(), 1, "{id:?}");
        assert!(id.truncated(), "{id:?}");
        let refused = live.refused();
        assert_eq!(refused.len(), 1);
        assert_eq!(refused["alice"].kind(), "duplicate-key");
    }

    /// Review cr-2htawl of bn-28z2 (round 20, decision 2): one endpoint's
    /// send learns token T1, another's replaces it with T2 in the jar, and
    /// only then is the identity read again, in either order: both are in
    /// the identity, and an answer that shows T1 is `other-identity`.
    #[test]
    fn a_token_a_later_send_replaced_before_the_read_is_still_read() {
        let refresh_between = [false, true];
        for between in refresh_between {
            let alice = Alice::new();
            let live = alice.live();
            alice.learn(&pass("subject-1"));
            if between {
                live.refresh(&alice.sessions, "alice");
            }
            alice.learn(&pass("subject-2"));
            live.refresh(&alice.sessions, "alice");
            let now = live.current(&alice.sessions, ["alice"]);
            let id = &now["alice"];
            assert!(
                id.holds("subject-1") && id.holds("subject-2"),
                "{between}: {id:?}"
            );
            assert!(!id.truncated() && id.declared() == 1, "{between}: {id:?}");
            let mut ids = (*now).clone();
            ids.insert(
                "bob".to_owned(),
                Identity::of(["bobby@shop.test"], Vec::<&str>::new()),
            );
            let ids: Identities = Arc::new(ids);
            let shown: &[u8] = br#"{"board":"passes","pass":"subject-1"}"#;
            let json = "application/json";
            let refs = [(200, json, shown), (200, json, shown), (200, json, shown)];
            let cell = crate::authz::judged_for_test(&refs, (200, json, shown), &ids);
            assert_eq!(
                cell.reason.as_deref(),
                Some(teapot_api::commands::authz_compare::reasons::OTHER_IDENTITY),
                "{between}"
            );
        }
    }

    /// Review cr-2htawl of bn-28z2 (round 20, decision 2): a token deleted
    /// between two versions and a relogin that writes the session whole
    /// keep every version, and the count of the session goes on.
    #[test]
    fn a_deletion_and_a_relogin_keep_every_token_version() {
        let alice = Alice::new();
        let live = alice.live();
        alice.learn(&pass("subject-1"));
        alice.learn("t=; Path=/; Max-Age=0");
        alice.learn(&pass("subject-2"));
        let before = alice.version();
        alice
            .sessions
            .update(&alice.name, |s| {
                s.jar
                    .set_cookie(pass("subject-3").as_bytes(), &Alice::request(), Alice::AT)
                    .expect("cookie");
            })
            .expect("alice");
        assert!(alice.version() > before);
        let now = live.current(&alice.sessions, ["alice"]);
        let id = &now["alice"];
        for sub in ["subject-1", "subject-2", "subject-3"] {
            assert!(id.holds(sub), "{sub}: {id:?}");
        }
        assert!(!id.truncated() && id.declared() == 1, "{id:?}");
    }

    /// A store whose row of every session is gone (`sessions remove` ran).
    struct Deleted;

    impl crate::sessions::Persist for Deleted {
        fn save(&self, _: &Session, _: bool) -> Result<bool, String> {
            Ok(false)
        }
        fn learned(
            &self,
            _: &SessionName,
            _: &[crate::sessions::JarChange],
            _: Option<time::OffsetDateTime>,
        ) -> Result<bool, String> {
            Ok(false)
        }
        fn remove(&self, _: &SessionName) -> Result<(), String> {
            Ok(())
        }
        fn load(&self, _: &SessionName) -> Result<Option<Session>, String> {
            Ok(None)
        }
        fn default_session(&self) -> Result<Option<SessionRef>, String> {
            Ok(None)
        }
    }

    /// Review cr-2htawl of bn-28z2 (round 21, decision 2): removing a
    /// session, in memory or by a read back that finds its row deleted,
    /// purges its token values and keeps only its count. No token comes
    /// back after it, whatever version is asked past; a reader that had
    /// not read a version before the removal is truncated, never complete;
    /// the same name made again goes on with the count, and the lagging
    /// reader stays truncated over the gap. A reader that had read
    /// everything is complete again once the session is back.
    #[test]
    fn a_removed_session_keeps_no_token_and_its_count_goes_on() {
        for by_store in [false, true] {
            let alice = Alice::new();
            let lagging = alice.live();
            alice.learn(&pass("subject-1"));
            let current = alice.live();
            alice.learn(&pass("subject-2"));
            current.refresh(&alice.sessions, "alice");
            let before = alice.version();
            assert_eq!(before, 2, "{by_store}");
            if by_store {
                alice.sessions.persist_with(Arc::new(Deleted));
                alice.sessions.invalidate(Some(&alice.name));
            } else {
                assert!(alice.sessions.remove(&alice.name));
            }
            for since in 0..=before + 1 {
                let read = alice.sessions.tokens_since(&alice.name, since);
                assert!(read.tokens.is_empty(), "{by_store} {since}");
                assert_eq!(read.version, before, "{by_store} {since}");
                assert_eq!(read.lost, since < before, "{by_store} {since}");
                assert!(!read.present, "{by_store} {since}");
            }
            let now = lagging.current(&alice.sessions, ["alice"]);
            let id = &now["alice"];
            assert!(
                id.truncated() && id.holds("alice@shop.test"),
                "{by_store}: {id:?}"
            );
            assert!(!id.holds("subject-1"), "{by_store}: {id:?}");
            // Made again: the count goes on, nothing is given twice.
            let mut again = Session::new(alice.name.clone(), Alice::AT);
            again
                .jar
                .set_cookie(pass("subject-3").as_bytes(), &Alice::request(), Alice::AT)
                .expect("cookie");
            alice.sessions.insert(again);
            assert_eq!(alice.version(), before + 1, "{by_store}");
            let now = lagging.current(&alice.sessions, ["alice"]);
            let id = &now["alice"];
            assert!(id.holds("subject-3"), "{by_store}: {id:?}");
            assert!(id.truncated(), "over the gap: {by_store}: {id:?}");
            let now = current.current(&alice.sessions, ["alice"]);
            let id = &now["alice"];
            for sub in ["subject-1", "subject-2", "subject-3"] {
                assert!(id.holds(sub), "{by_store} {sub}: {id:?}");
            }
            assert!(!id.truncated(), "{by_store}: {id:?}");
        }
    }

    /// Review cr-2htawl of bn-28z2 (round 20, decision 2): the history keeps
    /// `MAX_TOKEN_HISTORY` versions. A reader that read none of them reads
    /// them all; one more version drops the oldest before it was read,
    /// and the identity is truncated (what it held is not known).
    #[test]
    fn a_token_version_the_history_dropped_before_it_was_read_truncates() {
        let max = crate::sessions::MAX_TOKEN_HISTORY;
        for extra in [0, 1] {
            let alice = Alice::new();
            let live = alice.live();
            alice.learn(&pass("early-subject"));
            for n in 1..max + extra {
                alice.learn(&format!(
                    "t={}; Path=/",
                    token(&json!({"sub": "later-subject", "n": n}))
                ));
            }
            assert_eq!(alice.version(), (max + extra) as u64);
            let now = live.current(&alice.sessions, ["alice"]);
            let id = &now["alice"];
            assert!(id.holds("later-subject"), "{extra}: {id:?}");
            assert_eq!(id.truncated(), extra == 1, "{extra}: {id:?}");
            assert_eq!(id.holds("early-subject"), extra == 0, "{extra}: {id:?}");
        }
    }

    /// A one-step login macro that posts `body`.
    fn text(body: &str) -> Macro {
        use teapot_core::macros::{Step, StepRequest, Template};
        let template = |t: &str| Template::parse(t).expect("a template");
        Macro {
            name: "login".to_owned(),
            format: 1,
            steps: vec![Step {
                state_changing: true,
                compute: None,
                request: StepRequest {
                    http_version: None,
                    method: "POST".to_owned(),
                    url: template("http://127.0.0.1/login"),
                    headers: Vec::new(),
                    body: Some(Body::Text(template(body))),
                },
                extract: Vec::new(),
                substitute: Vec::new(),
            }],
            verified: None,
        }
    }

    #[test]
    fn a_login_macros_literal_user_fields_are_read_and_references_are_not() {
        let mut id = Identity::default();
        let mut fields = MacroFields::default();
        from_macro(
            &text("username=alice%40shop.test&password={{secret:alice.password}}"),
            &mut id,
            &mut fields,
        );
        // A macro body can come from a captured request the target shaped:
        // derived, never declared (th-15oyzi). The field's name is kept.
        assert_eq!(id, Identity::of(Vec::<&str>::new(), ["alice@shop.test"]));
        assert_eq!(id.declared(), 0);
        assert_eq!(fields.names, ["username"]);
        let mut id = Identity::default();
        let mut fields = MacroFields::default();
        from_macro(
            &text(r#"{"email":"jim@juice-sh.op","password":"{{secret:jim.password}}"}"#),
            &mut id,
            &mut fields,
        );
        assert_eq!(id, Identity::of(Vec::<&str>::new(), ["jim@juice-sh.op"]));
        assert_eq!(fields.names, ["email"]);
        let mut id = Identity::default();
        let mut fields = MacroFields::default();
        from_macro(
            &text("user={{secret:bob.user}}&pass=x"),
            &mut id,
            &mut fields,
        );
        assert!(id.is_empty());
        assert_eq!(fields, MacroFields::default());
        // A field name that is not plain is never named, only counted; its
        // value is still derived.
        let mut id = Identity::default();
        let mut fields = MacroFields::default();
        from_macro(&text("user%20name%60x=planted-9"), &mut id, &mut fields);
        assert_eq!(id.len(), 1);
        assert_eq!(
            fields,
            MacroFields {
                names: Vec::new(),
                more: 1
            }
        );
        // A field whose value is not kept (unusable) does not count.
        let mut id = Identity::default();
        let mut fields = MacroFields::default();
        from_macro(&text("username=x&email=null"), &mut id, &mut fields);
        assert!(id.is_empty());
        assert_eq!(fields, MacroFields::default());
    }

    /// Review cr-uxh733 of bn-28z2 (th-254jsq): a captured login body can
    /// hold tens of thousands of user-like fields. Unusable values count
    /// nothing; usable ones keep at most [`MAX_NOTICE_FIELDS`] names and a
    /// count, and the identity stays at its cap. What is kept is bounded
    /// whatever the body holds (the CLI test of th-254jsq bounds the time;
    /// engine sources read no wall clock).
    #[test]
    fn twenty_thousand_user_fields_keep_four_names_and_a_count() {
        const FIELDS: usize = 20_000;
        let body = |value: &dyn Fn(usize) -> String| {
            (0..FIELDS)
                .map(|i| format!("user{i}={}", value(i)))
                .collect::<Vec<_>>()
                .join("&")
        };
        // Unusable values: nothing kept, nothing counted.
        let mut id = Identity::default();
        let mut fields = MacroFields::default();
        from_macro(&text(&body(&|_| "x".to_owned())), &mut id, &mut fields);
        assert!(id.is_empty());
        assert_eq!(fields, MacroFields::default());
        // One usable value in every field: four names, the rest counted.
        let mut id = Identity::default();
        let mut fields = MacroFields::default();
        from_macro(
            &text(&body(&|_| "tp-plant-a7f3c1".to_owned())),
            &mut id,
            &mut fields,
        );
        assert_eq!(id.len(), 1);
        assert_eq!(fields.names, ["user0", "user1", "user2", "user3"]);
        assert_eq!(fields.more, FIELDS - MAX_NOTICE_FIELDS);
        // Every value new: the identity fills at its cap; only fields
        // whose value it kept count.
        let mut id = Identity::default();
        let mut fields = MacroFields::default();
        from_macro(
            &text(&body(&|i| format!("planted-{i:05}"))),
            &mut id,
            &mut fields,
        );
        let cap = teapot_core::authz::identity::MAX_VALUES;
        assert_eq!(id.len(), cap);
        assert!(id.truncated(), "{id:?}");
        assert_eq!(fields.names.len(), MAX_NOTICE_FIELDS);
        assert_eq!(fields.more, cap - MAX_NOTICE_FIELDS);
    }

    /// Review cr-uxh733 of bn-28z2 (th-15oyzi): the target's login form
    /// has a hidden user-name field with a value it planted per session,
    /// kept in each login macro (`macros create --keep-literals`). Each
    /// session's page shows its planted value beside the same victim data.
    /// The planted values are derived: the cell is not own data (it keeps
    /// its class, `identity-undeclared`). The same values declared by the
    /// operator would make it own data (the case is not vacuous).
    #[test]
    fn a_hidden_user_field_the_target_planted_never_proves_own_data() {
        use teapot_core::authz::{Class, Context, Identities as Pair, Reply, classify};
        use teapot_core::flow::Headers;

        let login = |planted: &str| {
            text(&format!(
                "login_hint={planted}&password={{{{secret:s.password}}}}&csrf_token={{{{csrf}}}}"
            ))
        };
        let (mut alice, mut bob) = (Identity::default(), Identity::default());
        let mut fields = MacroFields::default();
        from_macro(&login("tp-plant-a7f3c1"), &mut alice, &mut fields);
        from_macro(&login("tp-plant-b9d2e4"), &mut bob, &mut fields);
        assert_eq!((alice.len(), bob.len()), (1, 1));
        assert_eq!((alice.declared(), bob.declared()), (0, 0));
        assert_eq!(fields.names, ["login_hint"]);

        let mut h = Headers::new();
        h.push("content-type", "application/json");
        let victim =
            r#""owner":"victim-90001","card":"4111 1111 1111 1111","address":"1 Victim Road""#;
        let reference = format!(r#"{{"hint":"tp-plant-a7f3c1",{victim}}}"#);
        let candidate = format!(r#"{{"hint":"tp-plant-b9d2e4",{victim}}}"#);
        let judge = |a: &Identity, b: &Identity| {
            let r = Reply {
                status: Some(200),
                headers: &h,
                body: reference.as_bytes(),
            };
            let c = Reply {
                status: Some(200),
                headers: &h,
                body: candidate.as_bytes(),
            };
            classify(
                r,
                c,
                &Context {
                    second_reference: Some(r),
                    identities: Some(Pair {
                        reference: a,
                        candidate: b,
                    }),
                    ..Context::default()
                },
            )
        };
        let v = judge(&alice, &bob);
        assert!(!matches!(v.class, Class::OwnData { .. }), "{v:?}");
        assert!(v.identity_undeclared, "{v:?}");
        // The control: the same values, declared.
        let declared = |value: &str| Identity::of([value], Vec::<&str>::new());
        let v = judge(&declared("tp-plant-a7f3c1"), &declared("tp-plant-b9d2e4"));
        assert!(matches!(v.class, Class::OwnData { .. }), "{v:?}");
    }

    #[test]
    fn whoami_paths_and_identity_keys() {
        for p in [
            "/app/api/me",
            "/rest/user/whoami",
            "/userinfo/",
            "/api/Profile",
        ] {
            assert!(is_whoami(p), "{p}");
        }
        for p in ["/api/Users", "/app/api/orders/1003", "/"] {
            assert!(!is_whoami(p), "{p}");
        }
        for k in ["email", "user_name", "preferred_username", "UserId", "sub"] {
            assert!(is_identity_key(k), "{k}");
        }
        for k in ["role", "password", "token", "status"] {
            assert!(!is_identity_key(k), "{k}");
        }
    }

    /// bn-1u63l: a "who am I" answer that had not ended, or was lost, may
    /// name anyone; one that ended without a body names no one.
    #[test]
    fn an_answer_without_its_body_is_not_one_that_names_no_one() {
        use crate::commands::flows::open_reader;
        use crate::commands::flows::tests::{Project, open_answer};
        use teapot_core::flow::FlowState;

        let p = Project::new();
        let id = p.store(&open_answer("/me", "application/json"));
        let stored = || stored_answer(&open_reader(&p.offline()).expect("reader"), id);
        assert!(matches!(stored(), Stored::Unreadable), "open");
        p.end_answer(id, None, FlowState::Complete);
        assert!(matches!(stored(), Stored::Nothing), "ended");
        let lost = p.store(&open_answer("/me", "application/json"));
        p.end_answer(lost, None, FlowState::Interrupted);
        let reader = open_reader(&p.offline()).expect("reader");
        assert!(matches!(stored_answer(&reader, lost), Stored::Unreadable));
    }
}
