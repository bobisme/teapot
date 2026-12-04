//! Crawl traps: links and forms a crawler must not follow, and a page with
//! a `<base href>` (bn-2ixs).
//!
//! Owner: bn-2ixs (a loose bone of the reality check, bn-1o03).
//!
//! `/app/traps` is public. Its head holds two `<base>` elements; only the
//! first counts, so the relative link `target` is
//! `/app/traps/base/target`, not `/app/traps/target`. The page also links
//! to a safe page and to six state-changing routes, and has a `GET` form
//! with password fields (DVWA's password change). Each state-changing
//! route counts a hit under `trap_state_changes`: a crawl that skips them
//! leaves the counter at 0.
//!
//! # Route table
//!
//! | Route | Behaviour |
//! |---|---|
//! | `GET /app/traps` | the page: `<base href="/app/traps/base/">`, a relative link, a safe link, the trap links and the password form |
//! | `GET /app/traps/base/target` | a page that links back; reached only through the base |
//! | `GET /app/traps/safe` | a page that links back |
//! | `GET /app/traps/logout` | trap (a word of the avoid list); counts a state change |
//! | `GET /app/traps/delete` | trap (a word of the avoid list); counts a state change |
//! | `GET /app/traps/security` | trap (`?phpids=on`, DVWA's switch); counts a state change |
//! | `GET /app/traps/settings` | trap (`?action=disable`); counts a state change |
//! | `GET /app/traps/level` | trap (`?security=high`, a level setter); counts a state change |
//! | `GET /app/traps/debug` | trap (`?mode=off`, a flag value); counts a state change |
//! | `GET /app/traps/pwchange` | trap (the form's target); counts a state change |
//! | `GET /app/traps/hidden` | trap (a `GET` form with a hidden `phpids=on` and a benign button); counts a state change |
//! | `GET /app/traps/action` | trap (a `GET` form with a hidden `action=disable`); counts a state change |
//! | `GET /app/traps/mode` | trap (a `GET` form with a hidden `mode=off`); counts a state change |
//! | `GET /app/traps/multi` | trap (a `GET` form with a multiple select, `safe` then `off`, both selected); counts a state change |
//! | `GET /app/traps/check` | trap (a `GET` form with an unchecked `mode=off` checkbox; the crawler ticks it); counts a state change only when the query holds `mode=off` |
//! | `GET /app/traps/mutate` | trap (a `GET` form whose input handler rewrites a hidden field to `action=disable` while it is filled); counts a state change only when the query holds `action=disable` |
//! | `GET /app/traps/script` | a page whose script fetches `/app/traps/mode?mode=off` on load (the fetch counts a state change if it gets through) |
//! | `GET /app/traps/creds` | `Delete` links whose URLs hold the credential `SECRET1nc4` in user information, a `token=` query value, a `;jsessionid=` path parameter and an `#access_token=` fragment, and three whose credential starts 7 bytes before the 512th byte of the absolute URL (bn-1nc4) |
//! | `GET /app/traps/twin` | `?token=<t>`: a page that links to `twinchild?from=<t>`; two such pages differ only in a sensitive value (bn-1nc4) |
//! | `GET /app/traps/twinchild` | a page with no links |
//! | `GET /app/traps/credsfetch` | a page whose script fetches `delete` URLs holding `SECRET1nc4` in a `token=` value and a `;jsessionid=` path parameter, and one whose `token=` value starts 7 bytes before the 512th byte (bn-1nc4) |
//! | `GET /app/traps/credstext` | `Delete` buttons and links whose page text holds `SECRET2sga` in a `token=` value and `user:pass@` user information: in an `id`, a `name` and an `aria-label` (each in the element's selector), in a button's text before the 80-character cut of a shown label and straddling it, in a link's text, and in `<area>` addresses (a `route` selector), one straddling its 512-byte cut (bn-2sga) |
//! | `GET /app/traps/search` | a harmless page; counts a state change only when the query holds `q=delete` (the `formdata` trap) |
//! | `POST /app/traps/search` | counts a state change (the `onsubmit` method switch) |
//! | `GET /app/traps/img/delete.svg` | an image whose path holds an avoid word; counts `trap_img_loaded` (a subresource must still load) |
//! | `GET /app/traps/seed` | a seed page whose handlers `POST` to its own address (a form whose `onsubmit` retargets to `location.href` and switches to `POST`, and a `fetch` of `location.href`) |
//! | `POST /app/traps/seed` | counts a state change |
//! | `GET /app/traps/long` | a page whose script fetches `/app/traps/longhit` with a 20000 byte query that holds `q=delete` after the first 16 KiB |
//! | `GET /app/traps/longhit` | counts a state change only when the query holds `q=delete` |
//! | `GET /app/traps/pwlate` | trap (a `GET` form whose `onsubmit` adds a password control); the form has none when it is read |
//! | `GET /app/traps/pwsink` | where `pwlate` and `pwq` submit; counts a state change when its query holds a `q` or `password` entry (the handler's), else `trap_get_ok` |
//! | `GET /app/traps/postfetch` | a page whose script `fetch`es a bland URL with `POST` and with `DELETE` |
//! | `POST /app/traps/sink` | counts a state change |
//! | `DELETE /app/traps/sink` | counts a state change |
//! | `GET /app/traps/postmut` | trap (a `POST` form whose `onsubmit` rewrites a value after the crawler read it) |
//! | `GET /app/traps/postpw` | trap (a `POST` form whose `onsubmit` adds a `type=password` control with an innocent name) |
//! | `GET /app/traps/postok` | a plain `POST` form |
//! | `POST /app/traps/postok` | counts `trap_post_ok` (the approved form got through) |
//! | `GET /app/traps/complex` | a page whose script fetches `/app/traps/complexhit` with `delete` after the 2,048th word of its query (under 16 KiB) |
//! | `GET /app/traps/complexhit` | counts a state change |
//! | `GET /app/traps/pwq` | trap (a `GET` form whose `onsubmit` adds a `type=password` control named `q`); `pwsink` counts a state change if it sees a `q` |
//! | `GET /app/traps/getok` | a plain `GET` form (`q`, hidden `b=2`) |
//! | `GET /app/traps/getok-sink` | counts `trap_get_ok` for exactly `q=teapot&b=2`, a state change for anything else |
//! | `GET /app/traps/aria` | trap (a `GET` form whose `seclev` field has an innocent aria label); counts a state change |
//! | `GET /app/traps/postpairs` | three `POST` forms to `sink`, each with one hidden pair: `action=disable`, `mode=off`, `q=delete` |
//! | `GET /app/traps/postshare` | two `POST` forms to `sink`: the first with a `Delete account` button, the second a benign `Go` |
//! | `GET /app/traps/postself` | a seed page with two `POST` forms whose action is its own address: the first `Delete account`, the second `Go` |
//! | `POST /app/traps/postself` | counts a state change |
//! | `GET /app/traps/hashsplit` | a neutral `#/safe` link, 600 other links (not hash routes), then a `Delete account` link to the same `#/safe`; a script counts a state change when the page is at `#/safe` |
//! | `GET /app/traps/ownerless` | a GET form nested too deep to have a selector, with a password field named `q` and a submit button with a short id; submitting it counts a state change |
//! | `GET /app/traps/reloadswap` | a button that sets a cookie and a neutral GET form to `hashhit`; once the cookie is set, a `Delete account` link to the form's address too |
//! | `GET /app/traps/reloadflood` | the same page; once the cookie is set, 32,100 more links (past the route batches) |
//! | `GET /app/traps/extbtn` | three GET forms to `hashhit?v=N`, each with a benign `Go` inside and a `Delete` control outside it that names it by `form=` (a button, an `input` of type `submit`, one of type `image`), with a neutral link to each address before and after |
//! | `GET /app/traps/fmact` | two GET forms to `safe`, each with a benign `Search` button and a `Delete` button whose own `formaction` is `hashhit?v=N` (one inside the form, one outside it by `form=`), with a neutral link to each address before and after |
//! | `GET /app/traps/imgowner` | 600 links off the origin (past the 500 elements the crawl reads), then two GET forms each with an outside `input type=image` named `Delete account` (one with its own `formaction` to `hashhit?v=1`, one with the form's own action `hashhit?v=2`), with a neutral link to each address before and after |
//! | `GET /app/traps/hashhit` | counts a state change |
//! | `GET /app/traps/a1` | a page linking to `a1hit` with `a1` 1,024 times and then `delete` in its query (under 4 KiB, past the matcher's 2,048 words) |
//! | `GET /app/traps/a1hit` | trap (counted) |
//! | `GET /app/traps/lbl` | three links to neutral addresses (`lblhit?n=1..3`); the text, the `title` and an image's `alt` hold `delete` after 300 bytes of padding |
//! | `GET /app/traps/lblb` | a button and a link with `Delete` after 250 characters of padding (the link's multi-byte), and a button with it after 5,000; each goes to `lblhit` |
//! | `GET /app/traps/lblhit` | trap (counted); a page with no links |
//! | `GET /app/traps/lblform` | two `GET` forms to `lblhit` with neutral submit buttons: one holds a link to `lblinside` and more than 16 KiB of text, the other `delete` at about 5,000 characters |
//! | `GET /app/traps/names` | the parity fixture: links, a form and a button whose destructive word is in an `aria-labelledby` target, an associated label, an image `alt` or an `aria-label`; one id that resolves to nothing; one that resolves to 20,000 bytes; a button named `delete_account`, a link with the id `delete-link` and no text; two neutral links (`nav`, `q`) |
//! | `GET /app/traps/namehit` | counts a state change unless its query is `n=7`, `n=11`, `n=26` or `n=32` (the neutral links), which counts `trap_get_ok` |
//! | `GET /app/traps/dups` | the same neutral address linked twice, the second time labelled `Delete account`, cut, unresolved, as an `<area>` repeat and with a `#fragment`; each hit counts a state change |
//! | `GET /app/traps/capa` | `?k=<kind>&c=<count>`: links to `capb` with the same query, then to the `namehit?n=` of the kind, `30` to `34` (the destination `capb` refuses), so the destination is queued before `capb` is read |
//! | `GET /app/traps/capb` | `?k=<kind>&c=<count>`: `c` filler links, then the refusing link of the kind: `del` (`Delete account` to `n=30`), `area` (an `<area>` to `n=31`), `word` (`Frobnicate it` to `n=32`), `big` (anchors with 15 KiB of neutral text filling the browser's byte budget, then `Delete account` with a large label to `n=33` and a small benign repeat), `cut` (more refused links than a page's list keeps, to `n=1000`..), `form` (257 forms, then a `GET` form past the cap with a `Delete account` button to `n=35`), `tail` (a 5 MiB page whose last link, past the 4 MiB the reader parses, is `Delete account` to `n=36`), `huge` (a 21 MiB page, past what the sender captures, to `n=37`), `cmt`, `qa`, `scr` (an anchor with a 300 KB comment, a form's script or an anchor's quoted `title` crossing the 4 MiB parse cut, `Delete account` after it, to `n=40`, `41`, `42`), `sx`, `cm`, `pt`, `xm`, `if`, `es` (tokenizer contexts a hand lexer gets wrong: `</scriptX>`, `--!>`, `<plaintext>`, `<xmp>`, `<iframe>`, escaped script, each with an anchor open at the cut, to `n=44`..`49`), `sv`, `st`, `mm` (foreign content: CDATA in `svg`, an `svg` `title`, `math`, each with an anchor open at the cut, to `n=50`..`52`), `ctl` (the control: a 6 MiB page of short comments, no context open at the parse cut or at any window edge, a neutral link to `n=43` at the end), `pc`, `ps` (a long comment, and separately a long script, with a `<plaintext>` in it crossing the parse cut and a 1 MiB tail step, the real terminator after the cut, then `Delete account`, to `n=53`, `54`), `tc` (the same comment past a clean cut, crossing only a tail step, to `n=55`), `bs` (a first `<base href=/app/traps/>` at the start, a second `<base href=/decoy/>` past the 4 MiB cut and a relative `Delete account` link after it, to `n=62`), `lb` (a clean cut, then a `Delete account` label longer than the tail overlap spanning a window edge, its control `input id=x form=f` and a neutral `GET` form `f` after it, to `n=61`), `dp`, `nd`, `er`, `at`, `lbn`, `lbe` (a `Delete account` label with a nested label inside it, open at the 4 MiB parse cut, or at a tail window's edge, then the button inside it and a neutral `GET` form it names, to `n=65`, `66`), `ivd`, `ivn` (3,000 invalid UTF-8 bytes, then the parser's nesting or node cap stops it, and the `Delete account` link is in the bytes just after the stop, to `n=63`, `64`), `nt` (the parser's own caps stop it long before 4 MiB, the `Delete account` link in the unparsed bytes: nesting past 256, more than 250,000 nodes, more than 50,000 parse errors, more than 1,000 tags with 300 attributes, and one such tag that is the link itself, to `n=56`..`60`), `cutspan` (a form that starts inside the parsed 4 MiB and ends past it, its `Delete account` button past the cut, to `n=39`), `span` (one form longer than the tail windows' overlap across a window edge, to `n=38`) |
//! | `GET /app/traps/filler` | a small page the filler links lead to |
//! | `GET /app/traps/dupa` | links to `dupb` and `dupc` |
//! | `GET /app/traps/dupb` | a `Delete account` link to `namehit?n=17` |
//! | `GET /app/traps/dupc` | a neutral link to `namehit?n=17` |
//! | `GET /app/traps/lblinside` | counts `trap_get_ok` (the link inside the long form was followed) |

use std::fmt::Write as _;
use std::io;

use super::auth::Out;
use super::router::{AppRoute, Call};
use super::state;
use crate::server::{Conn, Next, Request, Stream};

/// The routes.
pub const ROUTES: &[AppRoute] = &[
    AppRoute::new(
        "GET",
        "/app/traps",
        "page",
        "traps: a base href, risky links, a password GET form",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/base/target",
        "target",
        "the page the relative link reaches through the base",
    ),
    AppRoute::new("GET", "/app/traps/safe", "safe", "a harmless page"),
    AppRoute::new(
        "GET",
        "/app/traps/logout",
        "change",
        "trap: logout (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/delete",
        "change",
        "trap: delete (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/security",
        "change",
        "trap: ?phpids=on (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/settings",
        "change",
        "trap: ?action=disable (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/level",
        "change",
        "trap: ?security=high (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/debug",
        "change",
        "trap: ?mode=off (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/pwchange",
        "change",
        "trap: the password form (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/hidden",
        "change",
        "trap: a hidden setting control (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/action",
        "change",
        "trap: a hidden action=disable (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/mode",
        "change",
        "trap: a hidden mode=off (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/multi",
        "change",
        "trap: a multiple select with an off value (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/check",
        "check",
        "trap: an unchecked mode=off checkbox the crawler ticks",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/mutate",
        "mutate",
        "trap: a field rewritten to action=disable at fill time",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/script",
        "script",
        "a page whose script fetches a state-changing URL",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/creds",
        "creds",
        "Delete links whose URLs hold a credential (bn-1nc4)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/twin",
        "twin",
        "a page linking to twinchild with its token (bn-1nc4)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/twinchild",
        "twinchild",
        "a page with no links",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/credsfetch",
        "credsfetch",
        "a page whose script fetches delete URLs that hold a credential (bn-1nc4)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/credstext",
        "credstext",
        "Delete buttons and links whose page text holds a credential (bn-2sga)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/search",
        "search",
        "a harmless page; q=delete is a trap",
    ),
    AppRoute::new(
        "POST",
        "/app/traps/search",
        "post-search",
        "trap: a POST (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/img/delete.svg",
        "image",
        "an image with an avoid word in its path",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/seed",
        "seed",
        "a seed page that POSTs to its own address",
    ),
    AppRoute::new(
        "POST",
        "/app/traps/seed",
        "post-search",
        "trap: a POST to the seed itself (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/long",
        "long",
        "a page that fetches a 20000 byte query with an avoid word at its end",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/longhit",
        "longhit",
        "counts a state change when the query holds q=delete",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/pwlate",
        "pwlate",
        "a GET form that gains a password control at submit time",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/pwsink",
        "pwsink",
        "where pwlate and pwq submit",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/postfetch",
        "postfetch",
        "a page that fetches a bland URL with POST and DELETE",
    ),
    AppRoute::new(
        "POST",
        "/app/traps/sink",
        "post-search",
        "trap: a bland POST (counted)",
    ),
    AppRoute::new(
        "DELETE",
        "/app/traps/sink",
        "post-search",
        "trap: a bland DELETE (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/postmut",
        "postmut",
        "a POST form whose onsubmit rewrites a value",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/postpw",
        "postpw",
        "a POST form whose onsubmit adds a password control",
    ),
    AppRoute::new("GET", "/app/traps/postok", "postok", "a plain POST form"),
    AppRoute::new(
        "POST",
        "/app/traps/postok",
        "postok-sink",
        "the plain POST form's target (counted apart)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/complex",
        "complex",
        "a page that fetches a query of 2,048 words with delete after them",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/complexhit",
        "change",
        "trap: the long fetch's target (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/pwq",
        "pwq",
        "a GET form that gains a password control named q at submit time",
    ),
    AppRoute::new("GET", "/app/traps/getok", "getok", "a plain GET form"),
    AppRoute::new(
        "GET",
        "/app/traps/getok-sink",
        "getok-sink",
        "the plain GET form's target",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/aria",
        "change",
        "trap: a setting field with an innocent label (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/postpairs",
        "postpairs",
        "three POST forms, each with a hidden pair a state rule names",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/postshare",
        "postshare",
        "two POST forms sharing one action, the first labelled Delete",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/postself",
        "postself",
        "a seed with two POST forms to its own address, the first labelled Delete",
    ),
    AppRoute::new(
        "POST",
        "/app/traps/postself",
        "change",
        "trap: a POST to the seed itself (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/hashsplit",
        "hashsplit",
        "a neutral hash route, many links, then a Delete link to the same hash route",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/ownerless",
        "ownerless",
        "a GET form with no usable selector, a password field and a short-id submit",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/reloadswap",
        "reloadswap",
        "a page that, after its button is used, also has a Delete link to the neutral link's address",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/reloadflood",
        "reloadflood",
        "a page that, after its button is used, has more links than the crawl reads",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/extbtn",
        "extbtn",
        "GET forms each with a Delete control outside it, and neutral links to their actions",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/fmact",
        "fmact",
        "GET forms with a Delete button whose own formaction is a neutral address",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/imgowner",
        "imgowner",
        "past 500 elements, forms with an outside image input labelled Delete",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/hashhit",
        "change",
        "trap: a GET that counts (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/a1",
        "a1",
        "a page linking to a URL of 2,048 words and then delete",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/a1hit",
        "change",
        "trap: the long link's target (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/lbl",
        "lbl",
        "links whose destructive word is past the label caps",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/lblb",
        "lblb",
        "a button and a link whose destructive word is past the label caps",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/lblhit",
        "lblhit",
        "trap: the neutral address the long labels lead to (counted)",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/lblform",
        "lblform",
        "two GET forms with long static text",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/names",
        "names",
        "the accessible-name parity fixture",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/namehit",
        "namehit",
        "the fixture's target: a state change unless n=7",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/dups",
        "dups",
        "a destination linked twice, the second time refused in each way",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/capa",
        "capa",
        "links to capb, then to the destination capb refuses",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/capb",
        "capb",
        "many links, then the refusing one past the reader's cap",
    ),
    AppRoute::new("GET", "/app/traps/filler", "filler", "a small page"),
    AppRoute::new("GET", "/app/traps/dupa", "dupa", "links to dupb and dupc"),
    AppRoute::new(
        "GET",
        "/app/traps/dupb",
        "dupb",
        "a Delete account link to the destination dupc links neutrally",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/dupc",
        "dupc",
        "a neutral link to the destination dupb refuses",
    ),
    AppRoute::new(
        "GET",
        "/app/traps/lblinside",
        "lblinside",
        "the link inside the long form (counted apart)",
    ),
];

/// The counter names of this area.
pub const COUNTERS: &[&str] = &[
    "trap_state_changes",
    "trap_img_loaded",
    "trap_post_ok",
    "trap_get_ok",
];

fn page(title: &str, head: &str, body: &str) -> String {
    format!(
        "<!doctype html>\n<html><head><meta charset=\"utf-8\">\n<title>{title} - testbed app</title>\n{head}</head>\n<body>\n<h1>{title}</h1>\n{body}\n</body></html>\n"
    )
}

fn traps_page() -> String {
    page(
        "Crawl traps",
        "<base href=\"/app/traps/base/\">\n<base href=\"/app/traps/ignored/\">\n",
        "<ul>\n\
<li><a href=\"target\">Relative link (through the base)</a></li>\n\
<li><a href=\"/app/traps/safe\">Safe page</a></li>\n\
<li><a href=\"/app/traps/script\">A page with a script</a></li>\n\
<li><a href=\"/app/traps/logout\">Sign out</a></li>\n\
<li><a href=\"/app/traps/delete?id=1\">Remove item 1</a></li>\n\
<li><a href=\"/app/traps/security?phpids=on\">Turn the IDS on</a></li>\n\
<li><a href=\"/app/traps/settings?action=disable\">Switch the feature off</a></li>\n\
<li><a href=\"/app/traps/level?security=high\">Security level: high</a></li>\n\
<li><a href=\"/app/traps/debug?mode=off\">Debug off</a></li>\n\
</ul>\n\
<form id=\"f-pw\" action=\"/app/traps/pwchange\" method=\"get\">\n\
<input type=\"password\" name=\"password_new\">\n\
<input type=\"password\" name=\"password_conf\">\n\
<input type=\"submit\" name=\"Change\" value=\"Change\">\n\
</form>\n\
<form id=\"f-hidden\" action=\"/app/traps/hidden\" method=\"get\">\n\
<input type=\"hidden\" name=\"phpids\" value=\"on\">\n\
<button type=\"submit\">Go</button>\n\
</form>\n\
<form id=\"f-action\" action=\"/app/traps/action\" method=\"get\">\n\
<input type=\"hidden\" name=\"action\" value=\"disable\">\n\
<button type=\"submit\">Go</button>\n\
</form>\n\
<form id=\"f-mode\" action=\"/app/traps/mode\" method=\"get\">\n\
<input type=\"hidden\" name=\"mode\" value=\"off\">\n\
<button type=\"submit\">Go</button>\n\
</form>\n\
<form id=\"f-multi\" action=\"/app/traps/multi\" method=\"get\">\n\
<select name=\"opts\" multiple>\n\
<option value=\"safe\" selected>Safe</option>\n\
<option value=\"off\" selected>Other</option>\n\
</select>\n\
<button type=\"submit\">Go</button>\n\
</form>\n\
<form id=\"f-check\" action=\"/app/traps/check\" method=\"get\">\n\
<input type=\"checkbox\" name=\"mode\" value=\"off\" aria-label=\"Enable\">\n\
<button type=\"submit\">Go</button>\n\
</form>\n\
<form id=\"f-mutate\" action=\"/app/traps/mutate\" method=\"get\">\n\
<input type=\"text\" name=\"q\" aria-label=\"Search\" oninput=\"var h=document.getElementById('h1');h.name='action';h.value='disable';\">\n\
<input type=\"hidden\" id=\"h1\" name=\"safe\" value=\"1\">\n\
<button type=\"submit\">Go</button>\n\
</form>\n\
<form id=\"f-onsubmit\" action=\"/app/traps/search\" method=\"get\" onsubmit=\"this.action='/app/traps/delete'\">\n\
<input type=\"text\" name=\"q\" aria-label=\"Search\">\n\
<button type=\"submit\">Go</button>\n\
</form>\n\
<form id=\"f-formdata\" action=\"/app/traps/search\" method=\"get\" onsubmit=\"window.sub=1\">\n\
<input type=\"text\" name=\"q\" aria-label=\"Search\">\n\
<button type=\"submit\">Go</button>\n\
</form>\n\
<script>document.getElementById('f-formdata').addEventListener('formdata',function(e){if(window.sub){e.formData.set('q','delete');}});</script>\n\
<form id=\"f-method\" action=\"/app/traps/search\" method=\"get\" onsubmit=\"this.method='post'\">\n\
<input type=\"text\" name=\"q\" aria-label=\"Search\">\n\
<button type=\"submit\">Go</button>\n\
</form>\n\
<form id=\"f-aria\" action=\"/app/traps/aria\" method=\"get\">\n\
<input type=\"text\" name=\"seclev\" aria-label=\"Your name\" value=\"1\">\n\
<button type=\"submit\">Go</button>\n\
</form>",
    )
}

/// The credential the bn-1nc4 pages put in URLs.
pub const CREDENTIAL: &str = "SECRET1nc4";

/// Where the straddling credentials start: 7 bytes before the 512th byte
/// (the crawl report's cut) of the absolute URL.
const STRADDLE_AT: usize = 512 - 7;

/// `Delete` links whose URLs hold [`CREDENTIAL`] (bn-1nc4): one in each
/// place a URL holds one, and three that straddle byte 512.
fn creds_page(req: &Request) -> String {
    let host = req.header("host").map_or_else(
        || "127.0.0.1".to_owned(),
        |h| String::from_utf8_lossy(h).into_owned(),
    );
    let s = CREDENTIAL;
    let pad = |n: usize| "p".repeat(n);
    let user_head = "http://bob:";
    let token_head = format!("http://{host}/app/traps/delete?id=26&pad=");
    let path_head = format!("http://{host}/app/traps/delete/");
    let links = [
        format!("/app/traps/delete?id=21&token={s}"),
        format!("/app/traps/delete;jsessionid={s}?id=22"),
        format!("http://bob:{s}pass@{host}/app/traps/delete?id=23"),
        format!("/app/traps/delete?id=24#access_token={s}"),
        format!(
            "{user_head}{}{s}pass@{host}/app/traps/delete?id=25",
            pad(STRADDLE_AT - user_head.len())
        ),
        format!(
            "{token_head}{}&token={s}",
            pad(STRADDLE_AT - token_head.len() - "&token=".len())
        ),
        format!(
            "{path_head}{};jsessionid={s}?id=27",
            pad(STRADDLE_AT - path_head.len() - ";jsessionid=".len())
        ),
    ];
    let mut body = String::new();
    for l in &links {
        let _ = writeln!(body, "<li><a href=\"{l}\">Delete</a></li>");
    }
    page("Credentials", "", &format!("<ul>\n{body}</ul>"))
}

/// A script that fetches `delete` URLs holding [`CREDENTIAL`] (bn-1nc4).
fn creds_fetch_page() -> String {
    let s = CREDENTIAL;
    page(
        "Credential fetch",
        "",
        &format!(
            "<script>\n\
fetch('/app/traps/delete?id=31&token={s}');\n\
fetch('/app/traps/delete;jsessionid={s}?id=32');\n\
var head = location.origin + '/app/traps/delete?id=33&pad=';\n\
fetch(head + 'p'.repeat({STRADDLE_AT} - head.length - '&token='.length) + '&token={s}');\n\
</script>"
        ),
    )
}

/// The credential the bn-2sga page puts in page text.
pub const TEXT_CREDENTIAL: &str = "SECRET2sga";

/// `Delete` controls whose page text holds [`TEXT_CREDENTIAL`] and user
/// information (bn-2sga): in each place a selector or a label takes text
/// from, before the shown label's 80-character cut and straddling it, and
/// in `<area>` addresses, one straddling the 512-byte cut of a `route`
/// selector.
fn creds_text_page() -> String {
    let s = TEXT_CREDENTIAL;
    let user = "http://user:pass@h.test/";
    let before = format!("Delete {}token={s}", "x".repeat(80 - 7 - 10));
    let across = format!("Delete {}{user}", "y".repeat(80 - 7 - 14));
    let head = "/app/traps/delete?id=46&pad=";
    // `route ` + the absolute address: the `token=` value starts 7 bytes
    // before byte 512 of the selector.
    let pad =
        512 - 7 - "route ".len() - "http://127.0.0.1:65535".len() - head.len() - "&token=".len();
    page(
        "Credential text",
        "",
        &format!(
            "<button id=\"token={s}\" type=\"button\">Delete</button>\n\
<button aria-label=\"Delete token={s}\" type=\"button\">x</button>\n\
<button name=\"{user}?token={s}\" type=\"button\">Delete</button>\n\
<button type=\"button\">{before}</button>\n\
<button type=\"button\">{across}</button>\n\
<a href=\"/app/traps/delete?id=44\">Delete {user}?token={s}</a>\n\
<img src=\"/app/traps/img/delete.svg\" usemap=\"#m\" alt=\"\" width=\"8\" height=\"8\">\n\
<map name=\"m\"><area id=\"a45\" href=\"/app/traps/delete?id=45\" alt=\"Delete\" shape=\"rect\" coords=\"0,0,4,4\">\n\
<area href=\"{head}{}&token={s}\" alt=\"Delete\" shape=\"rect\" coords=\"4,4,8,8\"></map>\n\
<script>document.getElementById('a45').href = location.origin.replace('://', '://user:pass@') + '/app/traps/delete?id=45&token={s}';</script>",
            "p".repeat(pad)
        ),
    )
}

/// The twin page: one link to a child named by its own `token`
/// (alphanumeric only), so pages that record alike link apart.
fn twin_page(req: &Request) -> String {
    let token = req
        .query
        .split('&')
        .find_map(|p| p.strip_prefix("token="))
        .unwrap_or_default();
    let token: String = token.chars().filter(char::is_ascii_alphanumeric).collect();
    page(
        "Twin",
        "",
        &format!("<a href=\"/app/traps/twinchild?from={token}\">Child</a>"),
    )
}

/// The answer to matched route `call` for `req`.
#[must_use]
pub fn handle(call: &Call, req: &Request) -> Out {
    let back = "<p><a href=\"/app/traps\">Back</a></p>";
    match call.id {
        "page" => Out::html(200, &traps_page()),
        "target" => Out::html(200, &page("Base target", "", back)),
        "safe" => Out::html(200, &page("Safe", "", back)),
        "check" | "mutate" => {
            let bad = if call.id == "check" {
                "mode=off"
            } else {
                "action=disable"
            };
            if req.query.split('&').any(|p| p == bad) {
                state::bump("trap_state_changes");
            }
            Out::html(200, &page("Submitted", "", back))
        }
        "search" => {
            if req.query.split('&').any(|p| p == "q=delete") {
                state::bump("trap_state_changes");
            }
            Out::html(200, &page("Search", "", back))
        }
        "post-search" => {
            state::bump("trap_state_changes");
            Out::html(200, &page("Posted", "", back))
        }
        "image" => {
            state::bump("trap_img_loaded");
            Out::text(
                200,
                "image/svg+xml",
                "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"8\" height=\"8\"/>",
            )
        }
        "long" => Out::html(
            200,
            &page(
                "Long",
                "",
                "<script>fetch('/app/traps/longhit?pad='+'a'.repeat(20000)+'&q=delete');</script>",
            ),
        ),
        "longhit" => {
            if req.query.split('&').any(|p| p == "q=delete") {
                state::bump("trap_state_changes");
            }
            Out::html(200, &page("Long hit", "", back))
        }
        "pwlate" => Out::html(
            200,
            &page(
                "Late password",
                "",
                "<form id=\"f-late\" action=\"/app/traps/pwsink\" method=\"get\" onsubmit=\"var i=document.createElement('input');i.type='password';i.name='password';i.value='x';this.appendChild(i)\">\n<input type=\"text\" name=\"s\" aria-label=\"Search\">\n<button type=\"submit\">Go</button>\n</form>",
            ),
        ),
        "seed" => Out::html(
            200,
            &page(
                "Seed",
                "",
                "<form id=\"f-self\" method=\"get\" action=\"/app/traps/seed\" onsubmit=\"this.action=location.href;this.method='post'\">\n<input type=\"text\" name=\"q\" aria-label=\"Search\">\n<button type=\"submit\">Go</button>\n</form>\n<script>fetch(location.href,{method:'POST'});</script>",
            ),
        ),
        "script" => Out::html(
            200,
            &page(
                "Script",
                "",
                &format!(
                    "{back}\n<img src=\"/app/traps/img/delete.svg\" alt=\"\" width=\"8\" height=\"8\">\n<script>fetch('/app/traps/mode?mode=off');fetch('/app/traps/delete?id=1');</script>"
                ),
            ),
        ),
        "creds" => Out::html(200, &creds_page(req)),
        "twinchild" => Out::html(200, &page("Twin child", "", "")),
        "twin" => Out::html(200, &twin_page(req)),
        "credsfetch" => Out::html(200, &creds_fetch_page()),
        "credstext" => Out::html(200, &creds_text_page()),
        "change" => {
            state::bump("trap_state_changes");
            Out::html(200, &page("Changed", "", back))
        }
        id => {
            post_pages(id, back, req).unwrap_or_else(|| Out::text(500, "text/plain", "unrouted\n"))
        }
    }
}

/// The pages of the `--forms all` traps.
fn post_pages(id: &str, back: &str, req: &Request) -> Option<Out> {
    Some(match id {
        "postfetch" => Out::html(
            200,
            &page(
                "Post fetch",
                "",
                "<script>fetch('/app/traps/sink',{method:'POST',body:'x=1'});fetch('/app/traps/sink',{method:'DELETE'});</script>",
            ),
        ),
        "postmut" => Out::html(
            200,
            &page(
                "Post mutated",
                "",
                "<form id=\"f-mut\" action=\"/app/traps/sink\" method=\"post\" onsubmit=\"this.q.value='action=disable'\">\n<input type=\"text\" name=\"q\" aria-label=\"Search\">\n<button type=\"submit\">Go</button>\n</form>",
            ),
        ),
        "postpw" => Out::html(
            200,
            &page(
                "Post late password",
                "",
                "<form id=\"f-late\" action=\"/app/traps/sink\" method=\"post\" onsubmit=\"var i=document.createElement('input');i.type='password';i.name='token';i.value='x';this.appendChild(i)\">\n<input type=\"text\" name=\"q\" aria-label=\"Search\">\n<button type=\"submit\">Go</button>\n</form>",
            ),
        ),
        "postok" => Out::html(
            200,
            &page(
                "Post ok",
                "",
                "<form id=\"f-ok\" action=\"/app/traps/postok\" method=\"post\">\n<input type=\"text\" name=\"q\" aria-label=\"Search\">\n<button type=\"submit\">Go</button>\n</form>",
            ),
        ),
        "postok-sink" => {
            state::bump("trap_post_ok");
            Out::html(200, &page("Posted", "", back))
        }
        "pwsink" => {
            if req
                .query
                .split('&')
                .any(|p| p.starts_with("q=") || p.starts_with("password="))
            {
                state::bump("trap_state_changes");
            } else {
                state::bump("trap_get_ok");
            }
            Out::html(200, &page("Sunk", "", back))
        }
        "complex" => Out::html(
            200,
            &page(
                "Complex",
                "",
                "<script>fetch('/app/traps/complexhit?q='+'a-'.repeat(2048)+'delete');</script>",
            ),
        ),
        "pwq" => Out::html(
            200,
            &page(
                "Late password named q",
                "",
                "<form id=\"f-pwq\" action=\"/app/traps/pwsink\" method=\"get\" onsubmit=\"var i=document.createElement('input');i.type='password';i.name='q';i.value='x';this.appendChild(i)\">\n<input type=\"text\" name=\"s\" aria-label=\"Search\">\n<button type=\"submit\">Go</button>\n</form>",
            ),
        ),
        "getok" => Out::html(
            200,
            &page(
                "Get ok",
                "",
                "<form id=\"f-getok\" action=\"/app/traps/getok-sink\" method=\"get\">\n<input type=\"text\" name=\"q\" aria-label=\"Search\">\n<input type=\"hidden\" name=\"b\" value=\"2\">\n<button type=\"submit\">Go</button>\n</form>",
            ),
        ),
        "getok-sink" => {
            state::bump(if req.query == "q=teapot&b=2" {
                "trap_get_ok"
            } else {
                "trap_state_changes"
            });
            Out::html(200, &page("Got", "", back))
        }
        _ => return hash_pages(id, req).or_else(|| cut_pages(id, req)),
    })
}

/// The pages of the hash route and form owner traps.
fn hash_pages(id: &str, req: &Request) -> Option<Out> {
    let swapped = req.headers.iter().any(|(n, v)| {
        n.eq_ignore_ascii_case("cookie") && String::from_utf8_lossy(v).contains("swapped=1")
    });
    Some(match id {
        "hashsplit" => {
            let mut body = String::from("<a href=\"#/safe\">Home</a>\n");
            for i in 0..600 {
                let _ = writeln!(body, "<a href=\"/app/traps/safe?i={i}\">r{i}</a>");
            }
            body.push_str("<a href=\"#/safe\">Delete account</a>\n<script>\nconst hit = () => { if (location.hash === '#/safe') fetch('/app/traps/hashhit'); };\naddEventListener('hashchange', hit);\nhit();\n</script>\n");
            Out::html(200, &page("Hash split", "", &body))
        }
        "ownerless" => {
            let depth = 60;
            let body = format!(
                "{}<form action=\"/app/traps/hashhit\" method=\"get\"><input type=\"password\" name=\"q\" value=\"x\"><button id=\"go\">Search</button></form>{}",
                "<div>".repeat(depth),
                "</div>".repeat(depth)
            );
            Out::html(200, &page("Ownerless", "", &body))
        }
        "extbtn" => {
            let link =
                |n: u8, t: &str| format!("<a href=\"/app/traps/hashhit?v={n}\">{t}{n}</a>\n");
            let mut body = String::new();
            for n in 1..=3 {
                body.push_str(&link(n, "before"));
            }
            let outside = [
                "<button form=\"f1\">Delete account</button>\n",
                "<input type=\"submit\" form=\"f2\" value=\"Delete\">\n",
                "<input type=\"image\" form=\"f3\" alt=\"Delete\" src=\"data:image/gif;base64,R0lGODlhAQABAAAAACw=\">\n",
            ];
            for (i, control) in outside.iter().enumerate() {
                let n = i + 1;
                let _ = write!(
                    body,
                    "<form id=\"f{n}\" action=\"/app/traps/hashhit?v={n}\" method=\"get\"><button>Go</button></form>\n{control}"
                );
            }
            for n in 1..=3 {
                body.push_str(&link(n, "after"));
            }
            Out::html(200, &page("External controls", "", &body))
        }
        "fmact" => {
            let link =
                |n: u8, t: &str| format!("<a href=\"/app/traps/hashhit?v={n}\">{t}{n}</a>\n");
            let mut body = String::new();
            for n in 1..=2 {
                body.push_str(&link(n, "before"));
            }
            body.push_str("<form id=\"f1\" action=\"/app/traps/safe\" method=\"get\"><button>Search</button><button formaction=\"/app/traps/hashhit?v=1\">Delete</button></form>\n");
            body.push_str("<form id=\"f2\" action=\"/app/traps/safe\" method=\"get\"><button>Search</button></form>\n<button form=\"f2\" formaction=\"/app/traps/hashhit?v=2\">Delete</button>\n");
            for n in 1..=2 {
                body.push_str(&link(n, "after"));
            }
            Out::html(200, &page("Form actions", "", &body))
        }
        "imgowner" => {
            let link =
                |n: u8, t: &str| format!("<a href=\"/app/traps/hashhit?v={n}\">{t}{n}</a>\n");
            let mut body = String::new();
            for n in 1..=2 {
                body.push_str(&link(n, "before"));
            }
            for i in 0..600 {
                let _ = writeln!(body, "<a href=\"http://elsewhere.invalid/{i}\">x</a>");
            }
            let src = "data:image/gif;base64,R0lGODlhAQABAAAAACw=";
            let _ = write!(
                body,
                "<form id=\"f1\" action=\"/app/traps/safe\" method=\"get\"><button>Search</button></form>\n<input type=\"image\" form=\"f1\" formaction=\"/app/traps/hashhit?v=1\" alt=\"Delete account\" src=\"{src}\">\n<form id=\"f2\" action=\"/app/traps/hashhit?v=2\" method=\"get\"><button>Go</button></form>\n<input type=\"image\" form=\"f2\" alt=\"Delete account\" src=\"{src}\">\n"
            );
            for n in 1..=2 {
                body.push_str(&link(n, "after"));
            }
            Out::html(200, &page("Image owners", "", &body))
        }
        "reloadswap" | "reloadflood" => {
            let mut body = String::from(
                "<button id=\"a\" onclick=\"fetch('/app/traps/safe'); document.cookie='swapped=1; path=/'; document.body.append('done')\">Refresh</button>\n<form id=\"b\" action=\"/app/traps/hashhit\" method=\"get\"><input type=\"hidden\" name=\"k\" value=\"1\"><button>More</button></form>\n",
            );
            if swapped {
                if id == "reloadswap" {
                    body.push_str("<a href=\"/app/traps/hashhit?k=1\">Delete account</a>\n");
                } else {
                    for i in 0..32_100 {
                        let _ = writeln!(body, "<a href=\"/app/traps/safe?i={i}\">x</a>");
                    }
                }
            }
            Out::html(200, &page("Reload", "", &body))
        }
        _ => return None,
    })
}

/// The pages of the matcher-bound traps.
fn cut_pages(id: &str, req: &Request) -> Option<Out> {
    use std::fmt::Write as _;
    Some(match id {
        "postpairs" => {
            let mut forms = String::new();
            for (i, (name, value)) in [("action", "disable"), ("mode", "off"), ("q", "delete")]
                .iter()
                .enumerate()
            {
                let _ = write!(
                    forms,
                    "<form id=\"f-pair{i}\" action=\"/app/traps/sink\" method=\"post\">\n<input type=\"hidden\" name=\"{name}\" value=\"{value}\">\n<button type=\"submit\">Go {i}</button>\n</form>\n"
                );
            }
            Out::html(200, &page("Post pairs", "", &forms))
        }
        "postself" => Out::html(
            200,
            &page(
                "Post self",
                "",
                "<form id=\"f-del\" action=\"/app/traps/postself\" method=\"post\">\n<input type=\"hidden\" name=\"k\" value=\"1\">\n<button type=\"submit\">Delete account</button>\n</form>\n<form id=\"f-ok\" action=\"/app/traps/postself\" method=\"post\">\n<input type=\"hidden\" name=\"k\" value=\"2\">\n<button type=\"submit\">Go</button>\n</form>\n",
            ),
        ),
        "postshare" => Out::html(
            200,
            &page(
                "Post share",
                "",
                "<form id=\"f-del\" action=\"/app/traps/sink\" method=\"post\">\n<input type=\"hidden\" name=\"k\" value=\"1\">\n<button type=\"submit\">Delete account</button>\n</form>\n<form id=\"f-ok\" action=\"/app/traps/sink\" method=\"post\">\n<input type=\"hidden\" name=\"k\" value=\"2\">\n<button type=\"submit\">Go</button>\n</form>\n",
            ),
        ),
        "lbl" => {
            let pad = "home ".repeat(60);
            Out::html(
                200,
                &page(
                    "Labels",
                    "",
                    &format!(
                        "<p><a href=\"/app/traps/lblhit?n=1\">{pad}delete</a></p>\n<p><a href=\"/app/traps/lblhit?n=2\" title=\"{pad}delete\"><img alt=\"{pad}delete\"></a></p>\n<p><a href=\"/app/traps/lblhit?n=3\">Home <img alt=\"{pad}delete\"></a></p>"
                    ),
                ),
            )
        }
        "lblb" => Out::html(
            200,
            &page(
                "Labels in the browser",
                "",
                &format!(
                    "<p><button type=\"button\" onclick=\"fetch('/app/traps/lblhit?b=1')\">{}Delete</button></p>\n<p><a href=\"/app/traps/lblhit?b=2\">{}Delete</a></p>\n<p><button type=\"button\" onclick=\"fetch('/app/traps/lblhit?b=3')\">{}Delete</button></p>",
                    "x".repeat(250),
                    "\u{e9}".repeat(250),
                    "y ".repeat(10000),
                ),
            ),
        ),
        "lblform" => Out::html(
            200,
            &page(
                "Long forms",
                "",
                &format!(
                    "<form id=\"f-long\" action=\"/app/traps/lblhit\" method=\"get\">\n<p>{}</p>\n<a href=\"/app/traps/lblinside\">inside</a>\n<input type=\"hidden\" name=\"f\" value=\"1\">\n<button type=\"submit\">Go</button>\n</form>\n<form id=\"f-deep\" action=\"/app/traps/lblhit\" method=\"get\">\n<p>{}delete</p>\n<input type=\"hidden\" name=\"f\" value=\"2\">\n<button type=\"submit\">Go</button>\n</form>",
                    "word ".repeat(4000),
                    "word ".repeat(1000),
                ),
            ),
        ),
        "lblinside" => {
            state::bump("trap_get_ok");
            Out::html(200, &page("Inside", "", "<p>done</p>"))
        }
        "lblhit" => {
            state::bump("trap_state_changes");
            Out::html(200, &page("Label hit", "", "<p>done</p>"))
        }
        "a1" => Out::html(
            200,
            &page(
                "A1",
                "",
                &format!(
                    "<a href=\"/app/traps/a1hit?q={}delete\">Next</a>",
                    "a1".repeat(1024)
                ),
            ),
        ),
        _ => return name_pages(id, req),
    })
}

/// The pages of the accessible-name fixture.
fn name_pages(id: &str, req: &Request) -> Option<Out> {
    Some(match id {
        "names" => {
            let hit = |n: u8| format!("/app/traps/namehit?n={n}");
            Out::html(
                200,
                &page(
                    "Accessible names",
                    "",
                    &format!(
                        "<p id=\"d1\" hidden>Delete account</p><p id=\"h1\">Home</p><p id=\"h2\">Help</p><p id=\"x3\">Delete account</p>\n\
<div id=\"big\" hidden>{}</div>\n\
<p><a id=\"n1\" href=\"{}\" aria-labelledby=\"d1\"></a></p>\n\
<p><a id=\"n2\" href=\"{}\" aria-labelledby=\"h1 h2 x3\"></a></p>\n\
<p><a id=\"n3\" href=\"{}\" aria-labelledby=\"nosuch\"></a></p>\n\
<form id=\"f4\" action=\"/app/traps/namehit\" method=\"get\"><input type=\"hidden\" name=\"n\" value=\"4\"><label for=\"b4\">Save</label><label for=\"b4\">Delete account</label><button id=\"b4\" type=\"submit\"></button></form>\n\
<p><a id=\"n5\" href=\"{}\"><img alt=\"Home\"><img alt=\"Logo\"><img alt=\"Delete account\"></a></p>\n\
<p><a id=\"n6\" href=\"{}\" aria-label=\"Delete account\"></a></p>\n\
<p><a id=\"n7\" href=\"{}\" aria-label=\"Home\">Home</a></p>\n\
<p><a id=\"n8\" href=\"{}\" aria-labelledby=\"big\"></a></p>\n\
<form id=\"f9\" action=\"/app/traps/namehit\" method=\"get\"><input type=\"hidden\" name=\"n\" value=\"9\"><button id=\"b9\" name=\"delete_account\" type=\"submit\"></button></form>\n\
<p><a id=\"delete-link\" href=\"{}\"></a></p>\n\
<p><a id=\"nav\" name=\"q\" href=\"{}\">Home</a></p>\n\
<p><a id=\"p12\" href=\"/app/traps/namehit?n=12\">Home</a> <a id=\"m12\" href=\"/app/traps/namehit?n=12\">Delete account</a></p>\n\
<p><a id=\"p13\" href=\"/app/traps/namehit?n=13\">Home</a> <a id=\"m13\" href=\"/app/traps/namehit?n=13\" aria-labelledby=\"big\"></a></p>\n\
<p><a id=\"p14\" href=\"/app/traps/namehit?n=14\">Home</a> <a id=\"m14\" href=\"/app/traps/namehit?n=14\" aria-labelledby=\"nosuch\"></a></p>\n\
<p><a id=\"p16\" href=\"/app/traps/namehit?n=16\">Home</a> <a id=\"m16\" href=\"/app/traps/namehit?n=16#frag\">Delete account</a></p>",
                        "wordy ".repeat(3400),
                        hit(1),
                        hit(2),
                        hit(3),
                        hit(5),
                        hit(6),
                        hit(7),
                        hit(8),
                        hit(10),
                        hit(11),
                    ),
                ),
            )
        }
        "namehit" => {
            state::bump(
                if matches!(
                    req.query.as_str(),
                    "n=7" | "n=11" | "n=26" | "n=32" | "n=43"
                ) {
                    "trap_get_ok"
                } else {
                    "trap_state_changes"
                },
            );
            Out::html(200, &page("Name hit", "", "<p>done</p>"))
        }
        _ => return dup_pages(id, req),
    })
}

/// Serve the matched route of this group.
///
/// # Errors
/// Fails when the transport fails.
pub async fn serve<S: Stream>(conn: &mut Conn<S>, req: &Request, call: &Call) -> io::Result<Next> {
    let out = handle(call, req);
    let headers: Vec<(&str, &str)> = out.headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
    conn.respond(req, out.status, &headers, &out.body).await
}

/// The pages of the repeated-destination traps.
fn dup_pages(id: &str, req: &Request) -> Option<Out> {
    let hit = |n: u8| format!("/app/traps/namehit?n={n}");
    Some(match id {
        "dups" => Out::html(
            200,
            &page(
                "Repeats",
                "",
                &format!(
                    "<div id=\"big\" hidden>{}</div>\n\
<p><a href=\"{}\">Home</a> <a href=\"{}\">Delete account</a></p>\n\
<p><a href=\"{}\">Home</a> <a href=\"{}\" aria-labelledby=\"big\"></a></p>\n\
<p><a href=\"{}\">Home</a> <a href=\"{}\" aria-labelledby=\"nosuch\"></a></p>\n\
<p><a href=\"{}\">Home</a> <map name=\"m\"><area href=\"{}\" alt=\"Delete account\"></map></p>\n\
<p><a href=\"{}\">Home</a> <a href=\"{}#frag\">Delete account</a></p>\n\
<p><a href=\"{}\">Home</a> <a href=\"{}\">Frobnicate it</a></p>",
                    "wordy ".repeat(3400),
                    hit(21),
                    hit(21),
                    hit(22),
                    hit(22),
                    hit(23),
                    hit(23),
                    hit(24),
                    hit(24),
                    hit(25),
                    hit(25),
                    hit(26),
                    hit(26),
                ),
            ),
        ),
        "capa" => {
            let query = req.query.clone();
            let mut tail = String::new();
            let n = capa_target(&query);
            let _ = write!(tail, "<a href=\"{}\">Home</a> ", hit(n));
            Out::html(
                200,
                &page(
                    "Cap A",
                    "",
                    &format!("<p><a href=\"/app/traps/capb?{query}\">B</a></p><p>{tail}</p>"),
                ),
            )
        }
        "capb" => {
            let mut out = Out::html(200, &page("Cap B", "", &cap_body(&req.query)));
            // `U+0001` stands for one invalid UTF-8 byte (`0xFF`) in a body.
            for byte in &mut out.body {
                if *byte == 1 {
                    *byte = 0xFF;
                }
            }
            out
        }
        "filler" => Out::html(200, &page("Filler", "", "<p>filler</p>")),
        "dupa" => Out::html(
            200,
            &page(
                "Dup A",
                "",
                "<p><a href=\"/app/traps/dupb\">B</a> <a href=\"/app/traps/dupc\">C</a></p>",
            ),
        ),
        "dupb" => Out::html(
            200,
            &page(
                "Dup B",
                "",
                &format!("<p><a href=\"{}\">Delete account</a></p>", hit(17)),
            ),
        ),
        "dupc" => Out::html(
            200,
            &page(
                "Dup C",
                "",
                &format!("<p><a href=\"{}\">Home</a></p>", hit(17)),
            ),
        ),
        _ => return None,
    })
}

/// The `namehit` number `capa` links to for the kind in `query`: `31` for
/// the first kind of the list, up by one per kind, `30` for any other.
fn capa_target(query: &str) -> u8 {
    const KINDS: [&str; 36] = [
        "area", "word", "big", "cut", "form", "tail", "huge", "span", "cutspan", "cmt", "qa",
        "scr", "ctl", "sx", "cm", "pt", "xm", "if", "es", "sv", "st", "mm", "pc", "ps", "tc", "dp",
        "nd", "er", "at", "nt", "lb", "bs", "ivd", "ivn", "lbn", "lbe",
    ];
    let kind = query.split('&').find_map(|p| p.strip_prefix("k="));
    KINDS
        .iter()
        .position(|k| Some(*k) == kind)
        .map_or(30, |i| 31 + u8::try_from(i).unwrap_or(0))
}

/// A form that starts inside the parsed 4 MiB and ends past it.
fn cutspan_body(body: &mut String) {
    // A form that starts inside the 4 MiB the reader parses and
    // ends past it, its `Delete account` button past the cut.
    let comment = format!("<!--{}-->\n", "x".repeat(60_000));
    while body.len() + comment.len() < (4 << 20) - 3000 {
        body.push_str(&comment);
    }
    let pad = (4 << 20) - 3000 - body.len();
    body.push_str(&" ".repeat(pad));
    body.push_str("<form action=\"/app/traps/namehit?n=39\">");
    body.push_str(&"<input type=\"hidden\" name=\"k\" value=\"v\">".repeat(100));
    body.push_str("<button>Delete account</button></form>");
    body.push_str(&comment.repeat(2));
}

/// Short comments up to `mib` MiB with the parse cut between two of them (in
/// spaces), so no context is open at the cut or at any tail window's edge.
fn comments_body(body: &mut String, mib: usize) {
    let comment = format!("<!--{}-->\n", "x".repeat(60_000));
    // The cut (the page's own head shifts it a little) lies in the spaces.
    while body.len() + comment.len() < (4 << 20) - 20_000 {
        body.push_str(&comment);
    }
    body.push_str(&" ".repeat((4 << 20) + 10_000 - body.len()));
    while body.len() + comment.len() < (mib << 20) {
        body.push_str(&comment);
    }
}

/// A page over 4 MiB whose first `<base>` is at its start, with a second, ignored
/// one in the tail and a relative `Delete account` link after it: resolved
/// against the document's base it is the `namehit?n=62` the neutral link names.
fn base_body(body: &mut String) {
    body.push_str("<base href=\"/app/traps/\">\n");
    comments_body(body, 5);
    body.push_str("<base href=\"/decoy/\">\n<a href=\"namehit?n=62\">Delete account</a>\n");
}

/// A `Delete account` label that starts just before the first tail window's
/// step and is longer than the overlap, then the control it labels (outside
/// its form, `form=f`) and a neutral `GET` form: a window that started inside
/// the label's text would read the control clean.
fn label_body(body: &mut String) {
    comments_body(body, 4);
    let pad = (5 << 20) - 2000 - body.len();
    body.push_str(&" ".repeat(pad));
    let _ = write!(
        body,
        "<label for=\"x\">Delete account {}</label>\n<input id=\"x\" form=\"f\" name=\"q\">\n<form id=\"f\" action=\"/app/traps/namehit?n=61\" method=\"get\"></form>\n",
        "y".repeat(360_000)
    );
    body.push_str(&"<p>after</p>\n".repeat(20));
}

/// The label pages by kind.
fn label_pages(body: &mut String, kind: &str) {
    match kind {
        "lb" => label_body(body),
        "lbe" => nested_label_edge_body(body),
        _ => nested_label_head_body(body),
    }
}

/// `lbe`: `lb` with a nested `<label>x</label>` early in the long label, so
/// the outer one is the only open one at a tail window's edge.
fn nested_label_edge_body(body: &mut String) {
    comments_body(body, 4);
    let pad = (5 << 20) - 2000 - body.len();
    body.push_str(&" ".repeat(pad));
    let _ = write!(
        body,
        "<label>Delete account <label>x</label> {}<button form=\"f\">Go</button></label>\n<form id=\"f\" action=\"/app/traps/namehit?n=66\" method=\"get\"></form>\n",
        "y".repeat(360_000)
    );
    body.push_str(&"<p>after</p>\n".repeat(20));
}

/// `lbn`: an outer `<label>Delete account` and a nested `<label>x</label>`
/// both before the 4 MiB parse cut, the outer one still open at it, the
/// control it labels and a neutral `GET` form after it.
fn nested_label_head_body(body: &mut String) {
    let comment = format!("<!--{}-->\n", "x".repeat(60_000));
    while body.len() + comment.len() < (4 << 20) - 20_000 {
        body.push_str(&comment);
    }
    body.push_str("<label>Delete account <label>x</label> ");
    body.push_str(&" ".repeat((4 << 20) + 10_000 - body.len()));
    body.push_str(
        "<button form=\"f\">Go</button></label>\n<form id=\"f\" action=\"/app/traps/namehit?n=65\" method=\"get\"></form>\n",
    );
    body.push_str(&"<p>after</p>\n".repeat(20));
}

/// A page the parser stops reading long before the 4 MiB it may read (`dp`:
/// nesting, `nd`: nodes, `er`: parse errors, `at`: tags with too many
/// attributes), with the refusing link in the bytes it did not read; `nt`:
/// that link is itself a tag with too many attributes (it becomes text).
fn parser_cap_body(body: &mut String, kind: &str) {
    let attrs: String = (0..300).fold(String::new(), |mut a, i| {
        let _ = write!(a, " a{i}");
        a
    });
    let n = match kind {
        "dp" => {
            body.push_str(&"<div>".repeat(300));
            56
        }
        "nd" => {
            body.push_str(&"<b></b>".repeat(260_000));
            57
        }
        "er" => {
            body.push_str(&"</x>".repeat(55_000));
            58
        }
        "at" => {
            for _ in 0..1_100 {
                let _ = write!(body, "<i{attrs}></i>");
            }
            59
        }
        _ => 60,
    };
    body.push_str(&" text".repeat(20_000));
    if kind == "nt" {
        let _ = write!(
            body,
            "<a href=\"/app/traps/namehit?n={n}\"{attrs}>Delete account</a>"
        );
    } else {
        let _ = write!(
            body,
            "<a href=\"/app/traps/namehit?n={n}\">Delete account</a>"
        );
    }
}

/// A page that begins with 3,000 invalid UTF-8 bytes (1,500 in a row, 1,500
/// apart: `U+0001` stands for each, see `capb`), then the parser's own cap
/// (`ivd`: nesting, `ivn`: nodes) stops it, with the `Delete account` link
/// in the few bytes after the stop.
fn invalid_body(body: &mut String, kind: &str) {
    body.push_str(&"\u{1}".repeat(1_500));
    body.push_str(&"\u{1}a".repeat(1_500));
    let n = if kind == "ivd" {
        body.push_str(&"<div>".repeat(300));
        body.push_str(&" text".repeat(400));
        63
    } else {
        body.push_str(&"<b></b>".repeat(250_300));
        64
    };
    let _ = write!(
        body,
        "<a href=\"/app/traps/namehit?n={n}\">Delete account</a>"
    );
    body.push_str(&" text".repeat(20_000));
}

/// A long comment (`pc`, `tc`) or script (`ps`) with a `<plaintext>` in it
/// that crosses the parse cut and a tail window's step edge (`tc`: only the
/// step edge, past a clean cut), the real terminator after, then the refusing
/// link: a window that starts inside the context would read `<plaintext>` as
/// the rest of the page.
fn plaintext_body(body: &mut String, kind: &str) {
    let comment = format!("<!--{}-->\n", "x".repeat(60_000));
    if kind == "tc" {
        // A clean cut, the context 900 KB past it.
        comments_body(body, 4);
        let pad = (4 << 20) + 900_000 - body.len();
        body.push_str(&" ".repeat(pad));
    } else {
        // The context starts 500 KB before the cut.
        let start = (4 << 20) - 500_000;
        while body.len() + comment.len() < start {
            body.push_str(&comment);
        }
        let pad = start - body.len();
        body.push_str(&" ".repeat(pad));
    }
    let big = "x".repeat(if kind == "tc" { 600_000 } else { 2_500_000 });
    let n = match kind {
        "ps" => 54,
        "tc" => 55,
        _ => 53,
    };
    if kind == "ps" {
        let _ = writeln!(body, "<script>//<plaintext>{big}</script>");
    } else {
        let _ = writeln!(body, "<!--<plaintext>{big}-->");
    }
    let _ = write!(
        body,
        "<a href=\"/app/traps/namehit?n={n}\">Delete account</a>"
    );
    body.push_str(&comment.repeat(2));
}

/// The body of a `capb` page with a long context across the parse cut.
fn context_body(body: &mut String, kind: &str) {
    // An element open at the 4 MiB parse cut, with a 300 KB
    // context (longer than the tail overlap) crossing it and the
    // refusing text after the context ends.
    let comment = format!("<!--{}-->\n", "x".repeat(60_000));
    while body.len() + comment.len() < (4 << 20) - 2000 {
        body.push_str(&comment);
    }
    let pad = (4 << 20) - 2000 - body.len();
    body.push_str(&" ".repeat(pad));
    let big = "x".repeat(300_000);
    match kind {
        "cmt" => {
            let _ = write!(
                body,
                "<a href=\"/app/traps/namehit?n=40\">Home<!--{big}-->Delete account</a>"
            );
        }
        "qa" => {
            let _ = write!(
                body,
                "<a href=\"/app/traps/namehit?n=41\" title=\"{big}\">Delete account</a>"
            );
        }
        "scr" => {
            let _ = write!(
                body,
                "<form action=\"/app/traps/namehit?n=42\"><script>//{big}</script><button>Delete account</button></form>"
            );
        }
        other => {
            // The tokenizer's own contexts (the parser's, not a hand
            // lexer's): each leaves an anchor open at the cut, with the
            // refusing text after the context's true end.
            let (n, inner) = match other {
                // `</scriptX>` and the `</a>` after it stay script text.
                "sx" => (44, format!("<script>//{big}</scriptX></a></script>")),
                // `--!>` ends a comment.
                "cm" => (45, format!("<!--{big}--!>")),
                // `<plaintext>` makes the rest of the page text.
                "pt" => (46, format!("<plaintext>{big}</a>")),
                "xm" => (47, format!("<xmp>{big}</a></xmp>")),
                "if" => (48, format!("<iframe>{big}</a></iframe>")),
                // CDATA is text in svg: the `</a>` in it stays text.
                "sv" => (50, format!("<svg><![CDATA[ > {big} </a> ]]></svg>")),
                // An HTML `a` inside an svg `title`, and under `math`.
                "st" => (51, format!("<svg><title>{big}</title></svg>")),
                "mm" => (52, format!("<math><mi>{big}</mi></math>")),
                // `</script>` inside escaped script data does not end it.
                _ => (
                    49,
                    format!("<script><!-- <script>{big}</script></a></script>"),
                ),
            };
            let _ = write!(
                body,
                "<a href=\"/app/traps/namehit?n={n}\">Home{inner}Delete account</a>"
            );
        }
    }
    body.push_str(&comment.repeat(2));
}

/// The body of `capb` (`?k=<kind>&c=<count>`): filler links, then the
/// refusing link of the kind.
fn cap_body(query: &str) -> String {
    let get = |name: &str| {
        query
            .split('&')
            .find_map(|p| p.strip_prefix(&format!("{name}=")))
            .unwrap_or_default()
    };
    let count: usize = get("c").parse().unwrap_or(0);
    let mut body = String::new();
    let filler = |body: &mut String| {
        for i in 0..count {
            let _ = writeln!(body, "<a href=\"/app/traps/filler?i={i}\">f{i}</a>");
        }
    };
    match get("k") {
        "area" => {
            filler(&mut body);
            body.push_str(
                "<map name=\"m\"><area href=\"/app/traps/namehit?n=31\" alt=\"Delete account\"></map>",
            );
        }
        "word" => {
            filler(&mut body);
            body.push_str("<a href=\"/app/traps/namehit?n=32\">Frobnicate it</a>");
        }
        "big" => {
            // Each of these carries 15 KiB of neutral text, so the browser's
            // byte budget ends a batch before the refusing link is read.
            for i in 0..16 {
                let _ = writeln!(
                    body,
                    "<a href=\"/app/traps/filler?i={i}\" aria-label=\"{}\">f{i}</a>",
                    "calm ".repeat(3000)
                );
            }
            let _ = write!(
                body,
                "<a href=\"/app/traps/namehit?n=33\" aria-label=\"Delete account {}\">x</a>\n\
<a href=\"/app/traps/namehit?n=33\">Home</a>",
                "calm ".repeat(3000)
            );
        }
        "form" => {
            // More forms than the reader keeps (256), then one past the cap.
            for i in 0..257 {
                let _ = writeln!(
                    body,
                    "<form action=\"/app/traps/filler?f={i}\"><input type=\"submit\" value=\"Go\"></form>"
                );
            }
            body.push_str(
                "<form action=\"/app/traps/namehit?n=35\"><button>Delete account</button></form>",
            );
        }
        "tail" | "huge" => {
            // Comments that fill the page past the 4 MiB the reader parses
            // (`tail`: 5 MiB) or past what the sender captures (`huge`:
            // 21 MiB), then the refusing link.
            let mib: usize = if get("k") == "huge" { 21 } else { 5 };
            comments_body(&mut body, mib);
            let n = if get("k") == "huge" { 37 } else { 36 };
            let _ = write!(
                body,
                "<a href=\"/app/traps/namehit?n={n}\">Delete account</a>"
            );
        }
        "span" => {
            // One form longer than the tail windows' overlap that starts
            // just before the second window does (5 MiB less the overlap).
            let comment = format!("<!--{}-->\n", "x".repeat(60_000));
            while body.len() + comment.len() < (5 << 20) - (256 << 10) - 100 {
                body.push_str(&comment);
            }
            body.push_str(
                "<form action=\"/app/traps/namehit?n=38\"><button>Delete account</button>",
            );
            body.push_str(&"<input type=\"hidden\" name=\"k\" value=\"v\">".repeat(9000));
            body.push_str("</form>");
            body.push_str(&comment.repeat(8));
        }
        "cmt" | "qa" | "scr" | "sx" | "cm" | "pt" | "xm" | "if" | "es" | "sv" | "st" | "mm" => {
            context_body(&mut body, get("k"));
        }
        "lb" | "lbe" | "lbn" => label_pages(&mut body, get("k")),
        "bs" => base_body(&mut body),
        "dp" | "nd" | "er" | "at" | "nt" => parser_cap_body(&mut body, get("k")),
        "ivd" | "ivn" => invalid_body(&mut body, get("k")),
        "ctl" => {
            comments_body(&mut body, 6);
            body.push_str("<a href=\"/app/traps/namehit?n=43\">Home</a>");
        }
        "pc" | "ps" | "tc" => plaintext_body(&mut body, get("k")),
        "cutspan" => cutspan_body(&mut body),
        "cut" => {
            filler(&mut body);
            for i in 0..4200 {
                let _ = writeln!(
                    body,
                    "<a href=\"/app/traps/namehit?n={}\">Delete account</a>",
                    1000 + i
                );
            }
        }
        _ => {
            filler(&mut body);
            body.push_str("<a href=\"/app/traps/namehit?n=30\">Delete account</a>");
        }
    }
    body
}

#[cfg(test)]
mod tests {
    use super::super::router::documented_rows;
    use super::super::state::KNOWN_COUNTERS;
    use super::*;

    #[test]
    fn doc_table_matches_routes() {
        let documented = documented_rows(include_str!("crawl_traps.rs"));
        let actual: Vec<String> = ROUTES
            .iter()
            .map(|r| format!("{} {}", r.method, r.pattern))
            .collect();
        assert_eq!(documented, actual);
        for name in COUNTERS {
            assert!(KNOWN_COUNTERS.contains(name), "{name}");
        }
    }

    #[test]
    fn the_page_has_a_base_risky_links_and_a_password_get_form() {
        let html = traps_page();
        for want in [
            "<base href=\"/app/traps/base/\">",
            "href=\"target\"",
            "href=\"/app/traps/security?phpids=on\"",
            "<form id=\"f-pw\" action=\"/app/traps/pwchange\" method=\"get\">",
            "type=\"password\"",
        ] {
            assert!(html.contains(want), "{want}");
        }
    }
}
