# Crawl

Crawl discovers links over HTTP or in a browser. Browser crawl can use stored
session cookies or origin-bound headers and stops at logout. Captured flows
populate the site map and parameter inventory.

```sh
teapot guide crawl
teapot guide sitemap
```

To load one page as a user and see what its scripts call, rather than
crawl, see [Browser visit](browser-visit.md).

## Links the crawl does not follow

A crawl follows links, so it can log the session out or change the target
mid-crawl. Both crawls (HTTP and browser) skip a link or form that looks
state-changing. The rule is small and fixed:

| Rule (as listed) | What matches |
|---|---|
| a word of the avoid list, e.g. `logout`, `delete`, `remove`, `destroy`, `reset`, `cancel`, `pay`, `checkout` | the path, the query names and values, the link text, or a form's action, name or submit value; whole words, not substrings (`delete` matches `/user/delete` and `deleteAccount`, not `deleted`) |
| the action verb, e.g. `disable`, `enable`, `clear`, `lock` | a query like `?action=disable` (names `action`, `do`, `cmd`, `command`, `op`, `operation`, `task`) |
| `setting` | a query or form field named `security`, `securitylevel`, `seclev`, `phpids` (DVWA's `security.php?phpids=on` and its level setter) |
| `flag-value` | a query value of `on`, `off`, `enable`, `disable`, `enabled`, `disabled` (`?debug=off`) |
| `password-form` | a form with a password control now (read live, whatever its name), or a request with a password-like parameter or field name (a password change sent in the URL) |

`[crawl] avoid = [...]` adds words to the list; it never replaces it. A
skipped link is never requested. The crawl result lists each one with the
rule that matched and the page it was on (`avoided`, with the exact count in
`avoided_count`; `crawl status` shows them).

The rules read the whole URL. A URL kept to show (an avoided or skipped
link, the page it was on, a route, a redirect, a request the wire check
refused, a page of the browser crawl) is recorded first and cut after, to
512 bytes in the result: user information is removed, and the values of
sensitive query, fragment and path parameters (`token=`, `#access_token=`,
`;jsessionid=`) are masked. A cut never leaves part of a credential. A
route's selector (`route <URL>`) holds its URL the same way.

Page text kept to show is treated the same way: a link's text, a button's
or element's label, an element's selector, a JSON key path, a refused
request and a browser error. The text goes through the message recorder
whole (secret formats, `name=value` pairs under a sensitive name, credential
header values and URLs in it), then it is cut. A selector is read with its
CSS escapes decoded, and each quoted value in it is recorded on its own, so
`a[href="http://bob:pw@h/?token=..."]` keeps no credential. A label that
reached the crawl already cut (longer than the matcher reads) cannot be
recorded, so it reads `[withheld: cut before it was recorded]`. The avoid
rules still read the raw text.

A result written this way carries `evidence_version: 3`. A result from an
older teapot cut its URLs before it removed anything, or kept page text as
it came, so a cut can hold part of a credential that can no longer be
found. Teapot does not show that text: each such URL, label, selector and
refused request reads `[withheld: evidence from an older teapot]`, and
`legacy_evidence_withheld` gives the count. The counts and rules stay.

### The browser crawl's wire check

The browser crawl also checks what is sent, on its own proxy, whoever asked
(a form, a script's `fetch`) and after every script that ran. Page script can
change a form after the crawler read it, so only the wire sees the final
request. Refused requests are listed with `source: "boundary"` and a rule:

| Rule | What it stops |
|---|---|
| `post-form` | any request but `GET`, `HEAD` and `OPTIONS` (a script's `POST`, `PUT`, `DELETE`), unless the crawl submits `POST` forms; `--include-destructive` does not change this |
| `form-changed` | with `--forms all`, a `POST` that is not exactly a form submission the crawler approved: a value, a field, the action or the encoding changed after the crawler read the form, or a replay |
| `form-too-large` | a form body too large to read, or one that was streamed |
| `url-too-long` | a path, query or fragment longer than the matcher reads (16 KiB) |
| `url-too-complex` | a URL part with more words than the matcher reads (2,048): a word past the cut would go unexamined, so the request is refused. Every matcher answer other than "clean" refuses: the HTTP frontier, the browser vetting, the wire check and the GET-form builder all get `url-too-long` and `url-too-complex` from the matcher itself |

With `--forms all` the crawler, right before it submits a form, reads the
live form and refuses it for a password control, a file, an encoding but
urlencoded or multipart, or a state-changing action, name or value; otherwise
it records the exact `POST` (action URL, ordered `name=value` entries) as
approved. The refusals also include `form-file` and `form-encoding`. The wire lets through only a navigation to a page or frame that
matches an approval, and uses it up.

`teapot crawl start --include-destructive` turns every one of these rules off
and requests those links and forms too. It changes state on the target and
can end the session, so off a terminal it needs `--yes`.

## Base URL

Relative links and form actions are resolved against the page's first
`<base href>`, as a browser does. Only an `http` or `https` base counts; a
later `<base>`, an `ftp:` or `data:` base, or one that does not parse is
ignored and the page's own URL is the base.

A body read in parts resolves every part against that one base. A part past the parsed head never finds a base of its own: a `<base>` element in it makes the page's link evidence incomplete (`link-evidence-incomplete`).

A `GET` form is never submitted by the page. The crawler reads the live form after its own fills, applies the same refusals (password control by live type, file, state-changing name or value), and otherwise builds the URL itself (action plus the ordered `name=value` pairs) and navigates to it. No submit handler runs, so a handler cannot add a control. A page's own script-driven `GET` requests are ordinary requests under the wire rules above.

Every form, `GET` and `POST`, is judged by one matcher over its names and values (hidden ones too) and over the urlencoded view of all pairs, unless `--include-destructive` is set: avoid words, action verbs (`action=disable`), flag values (`mode=off`) and setting names. The HTTP frontier checks it before it queues the form; the browser crawl checks it before it approves or navigates.

### What the avoid list reads

The avoid matcher never judges text that was cut on the way, and both crawlers read one defined set of label sources, completely. For a link, a button or a form control the matcher reads, joined with ` | ` so that words from two sources never fuse:

- `aria-label`;
- every id of `aria-labelledby`, each resolved to that element's text;
- every associated `<label>` (the browser's `el.labels`; on HTTP `label[for=id]` and a wrapping label, for a labelable control);
- the element's own text content;
- every descendant `img[alt]`;
- `title`, `alt`, `name` and `id`;
- `value` of a button input and `placeholder` of a text control, and the `value` of a `<button>`.

There is one budget, the matcher's own 16 KiB for the joined text (and caps on the nodes, ids, labels and images read). Reaching it is a cut: `label-too-long`, refused before a link is queued or an element is clicked or submitted. An `aria-labelledby` id that names no element is `label-unresolved`, refused the same way. A cut address or form action is `url-too-long`. A word found always wins over these. The HTTP crawl builds its id and label lookup once per document. A form's static text is read the same way; a form cut by it is not submitted, but the links and buttons inside it are judged one by one with their own labels, so a page-wide form wrapper stays crawlable and only its submission fails closed. `label-too-long` and `label-unresolved` are listed in `avoided` and counted with the other avoid rules. The HTTP crawl judges links, and the submit, image and plain buttons of a form; a form's own static text is not read there. The cost: an element with more than 16 KiB of text, or a reference to nothing, is never tried under the default avoid list.

### A destination is refused if any occurrence of it is

Every occurrence of a destination is judged before the crawl deduplicates it. A link repeated on a page, an `<area>` repeat, a `#fragment` variant and a hash-less repeat all count as one destination, as the frontier keys it, and the destination is refused if ANY occurrence matches an avoid word, is cut (`label-too-long`) or has an unresolved label reference (`label-unresolved`). The HTTP extractor merges the text of every repeat into the first link; the browser driver merges the labels of every repeat of an address into its route. A refused destination is remembered for the whole crawl: it is not queued from another page where its label is neutral, one queued earlier is taken back if it is not yet sent (one already sent cannot be), and in browser mode the state boundary refuses any request for it. A hash route (`#/path`) is a client-side destination of its own and is not remembered crawl-wide, but it is refused page-wide: if any occurrence of it, in any route batch, is refused, every kept or queued occurrence is dropped before states are explored. A submit-capable control (a button, or an `input` of type `submit` or `image`) whose form cannot be represented (no selector, a selector over 512 bytes, or the form dropped by a cap) is never clicked; it is listed as avoided with the rule `unresolved-form-owner`. The memory is bounded and fails closed. The frontier remembers at most `max_seen` refused destinations (the limit at which it stops admitting requests anyway); a refusal that does not fit is still applied to its own occurrence and to anything queued, and from then on the frontier admits no new destination (`memory-full`). The browser boundary remembers 4,096; past that it refuses every safe request (`refusals-full`). A refusal is never forgotten into a pass. In the browser crawl, `<area>` links are read as routes too, and a refused route no listed element explains is listed in the avoided records with a `route <address>` selector. The cost: a destination that one link on one page labels `Delete` is not followed from any other page either.

### A cap limits what is kept, never what is judged

Every link of a page is judged, past the caps too. The HTTP reader keeps the first 10,000 links of a page, but it goes on over every later `a` and `area` with the avoid matcher and keeps only the refused destinations (up to 4,096 a page): they are refused crawl-wide like any other (queued copies are taken back, later pages cannot queue them), listed in `avoided`, and counted in `cut.link_refusals`. The browser reads a page's links in batches (500 routes or 200 kB each, up to 64 batches), so a large label that fills one batch never hides a later benign repeat; each link of every batch is judged and the neutral ones are kept only up to 500.

If the judging itself is cut (more than 4,096 refused destinations past the cap on one page, a browser reading that fails or needs more than 64 batches), the page's link evidence is incomplete and the crawl fails closed: it stops with reason `link-evidence-incomplete` (`cut.link_evidence_incomplete`), what is queued and not yet sent is withdrawn, and the browser crawl's state boundary refuses every later safe request with the same rule. Only a hostile page reaches it. The same holds for forms and for the body. Forms past the form cap (256) are built, judged as a kept form is (the submission and the action's own address), and only the refused ones are kept, in the same list. The part of an HTML body past the 4 MiB the parser reads is judged too: the crawl decodes up to 64 MiB, and the rest goes through overlapping 1 MiB windows (256 KiB of overlap), each parsed alone with nothing kept but refusals. An id or label a window does not hold counts as unresolved there, which refuses: a cost on pages past 4 MiB. Each of those reads starts in the tokenizer's Data state, so the chain is checked: the one lexer is html5ever's own tokenizer with the raw-text switches the tree builder makes (scripting off), and a read is only trusted from a start the previous read proved to be between tokens, outside any comment, script, style, `<plaintext>`, tag, quoted value or foreign content. The parsed 4 MiB starts at the document start, which is such a place; if it ends anywhere else (inside any unterminated context, or in a trailing `<`, in foreign content) or with a `form`, `a` or `button` open, the page's link evidence is incomplete and the tail is not judged. The head is what the parser actually read: when a cap of its own (nesting 256, 250,000 nodes, 50,000 parse errors, tags with more than 256 attributes) stopped it earlier, the tail starts a chunk (1 KiB) before the point it stopped at, so the bytes between there and 4 MiB are judged too (or the page is incomplete); a tag it turned into text for having too many attributes hid its links, so the page is incomplete. Otherwise the first window starts at that point, and each next window starts at the first place at or after the 1 MiB step where the tokenizer emitted a plain text byte as text outside raw text and foreign content (the Data state, proved by the read from the window's own proved start); a window with no such place (a long comment, script or tag covers it) makes the page incomplete, as does a `form`, `a` or `button` that began before the next start and is still open at the window's end. A destination refusal is kept per normalized URL, whatever the method or the body: it refuses every variant, queued or later, and no seed exemption outranks it (a seed is exempt only for the safe request that opens it; the refusals, a full refusal map and incomplete link evidence all come first, and once evidence is incomplete the browser crawl plans and runs nothing more). A `label` counts as an open element like `form`, `a` and `button` (its text names its control), and a `label[for]` or a control's `form` that names an id the read does not hold (its other end is in another window or across the parse cut) makes the page incomplete, so no control is queued on names that may be partial. A `<plaintext>` or an open quote inside a comment or script can therefore never hide a later link from a window that starts after it. A body the sender did not capture whole (it keeps 20 MiB of the wire) or the decoder cut at 64 MiB leaves the page's link evidence incomplete, like a cut refusal list. The browser crawl reads every form of the page in batches as a destination (its action, and the text of the form and of its buttons) and judges it as it judges a link; a form with no action adds no destination.
