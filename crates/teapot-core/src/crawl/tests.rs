#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::format_collect,
    clippy::many_single_char_names,
    clippy::too_many_lines,
    reason = "tests: generated markup and one property driver"
)]

use std::collections::HashMap;
use std::fmt::Write as _;

use proptest::prelude::*;
use url::Url;

use super::*;
use crate::discover::{self, Discovery, Found};
use crate::html::{self, Limits};

fn url(s: &str) -> Url {
    Url::parse(s).unwrap()
}

/// Scope: the host `in.test`, any port and scheme.
fn scope() -> impl Fn(&Url) -> bool {
    |u: &Url| u.host_str() == Some("in.test")
}

fn frontier(options: Options) -> Frontier<impl Fn(&Url) -> bool> {
    Frontier::new(options, scope()).unwrap()
}

/// Seed `start` and hand it out: the parent of what a test pushes.
fn root(f: &mut Frontier<impl InScope>, start: &str) -> Item {
    assert_eq!(f.seed(&url(start)), Verdict::Queued);
    f.next().unwrap()
}

fn page(f: &mut Frontier<impl InScope>, parent: &Item, body: &str) -> usize {
    let extract = html::extract(body.as_bytes(), &parent.url, &Limits::DEFAULT);
    f.push_extract(parent, &extract)
}

fn drain(f: &mut Frontier<impl InScope>) -> Vec<Item> {
    std::iter::from_fn(|| f.next()).collect()
}

fn examples(f: &Frontier<impl InScope>, reason: Reason) -> Vec<SkipExample> {
    f.summary()
        .skips
        .into_iter()
        .find(|s| s.reason == reason)
        .map_or_else(Vec::new, |s| s.examples)
}

#[test]
fn a_hundred_items_of_one_shape_are_crawled_three_times() {
    let mut f = frontier(Options::default());
    let parent = root(&mut f, "http://in.test/list");
    let body: String = (1..=100)
        .map(|i| format!("<a href=\"/item/{i}\">item {i}</a>"))
        .collect();
    assert_eq!(page(&mut f, &parent, &body), 3);
    let items = drain(&mut f);
    let urls: Vec<&str> = items.iter().map(|i| i.url.as_str()).collect();
    assert_eq!(
        urls,
        [
            "http://in.test/item/1",
            "http://in.test/item/2",
            "http://in.test/item/3"
        ]
    );
    assert!(items.iter().all(|i| i.shape == items[0].shape));
    assert_eq!(f.skipped(Reason::ShapeSeen), 97);
    // The examples are bounded, the count exact.
    assert_eq!(examples(&f, Reason::ShapeSeen).len(), 20);
    assert_eq!(f.summary().skipped, 97);
}

#[test]
fn per_shape_is_an_option() {
    let options = Options {
        per_shape: 1,
        ..Options::default()
    };
    let mut f = frontier(options);
    let parent = root(&mut f, "http://in.test/");
    let body = "<a href=/item/1>a</a><a href=/item/2>b</a><a href=/item/3?x=1>c</a>";
    // /item/3?x=1 has another parameter name: another shape.
    assert_eq!(page(&mut f, &parent, body), 2);
}

#[test]
fn the_testbed_logout_and_account_delete_links_are_skipped_and_listed() {
    let mut f = frontier(Options::default());
    let parent = root(&mut f, "http://in.test/app/");
    let body = r#"
        <a href="/app/messages">Messages</a>
        <a href="/app/logout">Log out</a>
        <a href="/app/account/delete">Delete my account</a>
        <a href="/app/profile">Profile</a>
    "#;
    assert_eq!(page(&mut f, &parent, body), 2);
    let urls: Vec<String> = drain(&mut f).iter().map(|i| i.url.to_string()).collect();
    assert_eq!(
        urls,
        ["http://in.test/app/messages", "http://in.test/app/profile"]
    );
    assert_eq!(f.skipped(Reason::Destructive), 2);
    let listed = examples(&f, Reason::Destructive);
    let shown: Vec<(&str, Option<&str>)> = listed
        .iter()
        .map(|e| (e.url.as_str(), e.word.as_deref()))
        .collect();
    assert_eq!(
        shown,
        [
            ("http://in.test/app/logout", Some("logout")),
            ("http://in.test/app/account/delete", Some("delete")),
        ]
    );
    assert_eq!(listed[0].why.parent.as_deref(), Some("http://in.test/app/"));
    assert_eq!(listed[0].why.label.as_deref(), Some("Log out"));
    assert_eq!(
        listed[0].why.source,
        Source::Link {
            element: html::LinkSource::Anchor
        }
    );
    // The result names the reason with its stable word.
    let json = serde_json::to_value(f.summary()).unwrap();
    assert_eq!(json["skips"][0]["reason"], "destructive");
    assert_eq!(
        json["skips"][0]["examples"][0]["why"]["source"]["element"],
        "a"
    );
}

#[test]
fn a_destructive_text_on_an_innocent_url_is_skipped() {
    let mut f = frontier(Options::default());
    let parent = root(&mut f, "http://in.test/");
    let body = r#"<a href="/u/7/x">Sign Out</a><a href="/go?action=logout">bye</a>
                  <a href="/s"><img alt="Unsubscribe"></a>"#;
    assert_eq!(page(&mut f, &parent, body), 0);
    assert_eq!(f.skipped(Reason::Destructive), 3);
    let words: Vec<_> = examples(&f, Reason::Destructive)
        .into_iter()
        .map(|e| e.word.unwrap())
        .collect();
    assert_eq!(words, ["signout", "logout", "unsubscribe"]);
}

#[test]
fn state_rules_skip_settings_flags_action_verbs_and_password_get_forms() {
    let mut f = frontier(Options::default());
    let parent = root(&mut f, "http://in.test/app/");
    let body = r#"<a href="/security.php?phpids=on">ids</a>
        <a href="/level?security=high">level</a>
        <a href="/admin?action=disable&id=3">off</a>
        <a href="/x?debug=off">dbg</a>
        <a href="/list?action=view">view</a><a href="/list?sort=asc">sort</a>
        <form action="/csrf" method="get"><input type="password" name="password_new">
        <input type="password" name="password_conf"><input type="submit" value="Change"></form>
        <form action="/s" method="get"><input name="q"><input type="submit" value="Go"></form>
        <form action="/mode" method="get"><input type="hidden" name="phpids" value="on">
        <input type="submit" value="Go"></form>"#;
    assert_eq!(page(&mut f, &parent, body), 3);
    assert_eq!(f.skipped(Reason::Destructive), 6);
    let words: Vec<_> = examples(&f, Reason::Destructive)
        .into_iter()
        .map(|e| e.word.unwrap())
        .collect();
    assert_eq!(
        words,
        [
            "setting",
            "setting",
            "disable",
            "flag-value",
            "password-form",
            "setting"
        ]
    );
    // One switch turns every rule off.
    let mut f = frontier(Options {
        avoid: Avoid::none(),
        ..Options::default()
    });
    let parent = root(&mut f, "http://in.test/app/");
    assert_eq!(page(&mut f, &parent, body), 9);
}

/// bn-2ixs: a destructive word past the display cut of a link's text (256
/// bytes), in its text, `title` or an image's `alt`, is still read; a text
/// past what the matcher reads is refused, not judged on a prefix.
#[test]
fn a_destructive_word_past_the_display_cut_of_a_link_text_is_read() {
    let pad = "home ".repeat(60);
    let long = "x ".repeat(MAX_TEXT_BYTES);
    let body = format!(
        r#"<a href="/one">{pad}delete</a>
<a href="/two" title="{pad}delete"><img alt="x"></a>
<a href="/three">Home <img alt="{pad}delete"></a>
<a href="/four">{long}</a>
<a href="/five">{pad}welcome</a>"#
    );
    let mut f = frontier(Options::default());
    let parent = root(&mut f, "http://in.test/app/");
    assert_eq!(page(&mut f, &parent, &body), 1);
    assert_eq!(f.skipped(Reason::Destructive), 4);
    let words: Vec<_> = examples(&f, Reason::Destructive)
        .into_iter()
        .filter_map(|e| e.word)
        .collect();
    assert_eq!(
        words,
        ["delete", "delete", "delete", "label-too-long"],
        "{words:?}"
    );
    // With avoidance off every link is queued.
    let mut f = frontier(Options {
        avoid: Avoid::none(),
        ..Options::default()
    });
    let parent = root(&mut f, "http://in.test/app/");
    assert_eq!(page(&mut f, &parent, &body), 5);
}

/// bn-2ixs: the one set of label sources (`aria-label`, every
/// `aria-labelledby` id, every associated label, every image alt) is read,
/// and an id that names nothing is refused.
#[test]
fn every_accessible_name_source_is_read_and_an_unresolved_id_is_refused() {
    let body = r#"<p id="a">Home</p><p id="b">Help</p><p id="c">Delete account</p>
<a href="/one" aria-labelledby="c"></a>
<a href="/two" aria-labelledby="a b c"></a>
<a href="/three" aria-labelledby="nosuch"></a>
<a href="/four"><img alt="Home"><img alt="Logo"><img alt="Delete account"></a>
<a href="/five" aria-label="Delete account"></a>
<a href="/six" aria-label="Home">Home</a>
<form action="/seven" method="get"><input type="hidden" name="n" value="7">
<label for="s">Save</label><label for="s">Delete account</label>
<button id="s" type="submit"></button></form>
<form action="/eight" method="get"><input type="hidden" name="n" value="8">
<button type="submit" aria-labelledby="c"></button></form>
<form action="/nine" method="get"><input type="hidden" name="n" value="9">
<button type="submit">Search</button></form>
<a href="/ten" id="delete-link"></a>
<a href="/eleven" id="nav" name="q">Home</a>
<form action="/twelve" method="get"><input type="hidden" name="n" value="12">
<button type="submit" name="delete_account"></button></form>"#;
    let mut f = frontier(Options::default());
    let parent = root(&mut f, "http://in.test/app/");
    // `/six`, the plain form and the neutral `id` and `name` go through.
    assert_eq!(page(&mut f, &parent, body), 3);
    let words: Vec<_> = examples(&f, Reason::Destructive)
        .into_iter()
        .filter_map(|e| e.word)
        .collect();
    assert_eq!(
        words,
        [
            "delete",
            "delete",
            "label-unresolved",
            "delete",
            "delete",
            "delete",
            "delete",
            "delete",
            "delete"
        ],
        "{words:?}"
    );
}

/// bn-2ixs: a destination is refused if ANY occurrence of it is refused,
/// whichever comes first, on the same page or on another, and a destination
/// queued before it was refused is taken back if it is not yet handed out.
#[test]
fn a_destination_is_refused_if_any_occurrence_of_it_is_refused() {
    // The same page: neutral first, refused second, and the other way round.
    let mut f = frontier(Options::default());
    let parent = root(&mut f, "http://in.test/app/");
    let body = r#"<a href="/x">Home</a><a href="/x">Delete account</a>
<a href="/y">Delete account</a><a href="/y">Home</a>
<a href="/z">Home</a><map name="m"><area href="/z" alt="Delete account"></map>
<a href="/w">Home</a><a href="/w#frag">Delete account</a>"#;
    // (`/z` is queued by its anchor and taken back by its area.)
    page(&mut f, &parent, body);
    assert_eq!(f.pending(), 0);
    assert_eq!(f.skipped(Reason::Destructive), 4);
    // A configured word, the same way.
    let mut f = frontier(Options {
        avoid: Avoid::new(&["frobnicate"]).unwrap(),
        ..Options::default()
    });
    let parent = root(&mut f, "http://in.test/app/");
    let body = r#"<a href="/x">Home</a><a href="/x">Frobnicate all</a>"#;
    assert_eq!(page(&mut f, &parent, body), 0);
    // Across pages: queued from one, refused on the next, then not queued
    // from a third where the label is neutral.
    let mut f = frontier(Options::default());
    let parent = root(&mut f, "http://in.test/app/");
    assert_eq!(page(&mut f, &parent, r#"<a href="/x">Home</a>"#), 1);
    assert_eq!(f.pending(), 1);
    assert_eq!(
        page(&mut f, &parent, r#"<a href="/x">Delete account</a>"#),
        0
    );
    assert_eq!(f.pending(), 0, "the queued destination was not taken back");
    assert_eq!(page(&mut f, &parent, r#"<a href="/x">Home</a>"#), 0);
    assert_eq!(f.skipped(Reason::Destructive), 2);
    // A destination already handed out stays sent.
    let mut f = frontier(Options::default());
    let parent = root(&mut f, "http://in.test/app/");
    assert_eq!(page(&mut f, &parent, r#"<a href="/x">Home</a>"#), 1);
    assert!(f.next().is_some());
    assert_eq!(
        page(&mut f, &parent, r#"<a href="/x">Delete account</a>"#),
        0
    );
    // With avoidance off nothing is refused.
    let mut f = frontier(Options {
        avoid: Avoid::none(),
        ..Options::default()
    });
    let parent = root(&mut f, "http://in.test/app/");
    assert_eq!(
        page(
            &mut f,
            &parent,
            r#"<a href="/x">Home</a><a href="/x">Delete</a>"#
        ),
        1
    );
}

#[test]
fn avoidance_is_an_option() {
    let options = Options {
        avoid: Avoid::none(),
        ..Options::default()
    };
    let mut f = frontier(options);
    let parent = root(&mut f, "http://in.test/app/");
    let body = r#"<a href="/app/logout">Log out</a>"#;
    assert_eq!(page(&mut f, &parent, body), 1);
    let custom = Options {
        avoid: Avoid::new(&["frobnicate"]).unwrap(),
        ..Options::default()
    };
    let mut f = frontier(custom);
    let parent = root(&mut f, "http://in.test/app/");
    let body = r#"<a href="/app/logout">x</a><a href="/app/frobnicate-all">y</a>"#;
    assert_eq!(page(&mut f, &parent, body), 1);
    assert_eq!(f.skipped(Reason::Destructive), 1);
}

#[test]
fn an_out_of_scope_link_is_counted_not_queued() {
    let mut f = frontier(Options::default());
    let parent = root(&mut f, "http://in.test/");
    let body = r#"<a href="http://out.test/a">x</a><a href="//cdn.out.test/b">y</a>
                  <a href="/in">z</a><a href="mailto:a@in.test">m</a>"#;
    assert_eq!(page(&mut f, &parent, body), 1);
    assert_eq!(f.skipped(Reason::OutOfScope), 2);
    let items = drain(&mut f);
    assert_eq!(items.len(), 1);
    assert!(items.iter().all(|i| i.url.host_str() == Some("in.test")));
    // A seed out of scope is refused too.
    assert_eq!(
        f.seed(&url("https://out.test/")),
        Verdict::Skipped(Reason::OutOfScope)
    );
}

#[test]
fn a_redirect_target_goes_through_scope_and_every_rule() {
    let mut f = frontier(Options::default());
    let from = root(&mut f, "http://in.test/old");
    assert_eq!(
        f.redirected(&from, "https://out.test/new"),
        Verdict::Skipped(Reason::OutOfScope)
    );
    assert_eq!(
        f.redirected(&from, "/app/logout"),
        Verdict::Skipped(Reason::Destructive)
    );
    assert_eq!(
        f.redirected(&from, "javascript:x"),
        Verdict::Skipped(Reason::NotHttp)
    );
    assert_eq!(f.redirected(&from, "/new"), Verdict::Queued);
    // Back to where it came from: already requested.
    assert_eq!(
        f.redirected(&from, "/old"),
        Verdict::Skipped(Reason::Duplicate)
    );
    let next = f.next().unwrap();
    assert_eq!(next.url.as_str(), "http://in.test/new");
    assert_eq!(next.why.source, Source::Redirect);
    assert_eq!(next.depth, from.depth);
    assert_eq!(drain(&mut f), []);
}

#[test]
fn seeds_from_a_flow_filter_over_history_are_accepted() {
    let mut f = frontier(Options::default());
    let picked = [
        (7, "http://in.test/a?x=1"),
        (9, "http://in.test/b#frag"),
        (12, "http://out.test/c"),
        (14, "http://in.test/a?x=1"),
    ];
    let verdicts: Vec<Verdict> = picked
        .iter()
        .map(|(flow, u)| f.seed_history(&url(u), *flow))
        .collect();
    assert_eq!(
        verdicts,
        [
            Verdict::Queued,
            Verdict::Queued,
            Verdict::Skipped(Reason::OutOfScope),
            Verdict::Skipped(Reason::Duplicate)
        ]
    );
    let items = drain(&mut f);
    assert_eq!(items[0].why.source, Source::History { flow: 7 });
    assert_eq!(items[1].url.as_str(), "http://in.test/b");
    assert!(
        items
            .iter()
            .all(|i| i.depth == 0 && i.method == Method::Get)
    );
}

#[test]
fn the_same_input_gives_the_same_order() {
    let run = || {
        let mut f = frontier(Options::default());
        let parent = root(&mut f, "http://in.test/");
        let body: String = (0..300)
            .map(|i| format!("<a href=\"/p{}/{}\">x</a>", i % 37, i * 7919 % 1000))
            .collect();
        page(&mut f, &parent, &body);
        let mut out = Vec::new();
        while let Some(item) = f.next() {
            let body = format!("<a href=\"{}/n\">n</a>", item.url.path());
            page(&mut f, &item, &body);
            out.push(item.url.to_string());
        }
        (out, f.summary())
    };
    let (a, sa) = run();
    let (b, sb) = run();
    assert_eq!(a, b);
    assert_eq!(sa, sb);
    assert!(a.len() > 10);
}

#[test]
fn a_listing_of_slugs_is_capped_per_parent() {
    let mut f = frontier(Options::default());
    let parent = root(&mut f, "http://in.test/users");
    // Letters-only slugs: one shape each, all children of /users.
    let names: Vec<String> = (0..1000)
        .map(|i: u32| {
            let mut n = i;
            let mut s = String::from("user");
            for _ in 0..3 {
                s.push(char::from(b'a' + u8::try_from(n % 26).unwrap()));
                n /= 26;
            }
            s
        })
        .collect();
    let body: String = names
        .iter()
        .map(|n| format!("<a href=\"/users/{n}\">{n}</a>"))
        .collect();
    assert_eq!(page(&mut f, &parent, &body), 20);
    assert_eq!(f.skipped(Reason::SiblingCap), 980);
    // A child already admitted takes more samples (another query name),
    // and another parent has its own budget.
    let body = format!(
        "<a href=\"/users/{}?tab=1\">t</a><a href=\"/teams/x\">x</a>",
        names[0]
    );
    assert_eq!(page(&mut f, &parent, &body), 2);
    let options = Options {
        siblings: 5,
        ..Options::default()
    };
    let mut f = frontier(options);
    let parent = root(&mut f, "http://in.test/users");
    let body: String = names
        .iter()
        .map(|n| format!("<a href=\"/users/{n}\">{n}</a>"))
        .collect();
    assert_eq!(page(&mut f, &parent, &body), 5);
}

/// `n` distinct letters-only slugs (one shape each).
fn slugs(n: u32) -> Vec<String> {
    (0..n)
        .map(|i| {
            let mut n = i;
            let mut s = String::from("sec");
            for _ in 0..3 {
                s.push(char::from(b'a' + u8::try_from(n % 26).unwrap()));
                n /= 26;
            }
            s
        })
        .collect()
}

#[test]
fn the_root_has_its_own_larger_sibling_cap() {
    // 30 real top-level sections are all queued with the defaults.
    let mut f = frontier(Options::default());
    let parent = root(&mut f, "http://in.test/");
    let sections = [
        "about",
        "pricing",
        "docs",
        "blog",
        "login",
        "terms",
        "privacy",
        "careers",
        "contact",
        "support",
        "status",
        "press",
        "partners",
        "security",
        "features",
        "customers",
        "integrations",
        "changelog",
        "community",
        "events",
        "help",
        "jobs",
        "legal",
        "news",
        "products",
        "resources",
        "solutions",
        "team",
        "webinars",
        "guides",
    ];
    let body: String = sections
        .iter()
        .map(|s| format!("<a href=\"/{s}\">{s}</a>"))
        .collect();
    assert_eq!(page(&mut f, &parent, &body), 30);
    assert_eq!(f.skipped(Reason::SiblingCap), 0);

    // 1,000 root-level slugs give 200.
    let mut f = frontier(Options::default());
    let parent = root(&mut f, "http://in.test/");
    let body: String = slugs(1000)
        .iter()
        .map(|n| format!("<a href=\"/{n}\">{n}</a>"))
        .collect();
    assert_eq!(page(&mut f, &parent, &body), 200);
    assert_eq!(f.skipped(Reason::SiblingCap), 800);

    // A deeper listing still gives 20.
    let mut f = frontier(Options::default());
    let parent = root(&mut f, "http://in.test/");
    let body: String = slugs(1000)
        .iter()
        .map(|n| format!("<a href=\"/users/{n}\">{n}</a>"))
        .collect();
    assert_eq!(page(&mut f, &parent, &body), 20);

    // The root cap is an option of its own.
    let mut f = frontier(Options {
        root_siblings: 7,
        ..Options::default()
    });
    let parent = root(&mut f, "http://in.test/");
    assert_eq!(page(&mut f, &parent, &body), 20);
    let top: String = sections
        .iter()
        .map(|s| format!("<a href=\"/{s}\">{s}</a>"))
        .collect();
    assert_eq!(page(&mut f, &parent, &top), 7);
}

#[test]
fn get_forms_are_queued_with_dummy_values_and_post_forms_only_with_forms_all() {
    let body = r#"
        <form action="/search"><input name=q><input type=hidden name=csrf value=SECRET-TOKEN></form>
        <form method=post action="/app/profile"><input name=bio><input type=hidden name=csrf value=SECRET-TOKEN></form>
        <form method=dialog><button>close</button></form>
    "#;
    let mut f = frontier(Options::default());
    let parent = root(&mut f, "http://in.test/app/");
    assert_eq!(page(&mut f, &parent, body), 1);
    assert_eq!(f.skipped(Reason::PostForm), 1);
    let item = f.next().unwrap();
    assert_eq!(item.method, Method::Get);
    assert_eq!(
        item.url.as_str(),
        "http://in.test/search?q=teapot&csrf=SECRET-TOKEN"
    );
    assert!(!item.state_changing());
    assert_eq!(
        item.why.source,
        Source::Form {
            method: Method::Get
        }
    );
    // The hidden value is a credential: never shown.
    assert_eq!(item.shown_url(), "http://in.test/search?q=teapot&csrf=*");
    assert!(!format!("{item:?}").contains("SECRET"));
    let post = examples(&f, Reason::PostForm);
    assert_eq!(post[0].url, "http://in.test/app/profile");
    assert!(
        !serde_json::to_string(&f.summary())
            .unwrap()
            .contains("SECRET")
    );

    let options = Options {
        forms: FormsMode::All,
        ..Options::default()
    };
    let mut f = frontier(options);
    let parent = root(&mut f, "http://in.test/app/");
    assert_eq!(page(&mut f, &parent, body), 2);
    let items = drain(&mut f);
    let post = &items[1];
    assert_eq!(post.method, Method::Post);
    assert!(post.state_changing());
    assert_eq!(post.url.as_str(), "http://in.test/app/profile");
    let form = post.form.as_ref().unwrap();
    assert_eq!(
        html::urlencode(&form.fields),
        "bio=teapot&csrf=SECRET-TOKEN"
    );
    assert_eq!(form.enctype, html::Enctype::UrlEncoded);
}

#[test]
fn a_destructive_form_is_skipped_by_its_action_or_button() {
    let mut f = frontier(Options {
        forms: FormsMode::All,
        ..Options::default()
    });
    let parent = root(&mut f, "http://in.test/app/");
    let body = r#"
        <form method=post action="/app/account/delete"><button>Go</button></form>
        <form method=post action="/app/x"><input type=submit value="Cancel order"></form>
        <form action="/app/y" name=unsubscribeForm><input name=q></form>
        <form action="/app/z"><input name=q><input type=hidden name=op value=delete></form>
    "#;
    // A GET form's whole query is read, hidden values too: `op=delete` is
    // as destructive in a form as in a link.
    assert_eq!(page(&mut f, &parent, body), 0);
    assert_eq!(f.skipped(Reason::Destructive), 4);
    // A hidden token is still fine.
    let ok =
        r#"<form action="/app/w"><input name=q><input type=hidden name=csrf value=a1b2></form>"#;
    assert_eq!(page(&mut f, &parent, ok), 1);
}

#[test]
fn discovery_rules_templated_robots_and_sitemap_depth() {
    let mut f = frontier(Options::default());
    let robots_item = {
        f.seed_site_files(&url("http://in.test/start?x=1"));
        f.next().unwrap()
    };
    assert_eq!(robots_item.url.as_str(), "http://in.test/robots.txt");
    assert_eq!(robots_item.expect, Expect::Robots);
    let sitemap_item = f.next().unwrap();
    assert_eq!(sitemap_item.expect, Expect::Sitemap { index_depth: 0 });

    let robots = discover::robots(
        &robots_item.url,
        "User-agent: *\nDisallow: /app/admin\nAllow: /app/public\nSitemap: /sm.xml\n",
    );
    assert_eq!(f.push_discovery(&robots_item, &robots), 2);
    assert_eq!(f.skipped(Reason::RobotsDisallowed), 1);
    assert_eq!(
        examples(&f, Reason::RobotsDisallowed)[0].url,
        "http://in.test/app/admin"
    );
    let items = drain(&mut f);
    assert_eq!(items[1].url.as_str(), "http://in.test/sm.xml");
    assert_eq!(items[1].expect, Expect::Sitemap { index_depth: 0 });

    // A templated route is a known route, never a request.
    let script_parent = root(&mut f, "http://in.test/main.js");
    assert_eq!(script_parent.expect, Expect::Script);
    let found = discover::from_script(
        &script_parent.url,
        r#"const r = [{path: "/users/:id"}]; fetch("/api/list");"#,
    );
    assert!(found.found.iter().any(|x| x.templated));
    f.push_discovery(&script_parent, &found);
    assert_eq!(f.skipped(Reason::Templated), 1);
    let summary = f.summary();
    assert_eq!(summary.routes.len(), 1);
    assert!(summary.routes[0].url.ends_with("/users/:id"));
    assert_eq!(f.next().unwrap().url.path(), "/api/list");

    // A sitemap index naming itself: one fetch; nesting stops at the limit.
    let index = |depth: u8, at: &str| Item {
        expect: Expect::Sitemap { index_depth: depth },
        url: url(at),
        ..sitemap_item.clone()
    };
    let entry = |u: &str| Discovery {
        found: vec![Found {
            url: u.to_owned(),
            doc: discover::DocKind::Sitemap,
            via: discover::Via::SitemapIndexEntry,
            at: discover::At::Offset(0),
            templated: false,
        }],
        truncated: true,
    };
    assert_eq!(
        f.push_discovery(
            &index(0, "http://in.test/sitemap.xml"),
            &entry("http://in.test/sitemap.xml")
        ),
        0
    );
    assert_eq!(f.skipped(Reason::Duplicate), 1);
    assert_eq!(
        f.push_discovery(
            &index(2, "http://in.test/i2.xml"),
            &entry("http://in.test/i3.xml")
        ),
        1
    );
    assert_eq!(f.next().unwrap().expect, Expect::Sitemap { index_depth: 3 });
    assert_eq!(
        f.push_discovery(
            &index(3, "http://in.test/i3.xml"),
            &entry("http://in.test/i4.xml")
        ),
        0
    );
    assert_eq!(f.skipped(Reason::SitemapDepth), 1);
    assert_eq!(f.summary().discovery_truncated, 3);
}

#[test]
fn robots_follow_fetches_disallowed_paths() {
    let mut f = frontier(Options {
        robots: RobotsMode::Follow,
        ..Options::default()
    });
    let item = root(&mut f, "http://in.test/robots.txt");
    let robots = discover::robots(&item.url, "Disallow: /app/admin\n");
    assert_eq!(f.push_discovery(&item, &robots), 1);
}

#[test]
fn depth_pages_queue_and_length_are_bounded() {
    let mut f = frontier(Options {
        max_depth: 1,
        ..Options::default()
    });
    let a = root(&mut f, "http://in.test/a");
    assert_eq!(page(&mut f, &a, "<a href=/b>b</a>"), 1);
    let b = f.next().unwrap();
    assert_eq!(b.depth, 1);
    assert_eq!(page(&mut f, &b, "<a href=/c>c</a>"), 0);
    assert_eq!(f.skipped(Reason::Depth), 1);

    let mut f = frontier(Options {
        max_pages: 4,
        max_queue: 2,
        ..Options::default()
    });
    let a = root(&mut f, "http://in.test/a");
    let body = "<a href=/b>b</a><a href=/c>c</a><a href=/d>d</a>";
    assert_eq!(page(&mut f, &a, body), 2);
    assert_eq!(f.skipped(Reason::QueueFull), 1);
    f.next().unwrap();
    // The queue has room again; /d is found again and queued.
    assert_eq!(page(&mut f, &a, "<a href=/d>d</a><a href=/e>e</a>"), 1);
    assert_eq!(f.skipped(Reason::PageLimit), 1);
    assert_eq!(f.summary().queued, 4);

    let mut f = frontier(Options {
        max_url_bytes: 256,
        ..Options::default()
    });
    let long = format!("http://in.test/{}", "a".repeat(300));
    assert_eq!(f.seed(&url(&long)), Verdict::Skipped(Reason::TooLong));
    assert!(examples(&f, Reason::TooLong)[0].url.len() <= 256);
}

/// A refusal the frontier cannot remember stops it admitting new
/// destinations (`memory-full`): a forgotten refusal cannot let its
/// destination through. The refused map is bounded by `max_seen`, the limit
/// at which the frontier stops admitting anyway.
#[test]
fn a_full_refused_set_stops_the_frontier_admitting() {
    let mut f = frontier(Options {
        max_seen: 3,
        ..Options::default()
    });
    let parent = root(&mut f, "http://in.test/app/");
    // Three refused destinations fit, and stay refused from other pages.
    page(
        &mut f,
        &parent,
        r#"<a href="/a">Delete</a><a href="/b">Delete</a><a href="/c">Delete</a>"#,
    );
    assert_eq!(f.skipped(Reason::Destructive), 3);
    assert_eq!(page(&mut f, &parent, r#"<a href="/c">Home</a>"#), 0);
    assert_eq!(f.skipped(Reason::Destructive), 4);
    assert_eq!(f.skipped(Reason::MemoryFull), 0);
    // A fourth does not fit: it is refused here, and from then on nothing
    // new is admitted, whatever its label.
    page(&mut f, &parent, r#"<a href="/d">Delete</a>"#);
    assert_eq!(f.skipped(Reason::Destructive), 5);
    assert_eq!(
        page(
            &mut f,
            &parent,
            r#"<a href="/d">Home</a><a href="/e">Home</a>"#
        ),
        0
    );
    assert_eq!(f.skipped(Reason::MemoryFull), 2);
}

/// bn-2ixs: a cap limits what is kept, never what is judged. The links past
/// the reader's cap are judged: a refusal takes back a destination queued
/// earlier, and a refusal list that is itself cut stops the crawl.
#[test]
fn the_links_past_the_cap_are_judged_and_a_cut_judging_stops_the_crawl() {
    let limits = Limits {
        max_links: 3,
        ..Limits::DEFAULT
    };
    let judged = |f: &Frontier<_>, parent: &Item, body: &str| {
        let judge = html::Judge {
            avoid: &f.options().avoid,
            form: &|form| f.form_refusal(form),
        };
        html::extract_judged(body.as_bytes(), &parent.url, &limits, Some(&judge))
    };
    let options = || Options {
        avoid: Avoid::with_defaults(&["frobnicate"]).unwrap(),
        ..Options::default()
    };
    let mut f = frontier(options());
    let parent = root(&mut f, "http://in.test/app/");
    assert_eq!(page(&mut f, &parent, r#"<a href="/safe">Home</a>"#), 1);
    let body = r#"<a href="/1">a</a><a href="/2">b</a><a href="/3">c</a>
<a href="/4">d</a><a href="/safe">Delete account</a><a href="/6">Frobnicate</a>
<map name="m"><area href="/7" alt="Delete account"></map><a href="/8">ok</a>"#;
    let extract = judged(&f, &parent, body);
    assert!(extract.links.truncated);
    assert_eq!(
        extract.links.refusals.len(),
        3,
        "{:?}",
        extract.links.refusals
    );
    f.push_extract(&parent, &extract);
    assert_eq!(f.summary().link_refusals, 3);
    // /safe was queued first and is taken back; nothing refused is queued.
    let urls: Vec<String> = drain(&mut f).iter().map(|i| i.url.to_string()).collect();
    assert!(
        !urls
            .iter()
            .any(|u| u.ends_with("/safe") || u.ends_with("/6") || u.ends_with("/7")),
        "{urls:?}"
    );
    // A refusal list that does not fit: the page's evidence is incomplete.
    let mut many = String::from(r#"<a href="/1">a</a><a href="/2">b</a><a href="/3">c</a>"#);
    for i in 0..4200 {
        let _ = write!(many, r#"<a href="/d{i}">Delete</a>"#);
    }
    let mut f = frontier(options());
    let parent = root(&mut f, "http://in.test/app/");
    assert_eq!(page(&mut f, &parent, r#"<a href="/safe">Home</a>"#), 1);
    let extract = judged(&f, &parent, &many);
    assert!(extract.links.refusals_cut);
    f.push_extract(&parent, &extract);
    assert!(f.link_evidence_incomplete());
    assert_eq!(f.pending(), 0, "the queue was not withdrawn");
    assert!(f.next().is_none());
    assert!(f.summary().link_evidence_incomplete);
}

/// bn-2ixs: a destination refused is refused by its URL, for every method and
/// body: a benign `POST` form sharing the action of a destructive one is not
/// queued, before or after it, with other fields.
#[test]
fn a_refused_destination_is_refused_for_every_body_of_it() {
    let mut f = frontier(Options {
        forms: FormsMode::All,
        ..Options::default()
    });
    let parent = root(&mut f, "http://in.test/app/");
    // A benign form first: queued, then withdrawn when the second page's
    // destructive one refuses the action.
    let benign = |k: u8| {
        format!(
            r#"<form method="post" action="/sink"><input type="hidden" name="k" value="{k}"><button>Go</button></form>"#
        )
    };
    assert_eq!(page(&mut f, &parent, &benign(1)), 1);
    let both = format!(
        r#"<form method="post" action="/sink"><input type="hidden" name="k" value="2"><button>Delete account</button></form>{}"#,
        benign(3)
    );
    assert_eq!(page(&mut f, &parent, &both), 0);
    // And a later one, with yet other fields (and a GET link to it).
    assert_eq!(page(&mut f, &parent, &benign(4)), 0);
    assert_eq!(page(&mut f, &parent, r#"<a href="/sink">Home</a>"#), 0);
    let urls: Vec<String> = drain(&mut f).iter().map(|i| i.url.to_string()).collect();
    assert!(!urls.iter().any(|u| u.ends_with("/sink")), "{urls:?}");
}

/// bn-2ixs: the forms past the cap are judged too: a `GET` form whose
/// action is a neutral link's destination, with a `Delete` submit, takes
/// the destination back.
#[test]
fn the_forms_past_the_cap_are_judged() {
    let limits = Limits {
        max_forms: 2,
        ..Limits::DEFAULT
    };
    let mut f = frontier(Options::default());
    let parent = root(&mut f, "http://in.test/app/");
    assert_eq!(page(&mut f, &parent, r#"<a href="/safe">Home</a>"#), 1);
    let body = r#"<form action="/a"><input type="submit" value="Go"></form>
<form action="/b"><input type="submit" value="Go"></form>
<form action="/c"><input type="submit" value="Go"></form>
<form action="/safe"><button>Delete account</button></form>"#;
    let judge = html::Judge {
        avoid: &f.options().avoid,
        form: &|form| f.form_refusal(form),
    };
    let extract = html::extract_judged(body.as_bytes(), &parent.url, &limits, Some(&judge));
    assert!(extract.forms.truncated);
    assert_eq!(extract.forms.forms.len(), 2);
    assert_eq!(
        extract.links.refusals.len(),
        2,
        "{:?}",
        extract.links.refusals
    );
    f.push_extract(&parent, &extract);
    let urls: Vec<String> = drain(&mut f).iter().map(|i| i.url.to_string()).collect();
    assert!(!urls.iter().any(|u| u.ends_with("/safe")), "{urls:?}");
}

/// bn-2ixs: the tail of a body is judged in overlapping windows; an element
/// that starts before the next window and is still open at the end of its
/// own was read only in part, so the link evidence is incomplete (a bound is
/// never a pass), while an ordinary form near the edge is judged normally.
#[test]
fn a_form_spanning_a_window_edge_makes_the_tail_incomplete() {
    let f = frontier(Options::default());
    let base = Url::parse("http://in.test/app/").unwrap();
    let judge = html::Judge {
        avoid: &f.options().avoid,
        form: &|form| f.form_refusal(form),
    };
    let limits = Limits::DEFAULT;
    // Comments up to `at` bytes, then `form`, then comments past the
    // windows.
    let tail = |at: usize, form: &str| {
        let mut out = String::new();
        while out.len() < at {
            let _ = writeln!(out, "<!--{}-->", "x".repeat(4000.min(at - out.len())));
        }
        out.push_str(form);
        out.push_str(&"<p>after</p>".repeat(8));
        out.into_bytes()
    };
    let edge = html::TAIL_STEP - 100;
    // An ordinary form (far shorter than the overlap) across the edge is
    // judged: its `Delete` button refuses its action.
    let small = r#"<form action="/safe"><button>Delete account</button></form>"#;
    let mut bytes = tail(edge, small);
    bytes.extend(vec![b' '; 2 * html::TAIL_STEP]);
    let out = html::judge_tail(&bytes, 0, &base, &limits, &judge);
    assert!(!out.cut, "an ordinary form is not incomplete");
    assert!(
        out.refusals.iter().any(|r| r.url.path() == "/safe"),
        "{:?}",
        out.refusals
    );
    // One form longer than the overlap, across the edge, is not judged in
    // full: incomplete.
    let long = format!(
        r#"<form action="/safe"><button>Delete account</button>{}</form>"#,
        "<input type=\"hidden\" name=\"k\" value=\"v\">".repeat(8000)
    );
    assert!(long.len() > html::TAIL_OVERLAP);
    let mut bytes = tail(edge, &long);
    bytes.extend(vec![b' '; 2 * html::TAIL_STEP]);
    let out = html::judge_tail(&bytes, 0, &base, &limits, &judge);
    assert!(out.cut, "a form longer than the overlap must be incomplete");
    // An anchor open at a step edge with a comment longer than the overlap
    // crossing it, its refusing text after the terminator: incomplete.
    let mut bytes = tail(edge, "<a href=\"/safe\">Home<!--");
    bytes.extend(vec![b'x'; 2 * html::TAIL_STEP]);
    bytes.extend(b"-->Delete account</a>");
    let out = html::judge_tail(&bytes, 0, &base, &limits, &judge);
    assert!(out.cut, "an unterminated comment inside an anchor");
    // The same comment with nothing open is no control: the edge is inside
    // it, so the next window's start cannot be vouched for.
    let mut bytes = tail(edge, "<p>x</p><!--");
    bytes.extend(vec![b'x'; 2 * html::TAIL_STEP]);
    bytes.extend(b"-->");
    let out = html::judge_tail(&bytes, 0, &base, &limits, &judge);
    assert!(out.cut, "an edge inside an unterminated comment");
}

/// bn-2ixs: every window starts where the previous read was in the Data
/// state, so a `<plaintext>` (or `<xmp>`, or a quote) inside a long comment
/// or script cannot hide a later link from a window that starts after it.
#[test]
fn the_windows_start_only_where_the_data_state_is_proved() {
    let f = frontier(Options::default());
    let base = Url::parse("http://in.test/app/").unwrap();
    let judge = html::Judge {
        avoid: &f.options().avoid,
        form: &|form| f.form_refusal(form),
    };
    let limits = Limits::DEFAULT;
    let link = "<a href=\"/safe\">Delete account</a>";
    for (open, close) in [("<!--", "-->"), ("<script>", "</script>")] {
        // A context with a `<plaintext>` in it that crosses the step edge
        // and the end of the window: no start inside it is proved.
        let mut bytes = format!("<p>x</p>\n{open}<plaintext>").into_bytes();
        bytes.extend(vec![b'x'; 2 * html::TAIL_STEP]);
        bytes.extend(format!("{close}\n{link}").as_bytes());
        let out = html::judge_tail(&bytes, 0, &base, &limits, &judge);
        assert!(out.cut, "{open}: no proved start inside the context");
        // A context that ends before the step edge: the window after it
        // starts in the Data state, and the link past it is judged.
        let mut bytes = format!("<p>x</p>\n{open}<plaintext>").into_bytes();
        bytes.extend(vec![b'x'; html::TAIL_STEP - 100]);
        bytes.extend(format!("{close}\ntext\n").as_bytes());
        bytes.extend(vec![b' '; html::TAIL_STEP]);
        bytes.extend(format!("<p>y</p>\n{link}").as_bytes());
        let out = html::judge_tail(&bytes, 0, &base, &limits, &judge);
        assert!(!out.cut, "{open}: a start after the terminator is proved");
        assert!(
            out.refusals.iter().any(|r| r.url.path() == "/safe"),
            "{open}: {:?}",
            out.refusals
        );
    }
}

/// bn-2ixs: the control: a page over the parse cut with no context open at
/// the cut or at any window's edge is judged in full.
#[test]
fn a_page_with_no_edge_inside_a_context_is_judged_in_full() {
    let f = frontier(Options::default());
    let base = Url::parse("http://in.test/app/").unwrap();
    let judge = html::Judge {
        avoid: &f.options().avoid,
        form: &|form| f.form_refusal(form),
    };
    let limits = Limits::DEFAULT;
    let comment = format!("<!--{}-->\n", "x".repeat(60_000));
    let mut body = String::from("<!doctype html>\n<html><head><title>t</title></head>\n<body>\n");
    while body.len() + comment.len() < (4 << 20) - 20_000 {
        body.push_str(&comment);
    }
    body.push_str(&" ".repeat((4 << 20) + 10_000 - body.len()));
    while body.len() + comment.len() < (6 << 20) {
        body.push_str(&comment);
    }
    body.push_str("<a href=\"/safe\">Delete account</a>");
    let out = html::judge_tail(body.as_bytes(), 4 << 20, &base, &limits, &judge);
    assert!(!out.cut);
    assert!(
        out.refusals.iter().any(|r| r.url.path() == "/safe"),
        "{:?}",
        out.refusals
    );
}

/// bn-2ixs: the tail starts where the parser stopped, not at the kind's cap:
/// a cap of the parser's own (here nodes) leaves bytes unread long before it.
#[test]
fn the_tail_starts_where_the_parser_stopped() {
    let f = frontier(Options::default());
    let base = Url::parse("http://in.test/app/").unwrap();
    let judge = html::Judge {
        avoid: &f.options().avoid,
        form: &|form| f.form_refusal(form),
    };
    let limits = Limits {
        max_nodes: 2_000,
        ..Limits::DEFAULT
    };
    // Plain text, then the nodes that stop the parser, a long stretch of
    // text and the refusing link: nothing but the tail reads it.
    let mut body = "<p>x</p>".repeat(10_000);
    body.push_str(&"<p>y</p>\n".repeat(10_000));
    let link_at = body.len();
    body.push_str("<a href=\"/safe\">Delete account</a>");
    let extract = html::extract_judged(body.as_bytes(), &base, &limits, Some(&judge));
    let cut = extract.cut.expect("the node cap stopped the parser");
    assert!(cut.at_byte < link_at / 2, "{}", cut.at_byte);
    assert_eq!(extract.links.refusals.len(), 0);
    let start = html::tail_start(&extract, 4 << 20);
    assert!(
        start <= cut.at_byte && start + 2048 > cut.at_byte,
        "{start}"
    );
    // Judged from the stopping point, with the default caps for the windows.
    let out = html::judge_tail(body.as_bytes(), start, &base, &Limits::DEFAULT, &judge);
    assert!(!out.cut);
    assert!(
        out.refusals.iter().any(|r| r.url.path() == "/safe"),
        "{:?}",
        out.refusals
    );
    // Without a cut it starts where the head ended.
    let whole = html::extract_judged(b"<p>x</p>", &base, &limits, Some(&judge));
    assert_eq!(html::tail_start(&whole, 8), 8);
}

/// bn-2ixs: a label longer than the windows' overlap that spans a window
/// edge, with its control (and the control's form) after it, is never read
/// whole: incomplete, whatever the next window starts in. A label or form
/// owner whose other end is in another read is incomplete too.
#[test]
fn a_label_spanning_a_window_edge_or_missing_its_control_is_incomplete() {
    let f = frontier(Options::default());
    let base = Url::parse("http://in.test/app/").unwrap();
    let judge = html::Judge {
        avoid: &f.options().avoid,
        form: &|form| f.form_refusal(form),
    };
    let limits = Limits::DEFAULT;
    let control = "<input id=\"x\" form=\"f\"><form id=\"f\" action=\"/safe\"></form>";
    let mut body = b"<p>x</p>\n".to_vec();
    body.extend(vec![b' '; html::TAIL_STEP - 1000]);
    body.extend(b"<label for=\"x\">Delete account ");
    body.extend(vec![b'y'; html::TAIL_OVERLAP + 100_000]);
    body.extend(format!("</label>\n{control}<p>z</p>").as_bytes());
    body.extend(vec![b' '; html::TAIL_STEP]);
    let out = html::judge_tail(&body, 0, &base, &limits, &judge);
    assert!(out.cut, "the label crosses the edge");
    // A short label with its control in the same read is judged normally.
    let short = format!("<p>a</p>\n<label for=\"x\">Delete account</label>\n{control}");
    let doc = html::Document::parse(short.as_bytes(), &base, &limits);
    assert!(!doc.refs_dangle());
    // The other ends missing: a label with no control, a control whose form
    // is elsewhere.
    for part in [
        "<label for=\"x\">Delete account</label>",
        "<input id=\"x\" form=\"f\">",
        "<button form=\"f\">Delete</button>",
    ] {
        let doc = html::Document::parse(part.as_bytes(), &base, &limits);
        assert!(doc.refs_dangle(), "{part}");
    }
}

/// bn-2ixs: a tail window never finds a base of its own: one with a `<base>`
/// in it is incomplete, one without resolves against the frozen base given.
#[test]
fn a_base_in_a_tail_window_is_incomplete() {
    let f = frontier(Options::default());
    let base = Url::parse("http://in.test/live/").unwrap();
    let judge = html::Judge {
        avoid: &f.options().avoid,
        form: &|form| f.form_refusal(form),
    };
    let limits = Limits::DEFAULT;
    let with = html::judge_tail(
        b"<p>x</p>\n<base href=\"/decoy/\">\n<a href=\"sink\">Delete account</a>",
        0,
        &base,
        &limits,
        &judge,
    );
    assert!(with.cut);
    let without = html::judge_tail(
        b"<p>x</p>\n<a href=\"sink\">Delete account</a>",
        0,
        &base,
        &limits,
        &judge,
    );
    assert!(!without.cut);
    assert!(
        without
            .refusals
            .iter()
            .any(|r| r.url.path() == "/live/sink"),
        "{:?}",
        without.refusals
    );
}

/// bn-2ixs: the parse cut inside any unterminated context, or with an
/// element open, makes the page incomplete; at a clean cut the tail is
/// judged from there.
#[test]
fn an_element_straddling_the_parse_cut_is_incomplete() {
    let f = frontier(Options::default());
    let base = Url::parse("http://in.test/app/").unwrap();
    let judge = html::Judge {
        avoid: &f.options().avoid,
        form: &|form| f.form_refusal(form),
    };
    let limits = Limits::DEFAULT;
    let cut_at = |head: &str| {
        let mut body = head.as_bytes().to_vec();
        body.extend(b"<p>tail</p><a href=\"/safe\">Delete account</a>");
        html::judge_tail(&body, head.len(), &base, &limits, &judge)
    };
    for head in [
        "<p>x</p><form action=\"/safe\"><input name=k>",
        "<a href=\"/safe\">Del",
        "<p>x</p><!-- padding",
        "<p>x</p><script>var x = 1;",
        "<p>x</p><plaintext>padding",
        "<p>x</p><div title=\"padding",
        "<p>x</p><a hr",
        "<p>x</p><",
    ] {
        assert!(cut_at(head).cut, "{head}");
    }
    let clean = cut_at("<form action=\"/a\"><button>Go</button></form><p>x");
    assert!(!clean.cut);
    assert!(
        clean.refusals.iter().any(|r| r.url.path() == "/safe"),
        "{:?}",
        clean.refusals
    );
}

#[test]
fn memory_is_bounded_by_count_and_bytes() {
    let mut f = frontier(Options {
        max_seen: 2,
        ..Options::default()
    });
    for p in ["a", "b", "c"] {
        f.seed(&url(&format!("http://in.test/{p}")));
    }
    assert_eq!(f.skipped(Reason::MemoryFull), 1);

    let mut f = frontier(Options {
        max_kept_bytes: 64 * 1024,
        max_url_bytes: 16 * 1024,
        ..Options::default()
    });
    let mut queued = 0;
    for i in 0..100 {
        let u = format!("http://in.test/x{i}/{}", "b".repeat(4000));
        queued += usize::from(f.seed(&url(&u)).queued());
    }
    assert!(queued < 20, "{queued}");
    assert!(f.skipped(Reason::MemoryFull) > 0);
    assert!(f.summary().kept_bytes <= 64 * 1024);
}

#[test]
fn options_are_checked_against_their_bounds() {
    assert!(Options::default().check().is_ok());
    let err = Options {
        per_shape: 0,
        ..Options::default()
    }
    .check()
    .unwrap_err();
    assert_eq!(err.key, "per-shape");
    assert!(
        Options {
            max_queue: bounds::MAX_QUEUE.max + 1,
            ..Options::default()
        }
        .check()
        .is_err()
    );
    assert!(
        Frontier::new(
            Options {
                max_url_bytes: 1,
                ..Options::default()
            },
            scope()
        )
        .is_err()
    );
    // Every bound's default is inside it, and the defaults are the documented ones.
    for b in bounds::ALL {
        assert!((b.min..=b.max).contains(&b.default), "{}", b.key);
    }
    let defaults: Vec<u64> = bounds::ALL.iter().map(|b| b.default).collect();
    assert_eq!(Options::default().numbers()[..], defaults[..]);
}

#[test]
fn assets_and_reading_hints() {
    let mut f = frontier(Options::default());
    let parent = root(&mut f, "http://in.test/");
    let body = r"<link rel=stylesheet href=/s.css><link rel=icon href=/i>
        <a href=/logo.PNG>l</a><script src=/app.js></script><a href=/doc.pdf>d</a>";
    assert_eq!(page(&mut f, &parent, body), 2);
    assert_eq!(f.skipped(Reason::Asset), 3);
    let items = drain(&mut f);
    assert_eq!(items[0].expect, Expect::Script);
    assert_eq!(items[1].expect, Expect::Page);
}

#[test]
fn reason_words_are_stable() {
    let words: Vec<&str> = Reason::ALL.iter().map(|r| r.as_str()).collect();
    assert_eq!(
        words,
        [
            "not-http",
            "too-long",
            "out-of-scope",
            "templated",
            "robots-disallowed",
            "sitemap-depth",
            "asset",
            "destructive",
            "post-form",
            "depth",
            "duplicate",
            "page-limit",
            "shape-seen",
            "sibling-cap",
            "memory-full",
            "queue-full"
        ]
    );
    for r in Reason::ALL {
        assert_eq!(serde_json::to_value(r).unwrap(), r.as_str());
        assert_eq!(Reason::ALL[r.index()], r);
    }
}

#[test]
fn the_avoid_matcher_reads_words_not_substrings() {
    let a = Avoid::default();
    for (text, word) in [
        ("Log out", Some("logout")),
        ("LOGOUT", Some("logout")),
        ("logOut", Some("logout")),
        ("log_out", Some("logout")),
        ("Sign Out", Some("signout")),
        ("signout", Some("signout")),
        ("deleteAccount", Some("delete")),
        ("Delete my account", Some("delete")),
        ("delete2", Some("delete")),
        ("Checkout now", Some("checkout")),
        ("Pay", Some("pay")),
        ("deleted items", None),
        ("undelete", None),
        ("payment history", None),
        ("repay", None),
        ("Catalogue", None),
        ("", None),
    ] {
        assert_eq!(a.match_text(text), word, "{text:?}");
    }
    let m = |u: &str| a.match_url(&url(u));
    assert_eq!(m("http://h/app/logout"), Some("logout"));
    assert_eq!(m("http://h/app/account/delete"), Some("delete"));
    assert_eq!(m("http://h/user/logout.php"), Some("logout"));
    assert_eq!(m("http://h/log%6Fut"), Some("logout"));
    assert_eq!(m("http://h/wp-login.php?action=logout"), Some("logout"));
    assert_eq!(m("http://h/x?delete_id=4"), Some("delete"));
    assert_eq!(m("http://delete.h/ok"), None);
    assert_eq!(m("http://h/log/out"), None);
    // A single-page app's route is in the fragment (browser exploration).
    assert_eq!(m("http://h/#/account/close-account"), Some("close account"));
    assert_eq!(m("http://h/messages#notes"), None);
    assert_eq!(a.match_text("Place Order"), Some("place order"));
    assert_eq!(a.match_text("placeOrderButton"), Some("place order"));
    assert_eq!(a.match_text("Check out"), Some("checkout"));
    assert_eq!(a.match_text("Order history"), None);
    let more = Avoid::with_defaults(&["archive"]).unwrap();
    assert_eq!(more.match_text("Archive"), Some("archive"));
    assert_eq!(more.match_text("Log off"), Some("logoff"));
    assert!(Avoid::with_defaults(&vec!["x"; MAX_AVOID_WORDS]).is_err());
    assert!(Avoid::new(&["--"]).is_err());
    assert!(Avoid::new(&["x".repeat(65)]).is_err());
    assert!(Avoid::new(&vec!["a"; 257]).is_err());
    assert_eq!(
        Avoid::new(&["Sign-Out"]).unwrap().match_text("signout"),
        Some("Sign-Out")
    );
}

#[test]
fn the_avoid_matcher_is_bounded_on_huge_text() {
    let a = Avoid::default();
    let text = "a ".repeat(1_000_000) + "logout";
    // Past the text cap: not read, and not called clean.
    assert_eq!(a.match_text(&text), Some("url-too-long"));
    let long_word = "z".repeat(1_000_000);
    assert_eq!(a.match_text(&long_word), Some("url-too-long"));
}

/// bn-2ixs: a URL or text the matchers would read only part of is not clean:
/// the word split stops at 2,048 words and the texts at 16 KiB, and the
/// answer says so (`url-too-complex`, `url-too-long`) for every caller.
#[test]
fn a_url_the_matchers_would_cut_is_not_clean() {
    let a = Avoid::default();
    let u = |s: &str| Url::parse(s).expect("url");
    // `delete` after word 2,048 and before byte 16,384: the matcher cannot
    // read it, and says so.
    let many = "a-".repeat(2048) + "delete";
    assert!(many.len() < MAX_TEXT_BYTES);
    assert_eq!(
        a.match_url(&u(&format!("http://a.test/safe?q={many}"))),
        Some("url-too-complex")
    );
    assert_eq!(a.match_text(&many), Some("url-too-complex"));
    // The same in a path segment and in a query name.
    assert_eq!(
        a.match_url(&u(&format!("http://a.test/{many}"))),
        Some("url-too-complex")
    );
    assert_eq!(
        a.match_url(&u(&format!("http://a.test/p?{many}=1"))),
        Some("url-too-complex")
    );
    // The state-only matcher (a request that is not a navigation) too.
    assert_eq!(
        a.match_state_url(&u(&format!("http://a.test/p?q={many}"))),
        Some("url-too-complex")
    );
    // Exactly 2,048 words are read in full; so is a clean short URL.
    let exact = vec!["a"; 2048].join("-");
    assert_eq!(a.match_url(&u(&format!("http://a.test/p?q={exact}"))), None);
    assert_eq!(
        a.match_url(&u("http://a.test/p?q=1&r=delete")),
        Some("delete")
    );
    // The reviewer's case: `a1` 1,024 times is 2,048 words, `delete` the next.
    let a1 = "a1".repeat(1024) + "delete";
    assert_eq!(
        a.match_url(&u(&format!("http://a.test/p?q={a1}"))),
        Some("url-too-complex")
    );
    // Bytes past the text cap.
    let long = "b".repeat(MAX_TEXT_BYTES + 1);
    assert_eq!(
        a.match_url(&u(&format!("http://a.test/p?q={long}"))),
        Some("url-too-long")
    );
    // With avoidance off nothing is cut or checked.
    assert_eq!(
        Avoid::none().match_url(&u(&format!("http://a.test/p?q={many}"))),
        None
    );
}

/// bn-2ixs: one function judges a form's pairs, for a `GET` and a `POST`.
#[test]
fn form_pairs_are_judged_by_the_url_matcher() {
    let a = Avoid::default();
    for pairs in [
        vec![("action", "disable")],
        vec![("mode", "off")],
        vec![("q", "delete")],
        vec![("note", "x"), ("go", "Delete account")],
    ] {
        assert!(
            a.form_pairs_hit(pairs.iter().copied()).is_some(),
            "{pairs:?}"
        );
    }
    assert_eq!(a.form_pairs_hit([("q", "teapot"), ("b", "2")]), None);
    let many = "a-".repeat(2048) + "delete";
    assert_eq!(
        a.form_pairs_hit([("q", many.as_str())]),
        Some("url-too-complex")
    );
    assert_eq!(Avoid::none().form_pairs_hit([("q", "delete")]), None);
}

#[test]
fn a_script_url_is_a_dropped_scheme_in_html_and_not_http_in_the_frontier() {
    for href in ["\tjavascript://:", "java\tscript:alert(1)", " JaVaScRiPt:x"] {
        let mut f = frontier(Options::default());
        let parent = root(&mut f, "http://in.test/");
        let escaped = href.replace('\t', "&#9;");
        let body = format!("<a href=\"{escaped}\">x</a>");
        let extract = html::extract(body.as_bytes(), &parent.url, &Limits::DEFAULT);
        assert_eq!(extract.links.dropped_scheme, 1, "{href:?}");
        assert_eq!(extract.links.invalid, 0, "{href:?}");
        assert_eq!(
            f.seed_str(href),
            Verdict::Skipped(Reason::NotHttp),
            "{href:?}"
        );
        assert_eq!(
            f.push_rendered(&parent, href, ""),
            Verdict::Skipped(Reason::NotHttp),
            "{href:?}"
        );
        assert!(f.is_empty());
    }
}

#[test]
fn the_frontier_and_its_results_are_send() {
    const fn send<T: Send>() {}
    send::<Frontier<Box<dyn Fn(&Url) -> bool + Send>>>();
    send::<Item>();
    send::<Summary>();
}

// ---- property tests ----

#[derive(Debug, Clone)]
enum Op {
    Seed(String),
    SeedRaw(String),
    History(String, u64),
    Page(Vec<String>),
    Rendered(String, String),
    Redirect(String),
    Found(String, u8, bool),
    Next,
}

fn segment() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("item".to_owned()),
        Just("logout".to_owned()),
        Just("users".to_owned()),
        Just("Delete".to_owned()),
        Just("..".to_owned()),
        Just("%2e".to_owned()),
        Just("a.css".to_owned()),
        Just(":id".to_owned()),
        (0u32..50).prop_map(|n| n.to_string()),
        "[a-z]{1,6}",
    ]
}

fn url_text() -> impl Strategy<Value = String> {
    (
        prop_oneof![
            Just("http://in.test"),
            Just("https://in.test:8443"),
            Just("http://out.test"),
            Just("http://IN.test"),
            Just(""),
            Just("ftp://in.test"),
        ],
        proptest::collection::vec(segment(), 0..5),
        proptest::option::of("[a-z=&]{0,8}"),
    )
        .prop_map(|(origin, segs, query)| {
            let mut s = format!("{origin}/{}", segs.join("/"));
            if let Some(q) = query {
                s.push('?');
                s.push_str(&q);
            }
            s
        })
}

fn any_text() -> impl Strategy<Value = String> {
    prop_oneof![url_text(), any::<String>(), "\\PC{0,40}"]
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        url_text().prop_map(Op::Seed),
        any_text().prop_map(Op::SeedRaw),
        (url_text(), any::<u64>()).prop_map(|(u, f)| Op::History(u, f)),
        proptest::collection::vec(any_text(), 0..8).prop_map(Op::Page),
        (any_text(), any_text()).prop_map(|(u, l)| Op::Rendered(u, l)),
        any_text().prop_map(Op::Redirect),
        (any_text(), 0u8..11, any::<bool>()).prop_map(|(u, v, t)| Op::Found(u, v, t)),
        Just(Op::Next),
        Just(Op::Next),
    ]
}

fn small_options() -> impl Strategy<Value = Options> {
    (
        1u64..4,
        1u64..6,
        1u64..30,
        1u64..30,
        0u64..4,
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            |(per_shape, siblings, max_queue, max_pages, max_depth, all, follow)| Options {
                per_shape,
                siblings,
                root_siblings: siblings + 1,
                max_queue,
                max_pages,
                max_depth,
                max_seen: 40,
                max_examples: 2,
                forms: if all { FormsMode::All } else { FormsMode::Get },
                robots: if follow {
                    RobotsMode::Follow
                } else {
                    RobotsMode::List
                },
                ..Options::default()
            },
        )
}

const VIAS: [discover::Via; 11] = [
    discover::Via::Literal,
    discover::Via::TemplatePrefix,
    discover::Via::CallArg,
    discover::Via::RoutePath,
    discover::Via::JsonLeaf,
    discover::Via::SourceMapSource,
    discover::Via::RobotsAllow,
    discover::Via::RobotsDisallow,
    discover::Via::RobotsSitemap,
    discover::Via::SitemapUrl,
    discover::Via::SitemapIndexEntry,
];

/// Runs the ops; returns every item handed out and the final summary, and
/// checks the invariants after every step.
fn run(options: &Options, ops: &[Op]) -> (Vec<String>, Summary) {
    let mut f = Frontier::new(options.clone(), scope()).unwrap();
    let mut out = Vec::new();
    let mut last: Option<Item> = None;
    let mut per_shape: HashMap<String, u64> = HashMap::new();
    let mut children: HashMap<String, std::collections::HashSet<String>> = HashMap::new();
    for op in ops {
        let parent = last.clone().unwrap_or_else(|| Item {
            seq: 0,
            method: Method::Get,
            url: url("http://in.test/"),
            depth: 0,
            shape: crate::shape::Shape::of(
                &crate::shape::Input::from_url(b"GET", &url("http://in.test/")).unwrap(),
            )
            .key()
            .clone(),
            why: Why::new(Source::Seed),
            expect: Expect::Page,
            form: None,
            api_body: None,
        });
        match op {
            Op::Seed(u) | Op::SeedRaw(u) => {
                f.seed_str(u);
            }
            Op::History(u, flow) => {
                if let Ok(u) = Url::parse(u) {
                    f.seed_history(&u, *flow);
                }
            }
            Op::Page(hrefs) => {
                let body: String = hrefs
                    .iter()
                    .enumerate()
                    .map(|(i, h)| {
                        let h = h.replace('"', "");
                        if i % 3 == 2 {
                            format!("<form method=post action=\"{h}\"><input name=a></form>")
                        } else if i % 3 == 1 {
                            format!("<form action=\"{h}\"><input name=q></form>")
                        } else {
                            format!("<a href=\"{h}\">{h}</a>")
                        }
                    })
                    .collect();
                page(&mut f, &parent, &body);
            }
            Op::Rendered(u, l) => {
                f.push_rendered(&parent, u, l);
            }
            Op::Redirect(u) => {
                f.redirected(&parent, u);
            }
            Op::Found(u, v, t) => {
                let d = Discovery {
                    found: vec![Found {
                        url: u.clone(),
                        doc: discover::DocKind::Script,
                        via: VIAS[usize::from(*v)],
                        at: discover::At::Key(u.clone()),
                        templated: *t,
                    }],
                    truncated: false,
                };
                f.push_discovery(&parent, &d);
            }
            Op::Next => {
                if let Some(item) = f.next() {
                    // Never out of scope, never an avoided word.
                    assert_eq!(item.url.host_str(), Some("in.test"), "{item:?}");
                    assert!(matches!(item.url.scheme(), "http" | "https"));
                    if item.form.is_none() {
                        assert!(options.avoid.match_url(&item.url).is_none(), "{item:?}");
                    }
                    assert!(item.depth <= options.max_depth);
                    assert!(options.forms == FormsMode::All || !item.state_changing());
                    let n = per_shape.entry(item.shape.as_str().to_owned()).or_default();
                    *n += 1;
                    assert!(
                        *n <= options.per_shape,
                        "shape {} {n} times",
                        item.shape.as_str()
                    );
                    let method = item.method.as_str().as_bytes();
                    let mut input = crate::shape::Input::from_url(method, &item.url).unwrap();
                    let body = item
                        .form
                        .as_ref()
                        .filter(|_| item.state_changing())
                        .map(|f| html::urlencode(&f.fields));
                    if let Some(body) = &body {
                        input.content_type = Some(b"application/x-www-form-urlencoded");
                        input.body = body.as_bytes();
                    }
                    let shape = crate::shape::Shape::of(&input);
                    assert_eq!(shape.key(), &item.shape);
                    if let Some((pair, parent)) = super::frontier::sibling_key(&shape) {
                        let set = children.entry(parent).or_default();
                        set.insert(pair);
                        let cap = super::frontier::sibling_cap(&shape, options);
                        assert!(set.len() as u64 <= cap);
                    }
                    out.push(format!("{} {}", item.method.as_str(), item.url));
                    last = Some(item);
                }
            }
        }
        let s = f.summary();
        assert!(s.pending <= options.max_queue);
        assert!(s.queued <= options.max_pages);
        assert!(s.kept_bytes <= options.max_kept_bytes);
        assert!(s.routes.len() <= MAX_ROUTES);
        for skips in &s.skips {
            assert!(skips.examples.len() as u64 <= options.max_examples);
            assert!(skips.examples.len() as u64 <= skips.count);
            for e in &skips.examples {
                assert!(e.url.len() as u64 <= options.max_url_bytes);
            }
        }
        assert_eq!(s.skipped, s.skips.iter().map(|x| x.count).sum::<u64>());
    }
    (out, f.summary())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, ..ProptestConfig::default() })]

    #[test]
    fn any_sequence_keeps_the_invariants_and_is_deterministic(
        options in small_options(),
        ops in proptest::collection::vec(op(), 0..60),
    ) {
        let a = run(&options, &ops);
        let b = run(&options, &ops);
        prop_assert_eq!(a, b);
    }

    #[test]
    fn arbitrary_text_as_urls_never_panics(text in any::<String>(), label in any::<String>()) {
        let mut f = frontier(Options::default());
        f.seed_str(&text);
        let parent = root(&mut f, "http://in.test/");
        f.push_rendered(&parent, &text, &label);
        f.redirected(&parent, &text);
        let d = Discovery {
            found: vec![Found {
                url: text.clone(),
                doc: discover::DocKind::Json,
                via: discover::Via::JsonLeaf,
                at: discover::At::Key(label.clone()),
                templated: false,
            }],
            truncated: false,
        };
        f.push_discovery(&parent, &d);
        let _ = Avoid::default().match_text(&text);
        let _ = Avoid::new(&[label.as_str()]);
        page(&mut f, &parent, &text);
        while f.next().is_some() {}
    }

    #[test]
    fn arbitrary_bytes_as_a_page_never_panic(body in proptest::collection::vec(any::<u8>(), 0..512)) {
        let mut f = frontier(Options { forms: FormsMode::All, ..Options::default() });
        let parent = root(&mut f, "http://in.test/");
        let extract = html::extract(&body, &parent.url, &Limits::DEFAULT);
        f.push_extract(&parent, &extract);
        let d = discover::from_script(&parent.url, &String::from_utf8_lossy(&body));
        f.push_discovery(&parent, &d);
        while f.next().is_some() {}
    }
}

/// Steps counted by the frontier since the last reset.
fn steps() -> usize {
    frontier::WORK.with(std::cell::Cell::get)
}

fn reset_steps() {
    frontier::WORK.with(|w| w.set(0));
}

/// A letters-only name for `i` (a numbered path is cut as a template).
fn word(mut i: usize) -> String {
    let mut out = String::new();
    loop {
        out.push(char::from(b'a' + u8::try_from(i % 26).unwrap_or(0)));
        i /= 26;
        if i == 0 {
            return out;
        }
    }
}

/// bn-2ixs: refusals past the refused map's cap are constant work each: the
/// queue is withdrawn once, then nothing is admitted and nothing scanned.
#[test]
fn refusals_past_the_refused_maps_cap_do_constant_work_and_end_the_queue() {
    let mut f = frontier(Options {
        max_seen: 2000,
        max_queue: 2000,
        siblings: 5000,
        root_siblings: 5000,
        ..Options::default()
    });
    let parent = root(&mut f, "http://in.test/app/");
    // 1,500 queued destinations, 150 to a page (the reader keeps 200).
    let mut queued = 0;
    for chunk in 0..10 {
        let mut links = String::new();
        for i in 0..150 {
            let _ = write!(links, r#"<a href="/n{}">ok</a>"#, word(chunk * 150 + i));
        }
        queued += page(&mut f, &parent, &links);
    }
    assert_eq!(queued, 1500);
    reset_steps();
    for i in 0..5000 {
        f.refuse(&url(&format!("http://in.test/r{}", word(i))), "delete");
    }
    let work = steps();
    // The map holds 2,000: a constant per refusal, and the queue goes once.
    assert!(work <= 6 * 5000 + 2 * 1500, "{work} steps");
    assert!(f.link_evidence_incomplete());
    assert_eq!(f.pending(), 0);
    assert!(f.next().is_none(), "a request was left to send");
    assert_eq!(page(&mut f, &parent, r#"<a href="/z">ok</a>"#), 0);
    assert!(f.next().is_none());
}

/// bn-2ixs: the refusals of the past-cap links never scan the queue.
#[test]
fn a_pages_past_cap_refusals_never_scan_the_queue() {
    let limits = Limits {
        max_links: 3,
        ..Limits::DEFAULT
    };
    let mut f = frontier(Options {
        max_seen: 2000,
        max_queue: 2000,
        siblings: 5000,
        root_siblings: 5000,
        ..Options::default()
    });
    let parent = root(&mut f, "http://in.test/app/");
    // 1,500 queued destinations, 150 to a page (the reader keeps 200).
    let mut queued = 0;
    for chunk in 0..10 {
        let mut links = String::new();
        for i in 0..150 {
            let _ = write!(links, r#"<a href="/n{}">ok</a>"#, word(chunk * 150 + i));
        }
        queued += page(&mut f, &parent, &links);
    }
    assert_eq!(queued, 1500);
    let mut refused = String::from(r#"<a href="/1">a</a><a href="/2">b</a><a href="/3">c</a>"#);
    for i in 0..500 {
        let _ = write!(refused, r#"<a href="/d{}">Delete</a>"#, word(i));
    }
    let judge = html::Judge {
        avoid: &f.options().avoid,
        form: &|form| f.form_refusal(form),
    };
    let extract = html::extract_judged(refused.as_bytes(), &parent.url, &limits, Some(&judge));
    assert_eq!(extract.links.refusals.len(), 500);
    reset_steps();
    f.push_extract(&parent, &extract);
    let work = steps();
    assert!(work <= 8 * 500 + 100, "{work} steps");
    assert_eq!(f.summary().link_refusals, 500);
}

/// bn-2ixs: destructive links below `max_links` (retained, not past the cap)
/// never scan the queue either: steps are O(queue + links).
#[test]
fn retained_destructive_links_never_scan_the_queue() {
    let limits = Limits {
        max_links: 10_000,
        ..Limits::DEFAULT
    };
    let mut f = frontier(Options {
        max_seen: 20_000,
        max_queue: 20_000,
        siblings: 50_000,
        root_siblings: 50_000,
        max_pages: 50_000,
        ..Options::default()
    });
    let parent = root(&mut f, "http://in.test/app/");
    let mut queued = 0;
    for chunk in 0..34 {
        let mut links = String::new();
        for i in 0..150 {
            let _ = write!(links, r#"<a href="/n{}">ok</a>"#, word(chunk * 150 + i));
        }
        queued += page(&mut f, &parent, &links);
    }
    assert!(queued >= 5000, "{queued} queued");
    let mut refused = String::new();
    for i in 0..5000 {
        let _ = write!(refused, r#"<a href="/d{}">Delete</a>"#, word(i));
    }
    let judge = html::Judge {
        avoid: &f.options().avoid,
        form: &|form| f.form_refusal(form),
    };
    let extract = html::extract_judged(refused.as_bytes(), &parent.url, &limits, Some(&judge));
    assert_eq!(extract.links.links.len(), 5000, "the links are retained");
    reset_steps();
    assert_eq!(f.push_extract(&parent, &extract), 0);
    let work = steps();
    assert!(work <= 8 * (queued + 5000), "{work} steps");
    assert_eq!(f.pending(), queued);
}

/// bn-2ixs: the browser's refusals come one at a time and never scan the
/// queue; the queued items of a refused destination are not handed out.
#[test]
fn single_refusals_never_scan_the_queue() {
    let mut f = frontier(Options {
        max_seen: 20_000,
        max_queue: 20_000,
        siblings: 50_000,
        root_siblings: 50_000,
        max_pages: 50_000,
        ..Options::default()
    });
    let parent = root(&mut f, "http://in.test/app/");
    let mut queued = 0;
    for chunk in 0..34 {
        let mut links = String::new();
        for i in 0..150 {
            let _ = write!(links, r#"<a href="/n{}">ok</a>"#, word(chunk * 150 + i));
        }
        queued += page(&mut f, &parent, &links);
    }
    reset_steps();
    for i in 0..5000 {
        f.refuse(&url(&format!("http://in.test/d{}", word(i))), "delete");
    }
    assert!(steps() <= 8 * 5000, "{} steps", steps());
    assert_eq!(f.pending(), queued);
    // A queued destination refused later is counted out and never sent.
    f.refuse(&url("http://in.test/na"), "delete");
    assert_eq!(f.pending(), queued - 1);
    let mut sent = 0;
    while let Some(item) = f.next() {
        assert_ne!(item.url.path(), "/na");
        sent += 1;
    }
    assert_eq!(sent, queued - 1);
    assert!(f.is_empty());
}

/// bn-2ixs: the caps bound what is stored, not what is visible: queued
/// long URLs alternating with their refusals never grow the stored items
/// past `max_queue` or the retained strings past `max_kept_bytes`.
#[test]
fn refusals_never_let_the_stored_queue_outgrow_the_caps() {
    let options = Options {
        max_queue: 400,
        max_kept_bytes: 6 << 20,
        max_seen: 20_000,
        siblings: 50_000,
        root_siblings: 50_000,
        max_pages: 50_000,
        ..Options::default()
    };
    let max_bytes = usize::try_from(options.max_kept_bytes).unwrap_or(usize::MAX);
    let max_queue = usize::try_from(options.max_queue).unwrap_or(usize::MAX);
    let mut f = frontier(options);
    let parent = root(&mut f, "http://in.test/app/");
    reset_steps();
    for i in 0..3000 {
        let path = format!("/{}{}", word(i), "x".repeat(8000));
        let u = url(&format!("http://in.test{path}"));
        let _ = f.push(&u, 1, Why::new(Source::Seed));
        f.refuse(&u, "delete");
        assert!(f.stored_items() <= max_queue, "{} items", f.stored_items());
        let (sum, kept) = f.stored_bytes();
        assert!(sum <= kept, "{sum} bytes stored, {kept} counted");
        assert!(sum <= max_bytes, "{sum} bytes stored");
    }
    assert!(steps() <= 16 * 3000, "{} steps", steps());
    assert_eq!(f.pending(), 0);
    assert!(f.next().is_none());
    let _ = parent;
}

/// The secret of the bn-1nc4 regressions, and a part of it any cut leaves.
const EVIDENCE_SECRET: &str = "SECRET1nc4";

/// URLs with a credential in each place a URL holds one (user information,
/// a query, a path and a fragment parameter), the credential well before
/// `cut` or straddling it (it starts four bytes before).
fn credential_urls(host: &str, cut: usize) -> Vec<String> {
    let s = EVIDENCE_SECRET;
    let shapes: [(&str, &str); 4] = [
        ("http://user:", &format!("{s}pass@{host}/delete")),
        ("http://", &format!("{host}/delete?token={s}&q=1")),
        ("http://", &format!("{host}/delete;jsessionid={s}?q=1")),
        ("http://", &format!("{host}/delete#access_token={s}&x=1")),
    ];
    let mut out = Vec::new();
    for (head, tail) in shapes {
        out.push(format!("{head}{tail}"));
        // Straddling: padding before the secret puts it across `cut`.
        let at = format!("{head}{tail}").find(s).expect("secret");
        let pad = (cut - 4).saturating_sub(at);
        let padded = if head.ends_with("user:") {
            format!("{head}{}{tail}", "p".repeat(pad))
        } else {
            let (before, after) = tail.split_at(tail.find(s).expect("secret"));
            let (name_at, _) = before.rsplit_once(['?', ';', '#']).expect("a parameter");
            let mark = &before[name_at.len()..];
            format!(
                "{head}{name_at}/{}{mark}{after}",
                "p".repeat(pad.saturating_sub(1))
            )
        };
        assert!(padded.find(s).expect("secret") <= cut - 4, "{padded}");
        assert!(padded.find(s).expect("secret") + s.len() > cut, "{padded}");
        out.push(padded);
    }
    out
}

/// No credential, nor any part of one a cut could leave, in `text`.
fn assert_no_credential(text: &str, what: &str) {
    for leak in ["SEC", "pass@", "user:"] {
        assert!(!text.contains(leak), "{what} keeps {leak:?}: {text}");
    }
}

/// bn-1nc4: every URL the frontier keeps as evidence (a refused link of a
/// page's refusal list, a skipped candidate, a reference that is not a URL,
/// the page a link was found on) is recorded whole, then cut to
/// `max_url_bytes`: no credential survives, before the cut or across it,
/// and the refusal is still counted and listed. The judgement reads the
/// whole URL as before.
#[test]
fn evidence_urls_are_recorded_whole_before_they_are_cut() {
    let max = 256;
    let options = || Options {
        max_url_bytes: max as u64,
        max_examples: 100,
        ..Options::default()
    };
    let mut f = frontier(options());
    let start = format!("http://in.test/app;jsessionid={EVIDENCE_SECRET}/?token={EVIDENCE_SECRET}");
    let parent = root(&mut f, &start);
    // 1. A page's refusal list (links past the cap, judged and refused).
    let mut extract = html::extract(b"", &parent.url, &Limits::DEFAULT);
    let urls = credential_urls("in.test", max);
    for u in &urls {
        extract.links.refusals.push(html::Refusal {
            method: Method::Get,
            url: url(u),
            body: None,
            rule: "delete".to_owned(),
            form: false,
        });
    }
    f.push_extract(&parent, &extract);
    // 2. Links on the page: each skipped (too long, or destructive).
    let body: String = urls
        .iter()
        .map(|u| format!(r#"<a href="{u}">Delete</a>"#))
        .collect();
    page(&mut f, &parent, &body);
    // 3. A reference that is not a URL.
    let raw = format!("http://user:{EVIDENCE_SECRET}pass@[bad/delete?token={EVIDENCE_SECRET}");
    assert_eq!(
        f.push_rendered(&parent, &raw, "x"),
        Verdict::Skipped(Reason::NotHttp)
    );
    let summary = f.summary();
    let destructive = examples(&f, Reason::Destructive);
    assert!(
        destructive.len() >= urls.len(),
        "every refusal is listed: {destructive:?}"
    );
    let mut seen = 0;
    for skips in &summary.skips {
        for e in &skips.examples {
            seen += 1;
            assert!(e.url.as_str().len() <= max, "{e:?}");
            assert!(
                e.url.as_str().contains("in.test") || e.url.as_str().contains("[bad"),
                "{e:?}"
            );
            assert_no_credential(e.url.as_str(), "a skip example");
            let page = e.why.parent.as_deref().expect("found on a page");
            assert!(page.starts_with("http://in.test/app;jsessionid="), "{page}");
            assert_no_credential(page, "found on");
        }
    }
    assert!(seen > urls.len(), "{summary:?}");
    let json = serde_json::to_string(&summary).expect("json");
    assert_no_credential(&json, "the summary");
}

/// bn-2sga: the text a skip keeps of a page (a link's text, a submit
/// button's value, a JSON key path) is recorded whole, then cut: a
/// credential (`token=SECRET2sga`, `user:pass@`) before the 256-byte cut or
/// straddling it is in no kept example; a text the reader got cut is
/// withheld. The matcher reads the raw text: each destructive link is
/// still refused with its rule.
#[test]
fn page_text_a_skip_keeps_is_recorded_before_it_is_cut() {
    const SECRET: &str = "SECRET2sga";
    let mut f = frontier(Options::default());
    let parent = root(&mut f, "http://in.test/app/");
    let straddle_token = format!("Delete {}token={SECRET}", "x".repeat(256 - 7 - 10));
    let straddle_user = format!(
        "Delete {}http://user:pass@h.test/",
        "y".repeat(256 - 7 - 14)
    );
    let long = format!(
        "Delete {} http://user:pass@h.test/?token={SECRET}",
        "w ".repeat(9000)
    );
    let body = format!(
        r#"
        <a href="/app/a1">Delete token={SECRET} now</a>
        <a href="/app/a2">Delete http://user:pass@h.test/?token={SECRET}</a>
        <a href="/app/a3">{straddle_token}</a>
        <a href="/app/a4">{straddle_user}</a>
        <a href="/app/a5">{long}</a>
        <form action="/app/f1"><input type="submit" value="Delete token={SECRET}"></form>
    "#
    );
    page(&mut f, &parent, &body);
    let found = Discovery {
        found: vec![Found {
            url: "http://elsewhere.test/x".to_owned(),
            doc: discover::DocKind::Json,
            via: discover::Via::JsonLeaf,
            at: discover::At::Key(format!("$.token={SECRET}.http://user:pass@h.test/")),
            templated: false,
        }],
        truncated: false,
    };
    f.push_discovery(&parent, &found);
    let summary = serde_json::to_string(&f.summary()).expect("json");
    for leak in [SECRET, &SECRET[..6], "pass@", "user:pa"] {
        assert!(
            !summary.contains(leak),
            "the summary holds {leak:?}: {summary}"
        );
    }
    // Not vacuous: every link and the form were refused by the matcher,
    // and the labels are kept, masked or withheld.
    let listed = examples(&f, Reason::Destructive);
    let rules: Vec<(&str, Option<&str>, Option<&str>)> = listed
        .iter()
        .map(|e| {
            (
                e.url.as_str(),
                e.word.as_deref(),
                e.why
                    .label
                    .as_ref()
                    .map(crate::redact::RecordedText::as_str),
            )
        })
        .collect();
    assert_eq!(rules.len(), 6, "{rules:#?}");
    assert_eq!(
        rules[0],
        (
            "http://in.test/app/a1",
            Some("delete"),
            Some("Delete token=[REDACTED] now")
        )
    );
    assert!(
        rules.iter().any(|(u, w, l)| u.ends_with("/a5")
                // A word found wins over the cut (`label-too-long`).
                && *w == Some("delete")
                && *l == Some(crate::redact::WITHHELD_CUT)),
        "{rules:#?}"
    );
    assert!(
        listed.iter().all(|e| e
            .why
            .label
            .as_ref()
            .is_some_and(|l| l.len() <= MAX_LABEL_BYTES)),
        "{rules:#?}"
    );
    assert!(summary.contains("$.token=[REDACTED]"), "{summary}");
}

// ---- API bodies (bn-35go, review cr-nxbzl8) ---------------------------------------------

fn api_entry(method: Method, path: &str, content_type: &str, body: &str) -> ApiEntry {
    ApiEntry {
        method,
        url: url(&format!("http://in.test{path}")),
        body: Some(ApiBody {
            bytes: body.as_bytes().to_vec(),
            content_type: content_type.to_owned(),
        }),
        operation: format!("{} {path}", method.as_str()),
        document: 1,
    }
}

const FORM: &str = "application/x-www-form-urlencoded";
const JSON: &str = "application/json";

/// The bodies the avoid rules refuse, with the rule word: each is read as a
/// form's fields are, a JSON member at any depth included.
const REFUSED_BODIES: [(&str, &str, &str); 5] = [
    (FORM, "action=disable", "disable"),
    (JSON, r#"{"action":"disable"}"#, "disable"),
    (JSON, r#"{"x":{"action":"delete"}}"#, "delete"),
    (JSON, r#"{"items":[{"op":"remove"}]}"#, "remove"),
    (JSON, r#"{"security":"low"}"#, "setting"),
];

#[test]
fn an_api_body_passes_the_same_avoid_decision_as_a_form() {
    for (content_type, body, word) in REFUSED_BODIES {
        let mut f = frontier(Options::default());
        let entry = api_entry(Method::Post, "/action", content_type, body);
        assert_eq!(
            f.push_api(&entry),
            Verdict::Skipped(Reason::Destructive),
            "{body}"
        );
        let refused = examples(&f, Reason::Destructive);
        assert_eq!(
            refused[0].word.as_deref(),
            Some(word),
            "{body}: {refused:?}"
        );
        // The same pairs in an HTML form trip the same rule.
        if content_type == FORM {
            let parent = root(&mut f, "http://in.test/");
            page(
                &mut f,
                &parent,
                r#"<form method="post" action="/form"><input type="hidden" name="action" value="disable"></form>"#,
            );
            assert_eq!(
                examples(&f, Reason::Destructive)
                    .iter()
                    .filter(|e| e.word.as_deref() == Some(word))
                    .count(),
                2
            );
        }
        // `--include-destructive` (no avoid list) lets each through.
        let mut f = frontier(Options {
            avoid: Avoid::none(),
            ..Options::default()
        });
        assert_eq!(f.push_api(&entry), Verdict::Queued, "{body}");
    }
    // A clean body is queued, and a refused one takes back no GET of its URL.
    let mut f = frontier(Options::default());
    let get = ApiEntry {
        method: Method::Get,
        body: None,
        ..api_entry(Method::Get, "/action", JSON, "")
    };
    assert_eq!(f.push_api(&get), Verdict::Queued);
    let clean = api_entry(Method::Post, "/teas", JSON, r#"{"name":"sencha","n":3}"#);
    assert_eq!(f.push_api(&clean), Verdict::Queued);
    let refused = api_entry(Method::Post, "/action", JSON, r#"{"action":"delete"}"#);
    assert_eq!(f.push_api(&refused), Verdict::Skipped(Reason::Destructive));
    let sent: Vec<String> = drain(&mut f)
        .iter()
        .map(|i| format!("{} {}", i.method.as_str(), i.url.path()))
        .collect();
    assert_eq!(sent, ["GET /action", "POST /teas"]);
}

#[test]
fn an_api_body_that_cannot_be_read_in_full_is_refused() {
    let deep = format!(
        "{}1{}",
        "[".repeat(MAX_BODY_DEPTH + 2),
        "]".repeat(MAX_BODY_DEPTH + 2)
    );
    let many = format!(
        "{{{}}}",
        (0..=MAX_BODY_PAIRS)
            .map(|i| format!("\"k{i}\":1"))
            .collect::<Vec<_>>()
            .join(",")
    );
    let wide_form = (0..=MAX_BODY_PAIRS)
        .map(|i| format!("k{i}=1"))
        .collect::<Vec<_>>()
        .join("&");
    for (content_type, body, word) in [
        ("application/xml", "<a/>", "body-unreadable"),
        (JSON, "{not json", "body-unreadable"),
        (JSON, deep.as_str(), "body-too-complex"),
        (JSON, many.as_str(), "body-too-complex"),
        (FORM, wide_form.as_str(), "body-too-complex"),
    ] {
        let mut f = frontier(Options::default());
        assert_eq!(
            f.push_api(&api_entry(Method::Put, "/x", content_type, body)),
            Verdict::Skipped(Reason::Destructive),
            "{content_type}"
        );
        assert_eq!(
            examples(&f, Reason::Destructive)[0].word.as_deref(),
            Some(word)
        );
    }
}
