#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::format_collect,
    clippy::many_single_char_names,
    clippy::too_many_lines,
    reason = "tests: generated markup and one property driver"
)]

use std::collections::HashMap;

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
    assert_eq!(page(&mut f, &parent, body), 1);
    assert_eq!(f.skipped(Reason::Destructive), 3);
    // A hidden value is not read (it is a token, and not shown); only names,
    // labels and the action are.
    assert_eq!(f.next().unwrap().url.path(), "/app/z");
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
    // Past the text cap: not read.
    assert_eq!(a.match_text(&text), None);
    let long_word = "z".repeat(1_000_000);
    assert_eq!(a.match_text(&long_word), None);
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
