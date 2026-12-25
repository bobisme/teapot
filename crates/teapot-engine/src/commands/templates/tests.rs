//! The directory: what is counted, what is not read, and what ends a call.

use std::fs;
use std::os::unix::fs::symlink;
use std::sync::atomic::AtomicU64;
use std::sync::mpsc;
use std::time::Duration;

use super::*;

const LARGE: Bounds = BOUNDS;

fn template(id: &str, more: &str) -> String {
    format!(
        "id: {id}\ninfo:\n  name: {id}\n  severity: low\n  tags: a,{id}\nhttp:\n  - path: ['{{{{BaseURL}}}}/']\n{more}"
    )
}

/// A directory with these files, by its real path: the temporary one can be a link.
fn directory(files: &[(&str, &str)]) -> tempfile::TempDir {
    let real = std::env::temp_dir().canonicalize().expect("a real path");
    let dir = tempfile::tempdir_in(real).expect("tempdir");
    for (path, text) in files {
        let path = dir.path().join(path);
        fs::create_dir_all(path.parent().expect("a parent")).expect("directory");
        fs::write(path, text).expect("file");
    }
    dir
}

fn wanted(dir: &Path, change: impl FnOnce(&mut TemplatesListArgs)) -> Wanted {
    let mut args = TemplatesListArgs {
        dir: dir.to_string_lossy().into_owned(),
        limit: 100,
        ..TemplatesListArgs::default()
    };
    change(&mut args);
    Wanted::new(&Offline::new(None), args).expect("arguments")
}

fn listed_with(
    dir: &Path,
    bounds: Bounds,
    change: impl FnOnce(&mut TemplatesListArgs),
) -> Result<TemplatesListed, CommandError> {
    let out = list(&wanted(dir, change), bounds, &AtomicBool::new(false))?;
    // Whatever is asked for, everything seen is counted once.
    assert_eq!(
        out.supported + out.unsupported + out.filtered_out,
        out.files
    );
    let reasons: u64 = out.reasons.iter().map(|reason| reason.count).sum();
    assert_eq!(reasons, out.unsupported);
    Ok(out)
}

fn listed(dir: &Path, change: impl FnOnce(&mut TemplatesListArgs)) -> TemplatesListed {
    listed_with(dir, LARGE, change).expect("listed")
}

fn paths(out: &TemplatesListed) -> Vec<&str> {
    out.rows.iter().map(|row| row.path.as_str()).collect()
}

fn reason_of<'a>(out: &'a TemplatesListed, path: &str) -> (&'a str, &'a str) {
    let row = out.rows.iter().find(|row| row.path == path);
    let row = row.unwrap_or_else(|| panic!("{path} in {:?}", paths(out)));
    let texts = (row.reason.as_deref(), row.detail.as_deref());
    (texts.0.expect("reason"), texts.1.expect("detail"))
}

/// A directory with every kind of file there is: each `*.yaml` is counted, once.
#[test]
fn every_template_file_is_counted_once_whatever_it_is() {
    let outside = directory(&[("t.yaml", &template("outside", "")), ("w.txt", "x\n")]);
    let dir = directory(&[
        ("a/one.yaml", &template("one", "")),
        ("a/b/two.yaml", &template("two", "    method: POST\n")),
        ("a/dns.yaml", &template("three", "dns: []\n")),
        ("again.yaml", &template("ONE", "")),
        ("bad.yaml", "a: [\n"),
        ("large.yaml", &format!("# {}", "x".repeat(600 << 10))),
        ("readme.md", "not a template"),
        ("list.yml", "a: 1"),
        (".github/ci.yaml", "a: 1"),
        ("a/.hidden.yaml", "a: 1"),
    ]);
    let at = |name: &str| dir.path().join(name);
    symlink(outside.path().join("t.yaml"), at("link.yaml")).expect("link");
    symlink(at("a/one.yaml"), at("inside.yaml")).expect("link");
    symlink(outside.path(), at("elsewhere")).expect("link");
    symlink("/nowhere", at("broken.yaml")).expect("link");
    let fifo = std::process::Command::new("mkfifo")
        .arg(at("fifo.yaml"))
        .status();
    assert!(fifo.expect("mkfifo").success());
    fs::create_dir(at("folder.yaml")).expect("directory");

    let all = listed(dir.path(), |_| {});
    assert_eq!(all.files, 10);
    assert_eq!((all.supported, all.unsupported), (2, 8));
    assert_eq!(paths(&all), ["a/b/two.yaml", "a/one.yaml"]);
    assert_eq!(all.rows[0].needs, ["methods-all"]);
    assert_eq!(all.rows[1].check.as_deref(), Some("nuclei.one"));
    assert_eq!(all.rows[1].requests, Some(1));
    let counts: Vec<(&str, u64)> = all
        .reasons
        .iter()
        .map(|reason| (reason.reason.as_str(), reason.count))
        .collect();
    assert_eq!(
        counts,
        [
            ("unreadable", 4),
            ("other-protocol", 1),
            ("duplicate-id", 1),
            ("not-yaml", 1),
            ("too-large", 1),
        ]
    );

    let not = listed(dir.path(), |args| args.unsupported = true);
    assert_eq!(not.rows.len(), 8);
    for (path, reason, detail) in [
        ("link.yaml", "unreadable", "link"),
        ("inside.yaml", "unreadable", "link"),
        ("broken.yaml", "unreadable", "link"),
        ("fifo.yaml", "unreadable", "regular"),
        ("again.yaml", "duplicate-id", "nuclei.one"),
        ("a/dns.yaml", "other-protocol", "dns"),
        ("bad.yaml", "not-yaml", "YAML"),
        ("large.yaml", "too-large", "524288"),
    ] {
        let (is, why) = reason_of(&not, path);
        assert!(is == reason && why.contains(detail), "{path}: {is}, {why}");
    }
}

#[test]
fn filters_and_the_limit_change_the_rows_and_never_lose_a_file() {
    let dir = directory(&[
        ("a.yaml", &template("a1", "")),
        ("b.yaml", &template("b1", "")),
        ("c.yaml", &template("c1", "").replace("low", "critical")),
        ("d.yaml", &template("d1", "what: 1\n")),
        ("e.yaml", "a: ["),
    ]);
    let numbers = |out: &TemplatesListed| (out.supported, out.unsupported, out.filtered_out);
    let some = listed(dir.path(), |args| {
        args.tags = vec!["B1, c1".to_owned(), "nothing".to_owned()];
    });
    assert_eq!(numbers(&some), (2, 1, 2), "what cannot be read stays");
    let some = listed(dir.path(), |args| {
        args.severity = vec!["Critical".to_owned()];
        args.tags = vec!["a".to_owned()];
    });
    assert_eq!((numbers(&some), paths(&some)), ((1, 1, 3), vec!["c.yaml"]));
    let one = listed(dir.path(), |args| args.limit = 1);
    assert_eq!((numbers(&one), paths(&one)), ((3, 2, 0), vec!["a.yaml"]));
    assert!(one.more);
    assert!(!listed(dir.path(), |args| args.limit = 3).more);

    let refused = |change: fn(&mut TemplatesListArgs)| {
        let mut args = TemplatesListArgs {
            limit: 1,
            ..TemplatesListArgs::default()
        };
        change(&mut args);
        let error = Wanted::new(&Offline::new(None), args).err();
        error.expect("refused").reason().to_owned()
    };
    assert_eq!(refused(|args| args.limit = 0), "invalid-arguments");
    assert_eq!(refused(|args| args.limit = 50_001), "invalid-arguments");
    let wrong = refused(|args| args.severity = vec!["bad".to_owned()]);
    assert_eq!(wrong, "invalid-arguments");
}

#[test]
fn payload_files_are_read_inside_the_directory_only() {
    let outside = directory(&[("words.txt", "a\n")]);
    let with = |id: &str, path: &str| template(id, &format!("    payloads: {{p: {path}}}\n"));
    let dir = directory(&[
        ("http/good.yaml", &with("good", "helpers/words.txt")),
        ("http/also.yaml", &with("also", "helpers/words.txt")),
        ("http/none.yaml", &with("none", "helpers/none.txt")),
        ("http/linked.yaml", &with("linked", "helpers/link.txt")),
        ("http/folder.yaml", &with("folder", "away/words.txt")),
        ("http/is-dir.yaml", &with("is-dir", "helpers/inner")),
        ("http/empty.yaml", &with("empty", "helpers/empty.txt")),
        ("http/long.yaml", &with("long", "helpers/long.txt")),
        ("http/secret.yaml", &with("secret", ".teapot/x.txt")),
        ("helpers/words.txt", "a\nb\n"),
        ("helpers/empty.txt", "\n\n"),
        ("helpers/long.txt", &"x\n".repeat(100_001)),
        ("helpers/inner/x", ""),
        (".teapot/x.txt", "a\n"),
    ]);
    let target = outside.path().join("words.txt");
    symlink(target, dir.path().join("helpers/link.txt")).expect("link");
    symlink(outside.path(), dir.path().join("away")).expect("link");

    let all = listed(dir.path(), |_| {});
    assert_eq!(paths(&all), ["http/also.yaml", "http/good.yaml"]);
    let not = listed(dir.path(), |args| args.unsupported = true);
    for (path, detail) in [
        ("http/none.yaml", "no such file"),
        ("http/linked.yaml", "link"),
        ("http/folder.yaml", "link"),
        ("http/is-dir.yaml", "regular"),
        ("http/empty.yaml", "empty"),
        ("http/long.yaml", "100000"),
        ("http/secret.yaml", ".teapot"),
    ] {
        let (is, why) = reason_of(&not, path);
        assert!(
            is == "payload-file" && why.contains(detail),
            "{path}: {why}"
        );
    }
    // Of a part of the checkout they are outside.
    let part = listed(&dir.path().join("http"), |_| {});
    assert_eq!((part.supported, part.unsupported), (0, 9));
}

#[test]
fn a_directory_over_a_bound_is_refused_and_not_counted_in_part() {
    const REGEX: &str = "    matchers:\n      - type: regex\n        regex: ['a+']\n";
    let good = template("a", "    payloads: {p: words.txt}\n");
    let dir = directory(&[
        ("a.yaml", &good),
        ("b.yaml", &template("b", "")),
        ("1/2/c.yaml", &template("c", REGEX)),
        ("words.txt", &"word\n".repeat(1000)),
    ]);
    let size: u64 = ["a.yaml", "b.yaml", "1/2/c.yaml", "words.txt"]
        .iter()
        .map(|name| fs::metadata(dir.path().join(name)).expect("size").len())
        .sum();
    let cost = nuclei::judge(template("c", REGEX).as_bytes()).cost;
    assert!(cost > 0);
    let exact = Bounds {
        files: 3,
        bytes: size,
        levels: 3,
        // The three files, two directories and the words.
        names: 6,
        cost,
    };
    let out = listed_with(dir.path(), exact, |_| {}).expect("just fits");
    assert_eq!(out.supported, 3);
    for less in [
        Bounds { files: 2, ..exact },
        Bounds {
            bytes: size - 1,
            ..exact
        },
        Bounds { levels: 2, ..exact },
        Bounds { names: 5, ..exact },
        Bounds {
            cost: cost - 1,
            ..exact
        },
    ] {
        let error = listed_with(dir.path(), less, |_| {}).expect_err("over");
        assert_eq!(error.reason(), reasons::TOO_MANY, "{less:?}");
    }
    let nowhere = dir.path().join("nowhere");
    for bad in [nowhere, dir.path().join("a.yaml")] {
        let error = listed_with(&bad, exact, |_| {}).expect_err("no directory");
        assert_eq!(error.reason(), reasons::UNREADABLE);
    }
}

/// Names are counted as they are read, before any is kept or gone into: many in one
/// directory, a tree of empty ones, and files that are no templates.
#[test]
fn names_without_end_are_not_collected() {
    let few = Bounds {
        files: 10,
        names: 30,
        ..LARGE
    };
    let refused = |dir: &Path| {
        let error = listed_with(dir, few, |_| {}).expect_err("too many");
        assert_eq!(error.reason(), reasons::TOO_MANY);
        error.to_string()
    };
    let many = |name: fn(usize) -> String, text: &str| {
        let dir = directory(&[]);
        for n in 0..31 {
            fs::write(dir.path().join(name(n)), text).expect("file");
        }
        dir
    };
    // Refused by their number, though not one of them could be read as a template.
    let files = refused(many(|n| format!("{n}.yaml"), "a: [").path());
    assert!(files.contains("10 templates"), "{files}");
    let others = refused(many(|n| format!("{n}.txt"), "").path());
    assert!(others.contains("30 names"), "{others}");
    let hidden = refused(many(|n| format!(".{n}"), "").path());
    assert!(hidden.contains("30 names"), "{hidden}");
    let tree = directory(&[]);
    for n in 0..31 {
        fs::create_dir_all(tree.path().join(format!("{}/{n}", n % 5))).expect("directory");
    }
    assert!(refused(tree.path()).contains("30 names"));
}

/// A call that is given up ends before the next file.
#[test]
fn a_call_that_is_given_up_ends() {
    let dir = directory(&[("a.yaml", &template("a", ""))]);
    let wanted = wanted(dir.path(), |_| {});
    let error = list(&wanted, LARGE, &AtomicBool::new(true)).expect_err("given up");
    assert_eq!(error.reason(), reasons::CANCELLED);

    // As on the engine: dropping the call sets the flag its thread looks at.
    let cancel = CancelOnDrop(Arc::default());
    let flag = Arc::clone(&cancel.0);
    let (ended, end) = mpsc::channel();
    let running = on_thread(move || {
        while !flag.load(Ordering::Relaxed) {
            std::thread::yield_now();
        }
        let _ = ended.send(list(&wanted, LARGE, &flag).is_err());
    });
    drop((running.expect("a thread"), cancel));
    let seen = end.recv_timeout(Duration::from_secs(30));
    assert!(seen.expect("the thread ends"));
}

/// Review of bn-2c0uw, th-24t2e3 and th-38ehh9: a collection can bring the link that DIR
/// is, so no part of it is followed. The message says which, and what to give instead.
#[test]
fn a_directory_that_is_a_link_or_behind_one_is_refused() {
    let private = directory(&[("in/secret.yaml", &template("secret", ""))]);
    let private = private.path().to_owned();
    let checkout = directory(&[("inner/a.yaml", &template("a", ""))]);
    let checkout = checkout.path().to_owned();
    symlink(&private, checkout.join("templates")).expect("link");
    symlink("/nowhere", checkout.join("broken")).expect("link");
    symlink(private.join("in"), checkout.join("inner/deep")).expect("link");
    let inner = private.join("in");
    for (dir, link, to) in [
        ("templates", "templates", &private),
        ("templates/", "templates", &private),
        ("templates/in", "templates", &private),
        ("templates/none", "templates", &private),
        ("inner/../templates/./in", "inner/../templates", &private),
        ("templates/../checkout", "templates", &private),
        ("inner/deep", "inner/deep", &inner),
        ("broken", "broken", &PathBuf::from("/nowhere")),
    ] {
        let error = listed_with(&checkout.join(dir), LARGE, |_| {}).expect_err(dir);
        assert_eq!(error.reason(), reasons::UNREADABLE, "{dir}");
        let text = error.to_string();
        let link = checkout.join(link);
        let says = format!("`{}` is a link to `{}`", link.display(), to.display());
        assert!(text.contains(&says), "{text}");
    }
    // Round 2: it does not say whether anything is there.
    let target = checkout.join("target");
    symlink(&target, checkout.join("link")).expect("link");
    let refused = || {
        ["link", "link/in"].map(|dir| {
            let error = listed_with(&checkout.join(dir), LARGE, |_| {});
            format!("{:?}", error.expect_err("a link"))
        })
    };
    let absent = refused();
    fs::create_dir_all(target.join("in")).expect("directory");
    assert_eq!(refused(), absent);
    // What a link says is taken as it is, not made absolute.
    symlink("../x/./y", checkout.join("relative")).expect("link");
    let error = listed_with(&checkout.join("relative"), LARGE, |_| {}).expect_err("a link");
    assert!(
        error.to_string().contains("a link to `../x/./y`"),
        "{error:?}"
    );
    // `..` is no link, and the real directory is taken.
    for dir in [checkout.join("inner/../inner/."), private] {
        assert_eq!(listed(&dir, |_| {}).supported, 1, "{}", dir.display());
    }
    // The name of a link and of what it leads to are foreign texts.
    let odd = checkout.join("odd\u{1b}[31m\u{202e}");
    fs::create_dir(&odd).expect("directory");
    symlink(&odd, checkout.join("l\u{1b}\n")).expect("link");
    let error = listed_with(&checkout.join("l\u{1b}\n"), LARGE, |_| {}).expect_err("a link");
    let text = error.to_string();
    assert!(!text.contains(['\u{1b}', '\n', '\u{202e}']), "{text:?}");
    assert!(text.contains(r"odd\u{1b}[31m\u{202e}"), "{text}");
}

/// A file that never ends, and what was read of it.
struct Endless<'a> {
    read: &'a AtomicU64,
    /// Gives the call up once this much was read.
    cancel: Option<(u64, &'a AtomicBool)>,
}

impl Read for Endless<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let line = b"word\n".iter().cycle();
        buffer
            .iter_mut()
            .zip(line)
            .for_each(|(to, from)| *to = *from);
        let read = self.read.fetch_add(buffer.len() as u64, Ordering::Relaxed);
        if let Some((after, cancel)) = self.cancel
            && read >= after
        {
            cancel.store(true, Ordering::Relaxed);
        }
        Ok(buffer.len())
    }
}

/// Review, th-ypp0xa: bytes are counted as they are read, whatever size a file said it
/// has. Many that grow meanwhile end at the bound, and a long read ends with the call.
#[test]
fn a_file_that_grows_is_read_up_to_what_is_left_and_no_further() {
    let dir = directory(&[]);
    let wanted = wanted(dir.path(), |_| {});
    let root = || open_dir(&wanted).expect("opens");
    let (read, cancel) = (AtomicU64::new(0), AtomicBool::new(false));
    let bounds = Bounds {
        bytes: 100_000,
        ..LARGE
    };
    let mut listing = Listing::new(&wanted, bounds, &cancel, root());
    // Lines of a payload file, 4 of 5 bytes each: under their own limits.
    let small = listing.payload_lines(&b"word\n".repeat(10_000)[..]);
    assert_eq!(small.expect("fits"), None);
    let endless = Endless {
        read: &read,
        cancel: None,
    };
    let error = listing.payload_lines(endless).expect_err("over");
    assert_eq!(error.reason(), reasons::TOO_MANY);
    // One byte more shows that there is more.
    assert_eq!(read.load(Ordering::Relaxed), 50_001);

    // To the last byte it fits.
    let mut listing = Listing::new(&wanted, bounds, &cancel, root());
    let exact = listing.payload_lines(&b"word\n".repeat(20_000)[..]);
    assert_eq!(exact.expect("just fits"), None);
    let nothing = listing.payload_lines(&b""[..]);
    assert_eq!(
        nothing.expect("nothing to read"),
        Some("it is empty".to_owned())
    );
    assert!(listing.payload_lines(&b"a"[..]).is_err());

    // Given up in the middle of a file.
    read.store(0, Ordering::Relaxed);
    let mut listing = Listing::new(&wanted, LARGE, &cancel, root());
    let endless = Endless {
        read: &read,
        cancel: Some((100_000, &cancel)),
    };
    let error = listing.payload_lines(endless).expect_err("given up");
    assert_eq!(error.reason(), reasons::CANCELLED);
    let read = read.load(Ordering::Relaxed);
    assert!((100_000..200_000).contains(&read), "{read}");
}
