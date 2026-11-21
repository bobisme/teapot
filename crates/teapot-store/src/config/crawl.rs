//! The `[crawl]` config section: the crawl frontier's options
//! (`teapot_core::crawl::Options`, plan 9.1) and browser mode's quiet wait.
//!
//! ```toml
//! [crawl]
//! max-depth = 5          # links followed from a seed
//! max-pages = 10000      # requests one crawl queues in all
//! max-queue = 10000      # requests waiting at once
//! max-seen = 100000      # requests remembered for deduplication
//! per-shape = 3          # samples per endpoint shape (/item/{id})
//! siblings = 20          # children per parent path (/users/alice, /users/bob, ...)
//! root-siblings = 200    # children of the root path / (about, pricing, docs, ...)
//! max-url-bytes = 4096   # longest URL requested
//! max-kept-bytes = 67108864
//! max-examples = 20      # skipped URLs listed per reason (counts are exact)
//! forms = "get"          # "get": GET forms only; "all": POST forms too (state-changing)
//! robots = "list"        # "list": Disallow paths are listed, not fetched; "follow": fetched
//! avoid = ["archive"]    # destructive words ADDED to the built-in list
//! quiet-max = 5          # browser mode: seconds a page may take to go quiet
//! ```
//!
//! Every number has a default and a hard ceiling
//! (`teapot_core::crawl::bounds`); a value outside is refused at load. The
//! `crawl start` flags (bn-32p3) override these per crawl within the same
//! bounds. `avoid` adds to `teapot_core::crawl::DEFAULT_AVOID` and never
//! replaces it (lead). The per-host rate and the time budget are not here:
//! they are the jobs' (`[jobs]`, bn-1woy), shared by every job on a host.
//! `quiet-max` is read by browser exploration (bn-1gy3), passed by bn-11yf.
//!
//! Owner: bn-3n26 (`quiet-max` added here for bn-1gy3, lead). Registered in
//! `super::SECTIONS` under its slot. M4, notes/m4-layout.md.

use serde::{Deserialize, Serialize};
use teapot_core::crawl::{Avoid, AvoidError, FormsMode, Options, OptionsError, RobotsMode, bounds};

use super::Applies::AtStart;
use super::{KeyInfo, Section};

/// Default of `quiet-max`, in seconds.
pub const QUIET_MAX_DEFAULT: u64 = 5;
/// Least `quiet-max`.
pub const QUIET_MAX_MIN: u64 = 1;
/// Largest `quiet-max`.
pub const QUIET_MAX_MAX: u64 = 60;

/// Section `crawl` as written in `config.toml`; an absent key takes the
/// frontier's default.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Crawl {
    /// Links followed from a seed.
    pub max_depth: Option<u64>,
    /// Requests one crawl queues in all.
    pub max_pages: Option<u64>,
    /// Requests waiting at once.
    pub max_queue: Option<u64>,
    /// Requests remembered for deduplication.
    pub max_seen: Option<u64>,
    /// Samples per endpoint shape.
    pub per_shape: Option<u64>,
    /// Children per parent path.
    pub siblings: Option<u64>,
    /// Children of the root path `/`.
    pub root_siblings: Option<u64>,
    /// Longest URL requested, in bytes.
    pub max_url_bytes: Option<u64>,
    /// Bytes the frontier keeps in all.
    pub max_kept_bytes: Option<u64>,
    /// Skipped candidates listed per reason.
    pub max_examples: Option<u64>,
    /// Which forms are submitted.
    pub forms: Option<FormsMode>,
    /// What `robots.txt` `Disallow:` paths get.
    pub robots: Option<RobotsMode>,
    /// Destructive words added to the built-in list.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avoid: Option<Vec<String>>,
    /// Browser mode: seconds a page may take to go quiet.
    pub quiet_max: Option<u64>,
}

/// `[crawl]` holds a value the frontier refuses.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CrawlConfigError {
    /// A number outside its bound.
    #[error(transparent)]
    Bound(#[from] OptionsError),
    /// A bad avoid list.
    #[error("crawl.avoid: {0}")]
    Avoid(#[from] AvoidError),
    /// `quiet-max` outside its range.
    #[error("crawl option quiet-max is {0}; it must be {QUIET_MAX_MIN} to {QUIET_MAX_MAX}")]
    QuietMax(u64),
}

impl Crawl {
    /// The frontier options this section gives (defaults for what is
    /// absent, `avoid` added to the built-in list), checked against their
    /// bounds.
    ///
    /// # Errors
    ///
    /// [`CrawlConfigError`] for a number outside its bound or a bad avoid
    /// word.
    pub fn options(&self) -> Result<Options, CrawlConfigError> {
        let d = Options::default();
        let avoid = match &self.avoid {
            None => d.avoid.clone(),
            Some(words) => Avoid::with_defaults(words)?,
        };
        let options = Options {
            max_depth: self.max_depth.unwrap_or(d.max_depth),
            max_pages: self.max_pages.unwrap_or(d.max_pages),
            max_queue: self.max_queue.unwrap_or(d.max_queue),
            max_seen: self.max_seen.unwrap_or(d.max_seen),
            per_shape: self.per_shape.unwrap_or(d.per_shape),
            siblings: self.siblings.unwrap_or(d.siblings),
            root_siblings: self.root_siblings.unwrap_or(d.root_siblings),
            max_url_bytes: self.max_url_bytes.unwrap_or(d.max_url_bytes),
            max_kept_bytes: self.max_kept_bytes.unwrap_or(d.max_kept_bytes),
            max_examples: self.max_examples.unwrap_or(d.max_examples),
            forms: self.forms.unwrap_or(d.forms),
            robots: self.robots.unwrap_or(d.robots),
            avoid,
        };
        options.check()?;
        Ok(options)
    }

    /// `quiet-max` in seconds (default [`QUIET_MAX_DEFAULT`]).
    ///
    /// # Errors
    ///
    /// [`CrawlConfigError::QuietMax`] under [`QUIET_MAX_MIN`] or over
    /// [`QUIET_MAX_MAX`].
    pub fn quiet_max_secs(&self) -> Result<u64, CrawlConfigError> {
        let secs = self.quiet_max.unwrap_or(QUIET_MAX_DEFAULT);
        if (QUIET_MAX_MIN..=QUIET_MAX_MAX).contains(&secs) {
            Ok(secs)
        } else {
            Err(CrawlConfigError::QuietMax(secs))
        }
    }
}

const fn number(
    key: &'static str,
    b: bounds::Bound,
    default: &'static str,
    help: &'static str,
) -> KeyInfo {
    KeyInfo::new(key, "integer", Some(default), AtStart, help).range(b.min, b.max)
}

impl Section for Crawl {
    const NAME: &'static str = "crawl";
    const KEYS: &'static [KeyInfo] = &[
        number(
            "crawl.max-depth",
            bounds::MAX_DEPTH,
            "5",
            "Links followed from a seed (a seed is depth 0)",
        ),
        number(
            "crawl.max-pages",
            bounds::MAX_PAGES,
            "10000",
            "Requests one crawl queues in all",
        ),
        number(
            "crawl.max-queue",
            bounds::MAX_QUEUE,
            "10000",
            "Requests waiting at once; more are skipped as queue-full",
        ),
        number(
            "crawl.max-seen",
            bounds::MAX_SEEN,
            "100000",
            "Requests remembered for deduplication; more are skipped as memory-full",
        ),
        number(
            "crawl.per-shape",
            bounds::PER_SHAPE,
            "3",
            "Samples requested per endpoint shape (/item/1 and /item/2 are one shape)",
        ),
        number(
            "crawl.siblings",
            bounds::SIBLINGS,
            "20",
            "Children requested per parent path (/users/alice, /users/bob, ...); root-siblings applies at /",
        ),
        number(
            "crawl.root-siblings",
            bounds::ROOT_SIBLINGS,
            "200",
            "Children requested of the root path / (a site's top-level sections)",
        ),
        number(
            "crawl.max-url-bytes",
            bounds::MAX_URL_BYTES,
            "4096",
            "Longest URL requested, in bytes",
        ),
        number(
            "crawl.max-kept-bytes",
            bounds::MAX_KEPT_BYTES,
            "67108864",
            "Bytes of URLs and reasons the frontier keeps in all",
        ),
        number(
            "crawl.max-examples",
            bounds::MAX_EXAMPLES,
            "20",
            "Skipped URLs listed per reason in crawl status (the counts are exact)",
        ),
        KeyInfo::new(
            "crawl.forms",
            "enum:get|all",
            Some("\"get\""),
            AtStart,
            "get submits GET forms with dummy values; all also POST forms, which change state",
        ),
        KeyInfo::new(
            "crawl.robots",
            "enum:list|follow",
            Some("\"list\""),
            AtStart,
            "list shows robots.txt Disallow paths as found, not fetched; follow fetches them",
        ),
        KeyInfo::new(
            "crawl.avoid",
            "string-list",
            Some("[]"),
            AtStart,
            "Destructive words added to the built-in list (logout, delete, ...); a link, form or label holding one is not requested",
        ),
        KeyInfo::new(
            "crawl.quiet-max",
            "integer",
            Some("5"),
            AtStart,
            "Browser mode: seconds a page may take for its network to go quiet",
        )
        .range(QUIET_MAX_MIN, QUIET_MAX_MAX),
    ];

    fn check_range(&self) -> Result<(), String> {
        self.options()
            .map(drop)
            .and_then(|()| self.quiet_max_secs().map(drop))
            .map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Config, SectionEntry, entry};
    use teapot_core::crawl::DEFAULT_AVOID;

    static REGISTRY: &[SectionEntry] = &[entry::<Crawl>()];

    fn load(text: &str) -> Result<Config, crate::config::ConfigError> {
        let tmp = tempfile::tempdir().expect("tempdir");
        let path = tmp.path().join("config.toml");
        std::fs::write(&path, text).expect("write");
        Config::load_with(&path, REGISTRY)
    }

    fn crawl(text: &str) -> Crawl {
        load(text)
            .expect("load")
            .section::<Crawl>()
            .expect("section")
    }

    #[test]
    fn absent_section_is_the_frontier_defaults() {
        let c = crawl("");
        assert_eq!(c.options().expect("options"), Options::default());
        assert_eq!(c.quiet_max_secs().expect("quiet"), QUIET_MAX_DEFAULT);
    }

    #[test]
    fn keys_set_the_options() {
        let c = crawl(
            "[crawl]\nper-shape = 1\nsiblings = 5\nforms = \"all\"\nrobots = \"follow\"\navoid = [\"frobnicate\"]\nquiet-max = 9\n",
        );
        let o = c.options().expect("options");
        assert_eq!(o.per_shape, 1);
        assert_eq!(o.siblings, 5);
        assert_eq!(o.root_siblings, 200);
        let r = crawl("[crawl]\nroot-siblings = 50\n")
            .options()
            .expect("options");
        assert_eq!(r.root_siblings, 50);
        assert!(load("[crawl]\nroot-siblings = 0\n").is_err());
        assert_eq!(o.forms, FormsMode::All);
        assert_eq!(o.robots, RobotsMode::Follow);
        assert_eq!(c.quiet_max_secs().expect("quiet"), 9);
    }

    #[test]
    fn avoid_adds_to_the_built_in_list_and_never_replaces_it() {
        let o = crawl("[crawl]\navoid = [\"frobnicate\"]\n")
            .options()
            .expect("options");
        assert_eq!(o.avoid.words().len(), DEFAULT_AVOID.len() + 1);
        assert_eq!(o.avoid.match_text("Frobnicate all"), Some("frobnicate"));
        assert_eq!(o.avoid.match_text("Log out"), Some("logout"));
        let empty = crawl("[crawl]\navoid = []\n").options().expect("options");
        assert_eq!(empty.avoid, Options::default().avoid);
    }

    #[test]
    fn values_out_of_bounds_and_bad_words_are_refused() {
        assert!(load("[crawl]\nper-shape = 0\n").is_err());
        assert!(load("[crawl]\nmax-queue = 1000001\n").is_err());
        assert!(load("[crawl]\navoid = [\"--\"]\n").is_err());
        assert!(load("[crawl]\nforms = \"post\"\n").is_err());
        assert!(load("[crawl]\nquiet-max = 0\n").is_err());
        assert!(load("[crawl]\nquiet-max = 61\n").is_err());
        assert!(load("[crawl]\nrate = 10\n").is_err());
    }

    #[test]
    fn documented_defaults_are_the_frontier_defaults() {
        for (info, bound) in Crawl::KEYS.iter().zip(bounds::ALL) {
            assert_eq!(info.key, format!("crawl.{}", bound.key));
            assert_eq!(info.default, Some(bound.default.to_string()).as_deref());
        }
    }
}
