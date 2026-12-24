//! A P-256 root as teapot made them before bn-1it7i, for tests: the two files
//! of `tests/p256-root/`, whose `README.md` says how they were made.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::Path;

use time::OffsetDateTime;
use time::macros::datetime;

use super::authority::{CERT_MODE, CaStore, DIR_MODE, KEY_MODE};

/// `teapot-ca.key`. A public test key: it protects nothing.
pub const KEY_PEM: &str = include_str!("../../tests/p256-root/teapot-ca.key");
/// `teapot-ca.pem`.
pub const CERT_PEM: &str = include_str!("../../tests/p256-root/teapot-ca.pem");
/// When it was made. It is valid from a day before to three years after.
pub const MADE: OffsetDateTime = datetime!(2026-12-24 00:00:00 UTC);

/// Writes the root where `store` looks for it, with teapot's modes.
pub fn install(store: &CaStore) {
    DirBuilder::new()
        .recursive(true)
        .mode(DIR_MODE)
        .create(store.dir())
        .expect("CA directory");
    for (path, text, mode) in [
        (store.key_path(), KEY_PEM, KEY_MODE),
        (store.cert_path(), CERT_PEM, CERT_MODE),
    ] {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)
            .and_then(|mut file| file.write_all(text.as_bytes()))
            .expect("CA file");
    }
}

/// One file as it is on disk: mode, inode, modification time and contents. A
/// file written again with the same bytes differs.
type OnDisk = (u32, u64, i64, i64, Vec<u8>);

/// Every file in `dir`, by name.
pub fn files(dir: &Path) -> BTreeMap<String, OnDisk> {
    fs::read_dir(dir)
        .expect("CA directory")
        .map(|entry| {
            let entry = entry.expect("entry");
            let meta = entry.metadata().expect("metadata");
            let bytes = fs::read(entry.path()).expect("a file, not a directory");
            (
                entry.file_name().to_string_lossy().into_owned(),
                (
                    meta.mode(),
                    meta.ino(),
                    meta.mtime(),
                    meta.mtime_nsec(),
                    bytes,
                ),
            )
        })
        .collect()
}
