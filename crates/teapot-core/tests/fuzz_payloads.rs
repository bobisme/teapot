//! Payload files read from a real disk (bn-3ihl). The unit tests use readers
//! made in memory; this one proves the [`FileOpener`] contract with `std::fs`,
//! a sparse 1 GB file and a link into `.teapot/`. Files go under
//! `CARGO_TARGET_TMPDIR` (on disk, not the RAM tmpfs).

#![allow(clippy::unwrap_used, reason = "tests")]

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use teapot_core::fuzz::payloads::{
    FileInput, FileOpener, MAX_SCAN_BYTES, PayloadError, PayloadSpec, is_project_secret_path,
};

/// The opener the engine will write: open as given, resolve links, refuse
/// `.teapot/`, refuse what is not a regular file.
struct DiskOpener;

impl FileOpener for DiskOpener {
    fn open<'a>(&'a self, path: &Path) -> io::Result<FileInput<'a>> {
        let real = fs::canonicalize(path)?;
        if is_project_secret_path(&real) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let file = File::open(&real)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(FileInput {
            reader: Box::new(file),
            len: Some(meta.len()),
        })
    }
}

fn dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join("fuzz_payloads")
        .join(name);
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn payloads_file_on_disk_streams_lines_with_bytes_intact() {
    let d = dir("lines");
    let path = d.join("words.txt");
    fs::write(&path, b"alpha\r\nbe\0ta\n\xff\xfe\n\ngamma").unwrap();
    let spec = PayloadSpec::parse(path.to_str().unwrap()).unwrap();
    let p = spec.open(&DiskOpener, None).unwrap();
    assert!(!p.expected().exact);
    assert_eq!(
        p.collect::<Vec<_>>(),
        [
            b"alpha".to_vec(),
            b"be\0ta".to_vec(),
            b"\xff\xfe".to_vec(),
            b"gamma".to_vec()
        ]
    );
}

#[test]
fn payloads_file_sparse_gigabyte_is_never_read_whole() {
    let d = dir("sparse");
    let path = d.join("huge.bin");
    // A sparse 1 GiB file of zero bytes: one endless line with no newline.
    let f = File::create(&path).unwrap();
    f.set_len(1 << 30).unwrap();
    let mut p = PayloadSpec::parse(path.to_str().unwrap())
        .unwrap()
        .open(&DiskOpener, None)
        .unwrap();
    assert_eq!(p.by_ref().count(), 0);
    assert!(p.bytes_read() < (1 << 30), "{}", p.bytes_read());
    assert!(p.bytes_read() <= MAX_SCAN_BYTES + 8192);
    assert!(
        p.notes()
            .iter()
            .any(|n| n.contains("stopped reading after"))
    );

    // Many short lines: the cap stops the read long before the end.
    let path = d.join("lines.txt");
    let mut f = File::create(&path).unwrap();
    let block = "line\n".repeat(20_000);
    for _ in 0..40 {
        f.write_all(block.as_bytes()).unwrap();
    }
    drop(f);
    let mut p = PayloadSpec::parse(path.to_str().unwrap())
        .unwrap()
        .open(&DiskOpener, None)
        .unwrap();
    assert_eq!(p.by_ref().count(), 100_000);
    // 100,000 lines of 5 bytes, plus the look-ahead buffer; the file has 4 MB.
    assert!(p.bytes_read() < 500_000 + 2 * 8192, "{}", p.bytes_read());
}

#[cfg(unix)]
#[test]
fn payloads_file_through_a_link_into_the_project_dir_is_refused() {
    let d = dir("link");
    fs::create_dir_all(d.join(".teapot")).unwrap();
    fs::write(d.join(".teapot").join("secrets.txt"), b"hunter2\n").unwrap();
    std::os::unix::fs::symlink(
        d.join(".teapot").join("secrets.txt"),
        d.join("innocent.txt"),
    )
    .unwrap();
    let spec = PayloadSpec::parse(d.join("innocent.txt").to_str().unwrap()).unwrap();
    let e = spec.open(&DiskOpener, None).unwrap_err();
    assert!(
        matches!(
            e,
            PayloadError::File {
                kind: io::ErrorKind::PermissionDenied,
                ..
            }
        ),
        "{e}"
    );
    assert!(!e.to_string().contains("hunter2"));
    // The path as typed is refused before any open.
    let e =
        PayloadSpec::parse(d.join(".teapot").join("secrets.txt").to_str().unwrap()).unwrap_err();
    assert!(matches!(e, PayloadError::SecretPath { .. }));
}

#[test]
fn payloads_file_missing_or_a_directory_is_an_error_without_content() {
    let d = dir("missing");
    for name in ["nope.txt", "."] {
        let path = d.join(name);
        let e = PayloadSpec::parse(path.to_str().unwrap())
            .unwrap()
            .open(&DiskOpener, None)
            .unwrap_err();
        assert!(matches!(e, PayloadError::File { .. }), "{e}");
    }
}
