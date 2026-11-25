use std::fs;
use std::sync::OnceLock;

use teapot_store::open::{open_write, side_files};
use teapot_store::project::{Acquired, ProjectDir};

/// Build the empty schema once per test process. Acquiring each scenario's
/// independent on-disk copy checks its schema and creates a fresh project ID.
pub fn acquire_empty(dir: &ProjectDir, instance: &str) -> Acquired {
    static EMPTY: OnceLock<Vec<u8>> = OnceLock::new();
    let empty = EMPTY.get_or_init(|| {
        let tmp = tempfile::tempdir().expect("schema template directory");
        let dir = ProjectDir::new(tmp.path());
        let acquired = dir.acquire("lab-template").expect("acquire template");
        let conn = open_write(&dir, &acquired.lock).expect("open template");
        conn.execute("DELETE FROM project", [])
            .expect("clear template project ID");
        conn.close().expect("close schema template");
        let db = dir.db_path();
        assert!(
            side_files(&db).into_iter().all(|path| !path.exists()),
            "the closed template must not depend on WAL side files"
        );
        fs::read(db).expect("read schema template")
    });
    fs::create_dir(dir.store()).expect("create store");
    fs::write(dir.db_path(), empty).expect("copy schema template");
    dir.acquire(instance).expect("acquire")
}
