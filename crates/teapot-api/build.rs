use std::env;
use std::fs;

fn locked_version<'a>(lock: &'a str, package: &str) -> &'a str {
    let mut matches = lock.split("\n[[package]]\n").filter_map(|entry| {
        let mut lines = entry.lines();
        let name = lines.next()?.strip_prefix("name = \"")?.strip_suffix('"')?;
        if name != package {
            return None;
        }
        lines
            .next()?
            .strip_prefix("version = \"")?
            .strip_suffix('"')
    });
    let version = matches
        .next()
        .unwrap_or_else(|| panic!("{package} is missing from Cargo.lock"));
    assert!(
        matches.next().is_none(),
        "multiple locked versions of {package}; select the reported version explicitly"
    );
    version
}

fn main() {
    let lock_path = "../../Cargo.lock";
    println!("cargo:rerun-if-changed={lock_path}");
    let lock = fs::read_to_string(lock_path).expect("read workspace Cargo.lock");
    let target = env::var("TARGET").expect("Cargo supplies the build target");
    println!("cargo:rustc-env=TEAPOT_BUILD_TARGET={target}");
    for (package, key) in [
        ("asupersync", "TEAPOT_ASUPERSYNC_VERSION"),
        ("ftui-core", "TEAPOT_FTUI_VERSION"),
    ] {
        println!("cargo:rustc-env={key}={}", locked_version(&lock, package));
    }
}
