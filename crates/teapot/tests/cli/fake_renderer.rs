//! bn-3a3c: a stand-in for a Chromium renderer, for the fake browsers.
//!
//! The engine passes a browser's sandbox gate only when it reads, in
//! `/proc`, at least one descendant of the browser whose command line holds
//! `--type=renderer` and whose `Seccomp:` mode is 2. A fake browser starts
//! this test binary as that descendant ([`SPAWN`]): [`role_fake_renderer`]
//! installs a real seccomp filter (one that allows every call) on every
//! thread, then waits until its parent, the fake browser, is gone.

/// The shell line a fake browser runs first: this binary as its renderer,
/// with `--type=renderer` on its command line (after `--`, a filter that
/// matches no test) and without the browser's `DevTools` pipes.
/// A plain `if`, not `&&`: a backgrounded list would run in a subshell,
/// which would then be the renderer's parent and outlive the browser.
pub const SPAWN: &str = r#"if [ -n "$FAKE_RENDERER" ]; then FAKE_RENDERER_ROLE=1 "$FAKE_RENDERER" --ignored --exact fake_renderer::role_fake_renderer -- --type=renderer </dev/null >/dev/null 2>&1 3<&- 4>&- & fi"#;

/// The variable that names this binary for [`SPAWN`].
pub const ENV: &str = "FAKE_RENDERER";

/// This test binary, for [`ENV`].
pub fn exe() -> std::path::PathBuf {
    std::env::current_exe().expect("the test binary")
}

#[test]
#[ignore = "a role of the fake browsers: a renderer under a seccomp filter"]
fn role_fake_renderer() {
    if std::env::var_os("FAKE_RENDERER_ROLE").is_none() {
        return;
    }
    // BPF_RET | BPF_K, SECCOMP_RET_ALLOW: every call is allowed. On every
    // thread (TSYNC), so `/proc/<pid>/status` shows mode 2 for the process.
    let allow = vec![seccompiler::sock_filter {
        code: 0x06,
        jt: 0,
        jf: 0,
        k: 0x7fff_0000,
    }];
    seccompiler::apply_filter_all_threads(&allow).expect("seccomp filter");
    let parent = std::os::unix::process::parent_id();
    for _ in 0..12_000 {
        if std::os::unix::process::parent_id() != parent {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
}
