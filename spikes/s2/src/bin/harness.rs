//! Pty harness for spike 2.
//!
//! Spawns the TUI on a fresh pseudo-terminal (it becomes the session's
//! controlling tty, since ftui's native backend opens /dev/tty), injects key
//! bytes, and reads the output stream through an independent emulator
//! (`vt100`). Both sides are timestamped with CLOCK_MONOTONIC.
//!
//! Key-to-paint: the TUI shows `K:<n>` (keys handled) in its status line. For
//! each injected key the harness records the time from `write()` of the key
//! bytes to the `read()` whose bytes make the emulated screen show the new `n`.
//!
//! Usage: harness [options] -- <tui binary> [tui args]
//!   --cols N --rows N         terminal size (160x48)
//!   --warmup S                seconds before measuring (5)
//!   --duration S              measurement window in seconds (35)
//!   --keys cursor|filter|none what to inject (cursor = alternate Up/Down)
//!   --interval-ms N           mean gap between keys (100, uniformly 50..150)
//!   --stall none|ui|noread|writer   stall kind, 10 s, starting at --stall-at
//!   --stall-at S              seconds into the window (10)
//!   --wake                    sparse mode: measure produce-to-paint via --trace file
//!   --trace PATH              trace file the TUI writes (wake mode)
//!   --out PREFIX              write PREFIX.samples.csv, PREFIX.proc.csv, PREFIX.screen.txt
//!   --paint-marker            enable teapot's opt-in paint counter
//!   --term-program NAME       TERM_PROGRAM for the TUI (Ghostty: enables DEC 2026 sync output)

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Duration;

use teapot_spike_s2::flow::Rng;
use teapot_spike_s2::mono_ns;

struct Opts {
    cols: u16,
    rows: u16,
    warmup: f64,
    duration: f64,
    keys: String,
    interval_ms: u64,
    stall: String,
    stall_at: f64,
    wake: bool,
    trace: Option<String>,
    out: Option<String>,
    term_program: String,
    paint_marker: bool,
    cmd: Vec<String>,
}

fn parse() -> Opts {
    let mut o = Opts {
        cols: 160,
        rows: 48,
        warmup: 5.0,
        duration: 35.0,
        keys: "cursor".into(),
        interval_ms: 100,
        stall: "none".into(),
        stall_at: 10.0,
        wake: false,
        trace: None,
        out: None,
        term_program: "Ghostty".into(),
        paint_marker: false,
        cmd: vec![],
    };
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        if k == "--" {
            o.cmd = it.collect();
            break;
        }
        let mut v = || it.next().expect("missing value");
        match k.as_str() {
            "--cols" => o.cols = v().parse().unwrap(),
            "--rows" => o.rows = v().parse().unwrap(),
            "--warmup" => o.warmup = v().parse().unwrap(),
            "--duration" => o.duration = v().parse().unwrap(),
            "--keys" => o.keys = v(),
            "--interval-ms" => o.interval_ms = v().parse().unwrap(),
            "--stall" => o.stall = v(),
            "--stall-at" => o.stall_at = v().parse().unwrap(),
            "--wake" => o.wake = true,
            "--trace" => o.trace = Some(v()),
            "--out" => o.out = Some(v()),
            "--term-program" => o.term_program = v(),
            "--paint-marker" => o.paint_marker = true,
            other => panic!("unknown option {other}"),
        }
    }
    assert!(!o.cmd.is_empty(), "need -- <cmd>");
    o
}

/// Paint observations shared between the reader thread and the driver.
#[derive(Default)]
struct Painted {
    /// Highest K seen on screen, and when.
    k: u64,
    k_ns: u64,
    store: Option<StorePaint>,
    /// Wake mode: first time each flow id was seen on screen.
    ids: BTreeMap<u64, u64>,
    /// Frames delimited by DEC 2026 markers (0 = terminal sync not in use).
    sync_frames: u64,
}

#[derive(Clone, Copy)]
struct StorePaint {
    rows: u64,
    epoch: u64,
    end_seq: u64,
    source_gaps: u64,
    loading: u8,
}

impl StorePaint {
    fn parse(marker: &str) -> Option<(u64, Option<Self>)> {
        let marker = marker.strip_prefix("K:")?;
        let (key, rest) = marker.split_once(' ').unwrap_or((marker, ""));
        if key.len() != 20 || !key.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some((key.parse().ok()?, Self::parse_store(rest)))
    }

    fn parse_store(rest: &str) -> Option<Self> {
        let mut fields = rest.split(' ');
        Some(Self {
            rows: fields.next()?.strip_prefix("R:")?.parse().ok()?,
            epoch: fields.next()?.strip_prefix("E:")?.parse().ok()?,
            end_seq: fields.next()?.strip_prefix("S:")?.parse().ok()?,
            source_gaps: fields.next()?.strip_prefix("G:")?.parse().ok()?,
            loading: fields.next()?.strip_prefix("L:")?.parse().ok()?,
        })
    }
}

const fn expected_paint_is_on_time(
    observed_key: u64,
    expected_key: u64,
    painted_ns: u64,
    sent_ns: u64,
    deadline_ns: u64,
) -> bool {
    observed_key == expected_key && painted_ns >= sent_ns && painted_ns <= deadline_ns
}

struct Shared {
    painted: Mutex<Painted>,
    cv: Condvar,
    pause_read: AtomicBool,
    done: AtomicBool,
    bytes: AtomicU64,
    /// Set by the driver; the reader writes the emulated screen to this path.
    dump: Mutex<Option<String>>,
}

fn openpty(cols: u16, rows: u16) -> (OwnedFd, OwnedFd) {
    let mut master = 0;
    let mut slave = 0;
    let ws = libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: out-pointers to ints; winsize by pointer.
    let r = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null(),
            &ws,
        )
    };
    assert_eq!(r, 0, "openpty failed");
    // SAFETY: fresh fds owned by us.
    unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) }
}

fn read_proc(pid: u32) -> Option<(u64, u64, Vec<(String, u64)>)> {
    // Returns (utime+stime ticks, rss KiB, per-thread [(comm, ticks)]).
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let ticks = parse_ticks(&stat)?;
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let rss = status
        .lines()
        .find(|l| l.starts_with("VmRSS:"))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    let mut threads = vec![];
    if let Ok(rd) = std::fs::read_dir(format!("/proc/{pid}/task")) {
        for e in rd.flatten() {
            let p = e.path();
            let comm = std::fs::read_to_string(p.join("comm"))
                .unwrap_or_default()
                .trim()
                .to_string();
            if let Some(t) = std::fs::read_to_string(p.join("stat"))
                .ok()
                .and_then(|s| parse_ticks(&s))
            {
                threads.push((comm, t));
            }
        }
    }
    Some((ticks, rss, threads))
}

fn parse_ticks(stat: &str) -> Option<u64> {
    // Fields after the ")" of comm: state is field 3; utime 14, stime 15.
    let rest = &stat[stat.rfind(')')? + 2..];
    let f: Vec<&str> = rest.split_whitespace().collect();
    let utime: u64 = f.get(11)?.parse().ok()?;
    let stime: u64 = f.get(12)?.parse().ok()?;
    Some(utime + stime)
}

fn pct(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let i = ((p / 100.0) * (sorted.len() - 1) as f64).round() as usize;
    sorted[i]
}

fn summarize(name: &str, v: &mut Vec<f64>) -> String {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    format!(
        "{name}: n={} p50={:.2}ms p95={:.2}ms p99={:.2}ms max={:.2}ms",
        v.len(),
        pct(v, 50.0),
        pct(v, 95.0),
        pct(v, 99.0),
        v.last().copied().unwrap_or(f64::NAN)
    )
}

fn main() {
    let o = parse();
    let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as f64;
    let (master, slave) = openpty(o.cols, o.rows);
    let slave_raw = slave.as_raw_fd();
    let mut cmd = Command::new(&o.cmd[0]);
    cmd.args(&o.cmd[1..])
        // Clean environment: the outer session's multiplexer variables
        // (ZELLIJ, TMUX, ...) would otherwise change ftui's capability choices.
        .env_clear()
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("HOME", std::env::var("HOME").unwrap_or_default())
        .env("LANG", "C.UTF-8")
        .env("TERM", "xterm-256color")
        // A terminal ftui 0.7.0 trusts with synchronized output (DEC 2026), so
        // frames are delimited and "painted" means "frame complete".
        .env("TERM_PROGRAM", &o.term_program)
        .stdin(Stdio::from(slave.try_clone().unwrap()))
        .stdout(Stdio::from(slave.try_clone().unwrap()))
        .stderr(Stdio::from(
            std::fs::File::create(format!(
                "{}.stderr",
                o.out.clone().unwrap_or_else(|| "s2-run".into())
            ))
            .unwrap(),
        ));
    if let Some(runtime) = std::env::var_os("XDG_RUNTIME_DIR") {
        cmd.env("XDG_RUNTIME_DIR", runtime);
    }
    if o.paint_marker {
        cmd.env("TEAPOT_DEBUG_PAINT", "1");
    }
    // SAFETY: async-signal-safe calls only, in the child before exec.
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::ioctl(slave_raw, libc::TIOCSCTTY as _, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().expect("spawn tui");
    drop(cmd); // it holds copies of the slave fd; EOF on the master needs them closed
    drop(slave);
    let pid = child.id();
    eprintln!("harness: tui pid {pid}");

    let shared = Arc::new(Shared {
        painted: Mutex::new(Painted::default()),
        cv: Condvar::new(),
        pause_read: AtomicBool::new(false),
        done: AtomicBool::new(false),
        bytes: AtomicU64::new(0),
        dump: Mutex::new(None),
    });
    let mut reader_file = std::fs::File::from(master.try_clone().unwrap());
    let mut writer_file = std::fs::File::from(master);

    // Reader: drains the pty through the emulator, records paints.
    let rs = shared.clone();
    let (cols, rows, wake, require_sync) = (o.cols, o.rows, o.wake, o.paint_marker);
    let reader = thread::spawn(move || {
        let mut parser = vt100::Parser::new(rows, cols, 0);
        let mut buf = vec![0u8; 1 << 16];
        let status_row = rows - 2;
        let mut sync_seen = false;
        let mut pending = Vec::new();
        loop {
            while rs.pause_read.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(5));
            }
            let n = match reader_file.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            let t = mono_ns();
            rs.bytes.fetch_add(n as u64, Ordering::Relaxed);
            // Keep a possible split DEC 2026 terminator across reads. A PTY
            // read can end at any byte, including inside the escape sequence.
            const END: &[u8] = b"\x1b[?2026l";
            pending.extend_from_slice(&buf[..n]);
            let mut segs: Vec<(Vec<u8>, bool)> = vec![];
            while let Some(i) = pending.windows(END.len()).position(|w| w == END) {
                segs.push((pending.drain(..i + END.len()).collect(), true));
                sync_seen = true;
            }
            let retain = (1..END.len())
                .rev()
                .find(|&len| pending.ends_with(&END[..len]))
                .unwrap_or(0);
            let ready = pending.len() - retain;
            if ready > 0 {
                segs.push((
                    pending.drain(..ready).collect(),
                    !sync_seen && !require_sync,
                ));
            }
            for (seg, frame_end) in segs {
                parser.process(&seg);
                if !frame_end {
                    continue;
                }
                let screen = parser.screen();
                let line = screen.contents_between(status_row, 0, status_row, cols);
                let (k, store) = if require_sync {
                    StorePaint::parse(&line).unwrap_or_default()
                } else {
                    let key = line
                        .split_once("K:")
                        .and_then(|(_, tail)| tail.split(|c: char| !c.is_ascii_digit()).next())
                        .and_then(|digits| digits.parse::<u64>().ok());
                    (key.unwrap_or(0), None)
                };
                if let Some(path) = rs.dump.lock().unwrap().take() {
                    let _ = std::fs::write(&path, screen.contents());
                }
                let mut p = rs.painted.lock().unwrap();
                p.sync_frames += sync_seen as u64;
                if k > p.k {
                    p.k = k;
                    p.k_ns = t;
                    p.store = store;
                    rs.cv.notify_all();
                }
                if wake {
                    for r in 1..rows.saturating_sub(3) {
                        let l = screen.contents_between(r, 0, r, 12);
                        if let Some(id) = l
                            .split_whitespace()
                            .next()
                            .and_then(|s| s.parse::<u64>().ok())
                        {
                            p.ids.entry(id).or_insert(t);
                        }
                    }
                }
            }
        }
        rs.done.store(true, Ordering::Relaxed);
        rs.cv.notify_all();
    });

    // Sampler: CPU and RSS once a second.
    let proc_rows: Arc<Mutex<Vec<(f64, u64, u64, Vec<(String, u64)>)>>> = Arc::default();
    let pr = proc_rows.clone();
    let sd = shared.clone();
    let t_start = mono_ns();
    let sampler = thread::spawn(move || {
        while !sd.done.load(Ordering::Relaxed) {
            if let Some((ticks, rss, th)) = read_proc(pid) {
                pr.lock()
                    .unwrap()
                    .push(((mono_ns() - t_start) as f64 / 1e9, ticks, rss, th));
            }
            thread::sleep(Duration::from_millis(1000));
        }
    });

    let send = |w: &mut std::fs::File, b: &[u8]| {
        let t = mono_ns();
        w.write_all(b).unwrap();
        t
    };

    thread::sleep(Duration::from_secs_f64(o.warmup));
    let base_k = shared.painted.lock().unwrap().k;
    let mut expect_k = base_k;
    let mut samples = Vec::new();
    let mut missed = 0u64;
    let mut rng = Rng::new(42);
    let win_start = mono_ns();
    let win_end = win_start + (o.duration * 1e9) as u64;
    let stall_start = win_start + (o.stall_at * 1e9) as u64;
    let stall_end = stall_start + 10_000_000_000;
    let mut stalled = false;
    let mut stall_done = false;
    if o.keys == "filter" {
        send(&mut writer_file, b"/");
        expect_k += 1;
    }
    let mut toggle = false;
    let proc_at = |rows: &Vec<(f64, u64, u64, Vec<(String, u64)>)>, t: f64| -> Option<usize> {
        rows.iter().position(|r| r.0 >= t)
    };
    let win_start_s = (win_start - t_start) as f64 / 1e9;

    while mono_ns() < win_end {
        let now = mono_ns();
        let phase: &'static str = if o.stall == "none" {
            "steady"
        } else if now < stall_start {
            "pre-stall"
        } else if now < stall_end {
            "stall"
        } else {
            "post-stall"
        };
        if o.stall != "none" && !stall_done && now >= stall_start && !stalled {
            stalled = true;
            match o.stall.as_str() {
                "ui" => {
                    send(&mut writer_file, b"S");
                    expect_k += 1;
                }
                "writer" => {
                    send(&mut writer_file, b"W");
                    expect_k += 1;
                }
                "noread" => shared.pause_read.store(true, Ordering::Relaxed),
                _ => {}
            }
            eprintln!(
                "harness: stall {} begins at {:.1}s",
                o.stall,
                (now - t_start) as f64 / 1e9
            );
        }
        if stalled && now >= stall_end {
            stalled = false;
            stall_done = true;
            shared.pause_read.store(false, Ordering::Relaxed);
            eprintln!(
                "harness: stall ends at {:.1}s",
                (now - t_start) as f64 / 1e9
            );
        }
        // During a UI or no-read stall, keys would only measure the stall.
        let keys_now = o.keys != "none" && !(stalled && (o.stall == "ui" || o.stall == "noread"));
        if keys_now && !o.wake {
            let bytes: &[u8] = match (o.keys.as_str(), toggle) {
                ("filter", false) => b"a",
                ("filter", true) => b"\x7f",
                (_, false) => b"\x1b[A",
                (_, true) => b"\x1b[B",
            };
            toggle = !toggle;
            let t_send = send(&mut writer_file, bytes);
            expect_k += 1;
            let deadline = t_send + 3_000_000_000;
            let mut p = shared.painted.lock().unwrap();
            while p.k < expect_k && mono_ns() < deadline && !shared.done.load(Ordering::Relaxed) {
                p = shared
                    .cv
                    .wait_timeout(p, Duration::from_millis(50))
                    .unwrap()
                    .0;
            }
            let expected_paint = expected_paint_is_on_time(p.k, expect_k, p.k_ns, t_send, deadline);
            if expected_paint || (!o.paint_marker && p.k >= expect_k) {
                samples.push((
                    t_send - t_start,
                    (p.k_ns.saturating_sub(t_send)) as f64 / 1e6,
                    phase,
                    p.store,
                ));
            } else {
                missed += 1;
                // A late key may still arrive. Continuing would associate its
                // paint with a later write and produce false low latencies.
                eprintln!(
                    "harness: missing or unexpected key counter; stopping to avoid ambiguous correlation"
                );
                break;
            }
        }
        let gap = o.interval_ms / 2 + rng.below(o.interval_ms.max(1));
        thread::sleep(Duration::from_millis(gap));
    }
    let finished = mono_ns();
    let win_end_s = (finished - t_start) as f64 / 1e9;
    if let Some(prefix) = &o.out {
        *shared.dump.lock().unwrap() = Some(format!("{prefix}.screen.txt"));
    }
    // Let a final post-stall sample land, then quit.
    thread::sleep(Duration::from_millis(1500));
    let _ = writer_file.write_all(b"\x1b"); // close any overlay
    thread::sleep(Duration::from_millis(100));
    let _ = writer_file.write_all(b"\x03");
    let mut exited = false;
    for _ in 0..50 {
        if let Ok(Some(_)) = child.try_wait() {
            exited = true;
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }
    if !exited {
        eprintln!("harness: tui did not exit on Ctrl-C; killing");
        let _ = child.kill();
        let _ = child.wait();
    }
    drop(writer_file);
    shared.done.store(true, Ordering::Relaxed);
    let _ = reader.join();
    let _ = sampler.join();

    // ---- report ----
    let mut report = String::new();
    macro_rules! rep {
        ($($a:tt)*) => {{
            let line = format!($($a)*);
            println!("{line}");
            report.push_str(&line);
            report.push('\n');
        }};
    }
    let rows_v = proc_rows.lock().unwrap().clone();
    rep!("monotonic start ns: {t_start}");
    rep!("measurement start ns: {win_start}");
    rep!("measurement end ns: {finished}");
    rep!("missed key paints: {missed}");
    rep!("cmd: {}", o.cmd.join(" "));
    rep!(
        "terminal: {}x{}  window: {:.1}s..{:.1}s  stall: {}",
        o.cols,
        o.rows,
        win_start_s,
        win_end_s,
        o.stall
    );
    if !o.wake && o.keys != "none" {
        let mut all: Vec<f64> = samples.iter().map(|s| s.1).collect();
        rep!(
            "{}  (timeouts>3s: {missed})",
            summarize("key-to-paint all", &mut all)
        );
        for ph in ["pre-stall", "stall", "post-stall"] {
            let mut v: Vec<f64> = samples.iter().filter(|s| s.2 == ph).map(|s| s.1).collect();
            if !v.is_empty() {
                rep!("  {}", summarize(&format!("key-to-paint {ph}"), &mut v));
            }
        }
    }
    if let (Some(a), Some(b)) = (
        proc_at(&rows_v, win_start_s),
        proc_at(&rows_v, win_end_s - 1.0),
    ) {
        let (ta, tb) = (&rows_v[a], &rows_v[b]);
        let secs = tb.0 - ta.0;
        let cpu = (tb.1 - ta.1) as f64 / hz / secs * 100.0;
        rep!(
            "cpu whole process over {:.1}s: {:.1}% of one core",
            secs,
            cpu
        );
        let mut per: BTreeMap<String, f64> = BTreeMap::new();
        for (c, t) in &tb.3 {
            *per.entry(c.clone()).or_default() += *t as f64;
        }
        for (c, t) in &ta.3 {
            *per.entry(c.clone()).or_default() -= *t as f64;
        }
        let mut s = String::new();
        let mut ui_side = 0.0;
        for (c, t) in &per {
            let p = t / hz / secs * 100.0;
            s.push_str(&format!(" {c}={p:.1}%"));
            if c != "s2-producer" && c != "s2-writer" {
                ui_side += p;
            }
        }
        rep!("cpu per thread:{s}");
        rep!(
            "cpu excluding synthetic engine threads (s2-producer, s2-writer): {ui_side:.1}% of one core"
        );
    }
    let rss: Vec<String> = rows_v
        .iter()
        .map(|r| format!("{:.0}s:{}", r.0, r.2 / 1024))
        .collect();
    rep!("rss MiB series: {}", rss.join(" "));
    if o.stall != "none" {
        let at = |t: f64| {
            rows_v
                .iter()
                .filter(|r| r.0 <= t)
                .last()
                .map(|r| r.2 / 1024)
        };
        let ss = (stall_start - t_start) as f64 / 1e9;
        let se = (stall_end - t_start) as f64 / 1e9;
        let during_max = rows_v
            .iter()
            .filter(|r| r.0 >= ss && r.0 <= se)
            .map(|r| r.2 / 1024)
            .max();
        rep!(
            "rss MiB: before={:?} during_max={:?} end_of_stall={:?} after(+5s)={:?}",
            at(ss),
            during_max,
            at(se),
            at(se + 5.0)
        );
    }
    rep!(
        "bytes read from pty: {}  DEC-2026 frames seen: {}",
        shared.bytes.load(Ordering::Relaxed),
        shared.painted.lock().unwrap().sync_frames
    );
    if o.wake {
        let trace = std::fs::read_to_string(o.trace.as_ref().expect("--trace")).unwrap_or_default();
        let p = shared.painted.lock().unwrap();
        let mut v = vec![];
        for l in trace.lines() {
            let mut it = l.split_whitespace();
            let (Some(id), Some(born)) = (it.next(), it.next()) else {
                continue;
            };
            let (id, born): (u64, u64) = (id.parse().unwrap(), born.parse().unwrap());
            if let Some(seen) = p.ids.get(&id) {
                v.push((seen.saturating_sub(born)) as f64 / 1e6);
            }
        }
        rep!("{}", summarize("produce-to-paint (no input)", &mut v));
    }
    if let Some(prefix) = &o.out {
        let mut f = std::fs::File::create(format!("{prefix}.samples.csv")).unwrap();
        writeln!(
            f,
            "t_s,latency_ms,phase,rows,store_epoch,end_seq,source_gaps,loading"
        )
        .unwrap();
        for s in &samples {
            let (elapsed_ns, latency_ms, phase, store) = s;
            let seconds = elapsed_ns / 1_000_000_000;
            let nanos = elapsed_ns % 1_000_000_000;
            write!(f, "{seconds}.{nanos:09},{latency_ms:.3},{phase},").unwrap();
            if let Some(store) = store {
                writeln!(
                    f,
                    "{},{},{},{},{}",
                    store.rows, store.epoch, store.end_seq, store.source_gaps, store.loading
                )
                .unwrap();
            } else {
                writeln!(f, ",,,,").unwrap();
            }
        }
        let mut f = std::fs::File::create(format!("{prefix}.proc.csv")).unwrap();
        writeln!(f, "t_s,ticks,rss_kib").unwrap();
        for r in &rows_v {
            writeln!(f, "{:.2},{},{}", r.0, r.1, r.2).unwrap();
        }
    }
    if let Some(prefix) = &o.out {
        std::fs::write(format!("{prefix}.txt"), &report).unwrap();
    }
}

#[cfg(test)]
mod tests {
    use super::{StorePaint, expected_paint_is_on_time};

    #[test]
    fn paint_after_the_deadline_is_not_a_sample() {
        assert!(expected_paint_is_on_time(47, 47, 4_000, 1_000, 4_000));
        assert!(!expected_paint_is_on_time(47, 47, 4_001, 1_000, 4_000));
        assert!(!expected_paint_is_on_time(47, 47, 999, 1_000, 4_000));
        assert!(!expected_paint_is_on_time(48, 47, 2_000, 1_000, 4_000));
    }

    #[test]
    fn paint_marker_must_start_at_the_fixed_cell() {
        let text = "K:00000000000000000047 R:100000 E:1 S:150000 G:2 L:1 ";
        let (key, store) = StorePaint::parse(text).unwrap();
        let store = store.unwrap();
        assert_eq!(
            (
                key,
                store.rows,
                store.epoch,
                store.end_seq,
                store.source_gaps,
                store.loading
            ),
            (47, 100_000, 1, 150_000, 2, 1)
        );
        assert!(StorePaint::parse(&format!("server text {text}")).is_none());
        assert!(StorePaint::parse("K:47 R:100000 E:1 S:150000").is_none());
        assert!(
            StorePaint::parse("K:00000000000000000047")
                .unwrap()
                .1
                .is_none()
        );
    }
}
