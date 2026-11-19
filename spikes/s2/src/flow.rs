//! Synthetic flow summaries.
//!
//! A `Flow` is a small `Copy` record (no heap) so the view store's memory is
//! exactly `capacity * size_of::<Flow>()` and RSS can be checked for flatness.

use std::fmt::Write as _;
use std::sync::OnceLock;

use ftui_core::geometry::Rect;
use ftui_render::buffer::Buffer;
use ftui_render::cell::{Cell, PackedRgba};

pub const METHODS: [&str; 6] = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"];

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Flow {
    pub id: u64,
    /// CLOCK_MONOTONIC ns at which the producer created it.
    pub born_ns: u64,
    pub size: u32,
    pub time_us: u32,
    pub status: u16,
    pub host: u16,
    pub path: u16,
    pub method: u8,
}

fn hosts() -> &'static [String] {
    static H: OnceLock<Vec<String>> = OnceLock::new();
    H.get_or_init(|| {
        let mut v = Vec::new();
        for i in 0..16 {
            v.push(format!("api{i}.example.com"));
            v.push(format!("cdn{i}.static-assets.net"));
            v.push(format!("auth{i}.example.org"));
            v.push(format!("www{i}.shop.test"));
        }
        v
    })
}

fn paths() -> &'static [String] {
    static P: OnceLock<Vec<String>> = OnceLock::new();
    P.get_or_init(|| {
        let segs = ["orders", "users", "me", "cart", "items", "search", "img", "js"];
        let mut v = Vec::new();
        for i in 0..512u32 {
            let s = segs[(i % 8) as usize];
            let t = segs[((i / 8) % 8) as usize];
            v.push(format!("/v{}/{s}/{}/{t}?q={}", i % 3 + 1, i * 7919 % 10007, i % 97));
        }
        v
    })
}

/// xorshift64*: deterministic, cheap.
#[derive(Clone)]
pub struct Rng(u64);
impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed | 1)
    }
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
}

impl Flow {
    pub fn synth(id: u64, rng: &mut Rng, born_ns: u64) -> Self {
        let st = [200u16, 200, 200, 204, 301, 304, 400, 403, 404, 500];
        Flow {
            id,
            born_ns,
            size: (rng.below(200_000)) as u32,
            time_us: (rng.below(900_000)) as u32,
            status: st[rng.below(st.len() as u64) as usize],
            host: rng.below(hosts().len() as u64) as u16,
            path: rng.below(paths().len() as u64) as u16,
            method: rng.below(METHODS.len() as u64) as u8,
        }
    }
    pub fn host_str(&self) -> &'static str {
        &hosts()[self.host as usize]
    }
    pub fn path_str(&self) -> &'static str {
        &paths()[self.path as usize]
    }
    pub fn method_str(&self) -> &'static str {
        METHODS[self.method as usize]
    }
    /// Plain substring filter on host and path (the real filter language is
    /// out of scope; this is enough to make a filter keystroke do O(n) work).
    pub fn matches(&self, filter: &str) -> bool {
        filter.is_empty() || self.host_str().contains(filter) || self.path_str().contains(filter)
    }
    pub fn format_row(&self, out: &mut String) {
        out.clear();
        let _ = write!(
            out,
            "{:>8} {:<7} {:<24} {:<34} {:>3} {:>7} {:>5}ms",
            self.id,
            self.method_str(),
            self.host_str(),
            self.path_str(),
            self.status,
            self.size,
            self.time_us / 1000
        );
    }
    pub fn status_fg(&self) -> PackedRgba {
        match self.status {
            500.. => PackedRgba::rgb(255, 95, 95),
            400.. => PackedRgba::rgb(255, 200, 80),
            300.. => PackedRgba::rgb(120, 170, 255),
            _ => PackedRgba::rgb(200, 200, 200),
        }
    }
    /// Synthetic request/response text for the detail pane.
    pub fn detail_text(&self) -> String {
        format!(
            "{} {} HTTP/1.1\nHost: {}\nUser-Agent: teapot-spike/0.0\nAccept: application/json\n\n\
             HTTP/1.1 {} X\nContent-Type: application/json\nContent-Length: {}\n\n\
             {{\"id\": {}, \"items\": [{{\"sku\": \"A-{}\", \"qty\": {}}}, {{\"sku\": \"B\", \"qty\": -1}}], \
             \"note\": \"a long value that should wrap in the detail pane because it is much wider than the pane itself\", \"ok\": true}}",
            self.method_str(),
            self.path_str(),
            self.host_str(),
            self.status,
            self.size,
            self.id,
            self.id % 1000,
            self.id % 7
        )
    }
}

/// Write `s` into `buf` at (x, y), clipped to `w` columns, padding with spaces.
pub fn draw_str(buf: &mut Buffer, x: u16, y: u16, w: u16, s: &str, fg: PackedRgba, bg: PackedRgba) {
    let mut col = 0u16;
    for ch in s.chars() {
        if col >= w {
            break;
        }
        buf.set_fast(x + col, y, Cell::from_char(ch).with_fg(fg).with_bg(bg));
        col += 1;
    }
    while col < w {
        buf.set_fast(x + col, y, Cell::from_char(' ').with_fg(fg).with_bg(bg));
        col += 1;
    }
}

/// Render one flow row into a 1-row area.
pub fn render_flow_row(flow: &Flow, buf: &mut Buffer, area: Rect, selected: bool, scratch: &mut String) {
    flow.format_row(scratch);
    let (fg, bg) = if selected {
        (PackedRgba::rgb(0, 0, 0), PackedRgba::rgb(120, 200, 255))
    } else {
        (flow.status_fg(), PackedRgba::rgb(16, 16, 24))
    };
    draw_str(buf, area.x, area.y, area.width, scratch, fg, bg);
}
