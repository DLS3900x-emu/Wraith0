//! TrueType parsing and glyph rasterisation.
//!
//! Only what a user interface needs is implemented: the `cmap`, `head`,
//! `hhea`, `hmtx`, `loca`, `maxp`, `OS/2` and `glyf` tables, simple and
//! composite glyphs, and a signed-area rasteriser that turns outlines into
//! anti-aliased coverage. There is no hinting and no complex shaping; text is
//! laid out left to right with the font's advance widths.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

/// One step of an outline. Coordinates are font units with y growing up.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Cmd {
    MoveTo(f32, f32),
    LineTo(f32, f32),
    QuadTo(f32, f32, f32, f32),
    Close,
}

/// A closed outline, or several of them.
#[derive(Clone, Debug, Default)]
pub struct Path {
    pub cmds: Vec<Cmd>,
}

impl Path {
    pub fn new() -> Path {
        Path { cmds: Vec::new() }
    }

    pub fn move_to(&mut self, x: f32, y: f32) {
        self.cmds.push(Cmd::MoveTo(x, y));
    }

    pub fn line_to(&mut self, x: f32, y: f32) {
        self.cmds.push(Cmd::LineTo(x, y));
    }

    pub fn quad_to(&mut self, cx: f32, cy: f32, x: f32, y: f32) {
        self.cmds.push(Cmd::QuadTo(cx, cy, x, y));
    }

    pub fn close(&mut self) {
        self.cmds.push(Cmd::Close);
    }

    pub fn is_empty(&self) -> bool {
        self.cmds.is_empty()
    }

    pub fn contours(&self) -> usize {
        self.cmds.iter().filter(|c| matches!(c, Cmd::MoveTo(..))).count()
    }

    /// Bounding box `(x0, y0, x1, y1)` of every point, control points
    /// included, so it is never smaller than the true extent.
    pub fn bounds(&self) -> Option<(f32, f32, f32, f32)> {
        let mut b: Option<(f32, f32, f32, f32)> = None;
        let mut add = |x: f32, y: f32| {
            b = Some(match b {
                None => (x, y, x, y),
                Some((x0, y0, x1, y1)) => (x0.min(x), y0.min(y), x1.max(x), y1.max(y)),
            });
        };
        for c in &self.cmds {
            match *c {
                Cmd::MoveTo(x, y) | Cmd::LineTo(x, y) => add(x, y),
                Cmd::QuadTo(cx, cy, x, y) => {
                    add(cx, cy);
                    add(x, y);
                }
                Cmd::Close => {}
            }
        }
        b
    }

    /// Apply `x' = a x + c y + e`, `y' = b x + d y + f`.
    pub fn transform(&mut self, a: f32, b: f32, c: f32, d: f32, e: f32, f: f32) {
        for cmd in self.cmds.iter_mut() {
            *cmd = match *cmd {
                Cmd::MoveTo(x, y) => Cmd::MoveTo(a * x + c * y + e, b * x + d * y + f),
                Cmd::LineTo(x, y) => Cmd::LineTo(a * x + c * y + e, b * x + d * y + f),
                Cmd::QuadTo(cx, cy, x, y) => Cmd::QuadTo(
                    a * cx + c * cy + e,
                    b * cx + d * cy + f,
                    a * x + c * y + e,
                    b * x + d * y + f,
                ),
                Cmd::Close => Cmd::Close,
            };
        }
    }

    /// Append `other`, transformed by the given matrix.
    pub fn extend(&mut self, other: &Path, a: f32, b: f32, c: f32, d: f32, e: f32, f: f32) {
        let start = self.cmds.len();
        self.cmds.extend_from_slice(&other.cmds);
        for cmd in self.cmds[start..].iter_mut() {
            *cmd = match *cmd {
                Cmd::MoveTo(x, y) => Cmd::MoveTo(a * x + c * y + e, b * x + d * y + f),
                Cmd::LineTo(x, y) => Cmd::LineTo(a * x + c * y + e, b * x + d * y + f),
                Cmd::QuadTo(cx, cy, x, y) => Cmd::QuadTo(
                    a * cx + c * cy + e,
                    b * cx + d * cy + f,
                    a * x + c * y + e,
                    b * x + d * y + f,
                ),
                Cmd::Close => Cmd::Close,
            };
        }
    }
}

/// An anti-aliased coverage bitmap: one byte per pixel, 255 = fully covered.
#[derive(Clone, Debug)]
pub struct Bitmap {
    pub w: usize,
    pub h: usize,
    /// Position of the bitmap's top-left pixel in device space.
    pub left: i32,
    pub top: i32,
    pub data: Vec<u8>,
}

/// Signed-area accumulation buffer. Every edge deposits the area it sweeps
/// to its right; the running sum along a row is then the winding number at
/// that pixel, which is the coverage for a non-zero fill.
struct Raster {
    w: usize,
    h: usize,
    a: Vec<f32>,
}

impl Raster {
    fn new(w: usize, h: usize) -> Raster {
        // Two spare columns absorb the "one past the edge" deposits.
        Raster { w, h, a: vec![0.0; (w + 2) * h] }
    }

    fn line(&mut self, x0: f32, y0: f32, x1: f32, y1: f32) {
        if !(y0 == y1) {
            let (dir, x0, y0, x1, y1) = if y0 < y1 { (1.0f32, x0, y0, x1, y1) } else { (-1.0f32, x1, y1, x0, y0) };
            let dxdy = (x1 - x0) / (y1 - y0);
            let mut x = x0;
            if y0 < 0.0 {
                x -= y0 * dxdy;
            }
            let first = if y0 < 0.0 { 0 } else { y0 as usize };
            let last = (self.h as f32).min(y1.ceil()) as usize;
            let w = self.w as f32;
            for y in first..last {
                let row = y * (self.w + 2);
                let dy = (y as f32 + 1.0).min(y1) - (y as f32).max(y0);
                let xnext = x + dxdy * dy;
                let d = dy * dir;
                let (mut xa, mut xb) = if x < xnext { (x, xnext) } else { (xnext, x) };
                if xb <= 0.0 {
                    // Wholly left of the bitmap: every pixel is to its right.
                    self.a[row] += d;
                } else if xa < w {
                    if xa < 0.0 {
                        xa = 0.0;
                    }
                    if xb > w {
                        xb = w;
                    }
                    let x0floor = xa.floor();
                    let x0i = x0floor as usize;
                    let x1ceil = xb.ceil();
                    let x1i = x1ceil as usize;
                    if x1i <= x0i + 1 {
                        let xmf = 0.5 * (xa + xb) - x0floor;
                        self.a[row + x0i] += d - d * xmf;
                        self.a[row + x0i + 1] += d * xmf;
                    } else {
                        let s = 1.0 / (xb - xa);
                        let x0f = xa - x0floor;
                        let a0 = 0.5 * s * (1.0 - x0f) * (1.0 - x0f);
                        let x1f = xb - x1ceil + 1.0;
                        let am = 0.5 * s * x1f * x1f;
                        self.a[row + x0i] += d * a0;
                        if x1i == x0i + 2 {
                            self.a[row + x0i + 1] += d * (1.0 - a0 - am);
                        } else {
                            let a1 = s * (1.5 - x0f);
                            self.a[row + x0i + 1] += d * (a1 - a0);
                            for xi in x0i + 2..x1i - 1 {
                                self.a[row + xi] += d * s;
                            }
                            let a2 = a1 + (x1i - x0i - 3) as f32 * s;
                            self.a[row + x1i - 1] += d * (1.0 - a2 - am);
                        }
                        self.a[row + x1i] += d * am;
                    }
                }
                x = xnext;
            }
        }
    }

    fn finish(self) -> Vec<u8> {
        let w = self.w;
        let mut out = Vec::with_capacity(w * self.h);
        for y in 0..self.h {
            let row = y * (w + 2);
            let mut acc = 0.0f32;
            for x in 0..w {
                acc += self.a[row + x];
                let v = acc.abs();
                out.push(if v >= 1.0 { 255 } else { (v * 255.0 + 0.5) as u8 });
            }
        }
        out
    }
}

/// Rasterise `path` with the affine map `m` (`x' = m0 x + m2 y + m4`,
/// `y' = m1 x + m3 y + m5`), clipped to the device rectangle
/// `(cx, cy, cw, ch)`. Returns `None` when nothing is visible.
pub fn fill_path(path: &Path, m: [f32; 6], clip: Option<(i32, i32, i32, i32)>) -> Option<Bitmap> {
    let (cx, cy, cw, ch) = clip.unwrap_or((-1_000_000_000, -1_000_000_000, 2_000_000_000, 2_000_000_000));
    if cw <= 0 || ch <= 0 {
        return None;
    }
    let (bx0, by0, bx1, by1) = path.bounds()?;
    let tx = |x: f32, y: f32| m[0] * x + m[2] * y + m[4];
    let ty = |x: f32, y: f32| m[1] * x + m[3] * y + m[5];
    let xs = [tx(bx0, by0), tx(bx1, by0), tx(bx0, by1), tx(bx1, by1)];
    let ys = [ty(bx0, by0), ty(bx1, by0), ty(bx0, by1), ty(bx1, by1)];
    let min_x = xs.iter().cloned().fold(f32::INFINITY, f32::min);
    let max_x = xs.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
    let min_y = ys.iter().cloned().fold(f32::INFINITY, f32::min);
    let max_y = ys.iter().cloned().fold(f32::NEG_INFINITY, f32::max);
    if !min_x.is_finite() || !min_y.is_finite() {
        return None;
    }
    let left = (min_x.floor() as i32 - 1).max(cx);
    let top = (min_y.floor() as i32 - 1).max(cy);
    let right = (max_x.ceil() as i32 + 1).min(cx.saturating_add(cw));
    let bottom = (max_y.ceil() as i32 + 1).min(cy.saturating_add(ch));
    if right <= left || bottom <= top {
        return None;
    }
    let w = (right - left) as usize;
    let h = (bottom - top) as usize;
    let mut r = Raster::new(w, h);
    let ox = left as f32;
    let oy = top as f32;
    let mut start = (0.0f32, 0.0f32);
    let mut cur = (0.0f32, 0.0f32);
    for cmd in &path.cmds {
        match *cmd {
            Cmd::MoveTo(x, y) => {
                cur = (tx(x, y) - ox, ty(x, y) - oy);
                start = cur;
            }
            Cmd::LineTo(x, y) => {
                let p = (tx(x, y) - ox, ty(x, y) - oy);
                r.line(cur.0, cur.1, p.0, p.1);
                cur = p;
            }
            Cmd::QuadTo(qx, qy, x, y) => {
                let c = (tx(qx, qy) - ox, ty(qx, qy) - oy);
                let p = (tx(x, y) - ox, ty(x, y) - oy);
                // Subdivide until the chords are within about a quarter pixel.
                let dd = (cur.0 - 2.0 * c.0 + p.0).powi(2) + (cur.1 - 2.0 * c.1 + p.1).powi(2);
                let n = ((dd.sqrt() * 0.5).ceil() as usize).clamp(1, 32);
                let mut prev = cur;
                for i in 1..=n {
                    let t = i as f32 / n as f32;
                    let u = 1.0 - t;
                    let pt = (
                        u * u * cur.0 + 2.0 * u * t * c.0 + t * t * p.0,
                        u * u * cur.1 + 2.0 * u * t * c.1 + t * t * p.1,
                    );
                    r.line(prev.0, prev.1, pt.0, pt.1);
                    prev = pt;
                }
                cur = p;
            }
            Cmd::Close => {
                r.line(cur.0, cur.1, start.0, start.1);
                cur = start;
            }
        }
    }
    let data = r.finish();
    if data.iter().all(|&v| v == 0) {
        return None;
    }
    Some(Bitmap { w, h, left, top, data })
}

fn be16(d: &[u8], o: usize) -> Option<u16> {
    d.get(o..o + 2).map(|b| u16::from_be_bytes([b[0], b[1]]))
}

fn be32(d: &[u8], o: usize) -> Option<u32> {
    d.get(o..o + 4).map(|b| u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Unicode to glyph index, from a `cmap` format 4 or 12 subtable.
enum Cmap {
    Format4 {
        sub: Vec<u8>,
        segs: usize,
        end: Vec<u16>,
        start: Vec<u16>,
        delta: Vec<i32>,
        range: Vec<u16>,
        range_pos: Vec<usize>,
    },
    Format12 {
        groups: Vec<(u32, u32, u32)>,
    },
}

impl Cmap {
    fn parse(d: &[u8], off: usize, len: usize) -> Option<Cmap> {
        let sub = d.get(off..off + len)?;
        match be16(sub, 0)? {
            4 => {
                let segs = be16(sub, 6)? as usize / 2;
                if segs == 0 {
                    return None;
                }
                let end_at = 14;
                let start_at = end_at + 2 * segs + 2;
                let delta_at = start_at + 2 * segs;
                let range_at = delta_at + 2 * segs;
                if sub.len() < range_at + 2 * segs {
                    return None;
                }
                let rd = |at: usize| (0..segs).map(|i| be16(sub, at + 2 * i).unwrap_or(0)).collect::<Vec<u16>>();
                Some(Cmap::Format4 {
                    sub: sub.to_vec(),
                    segs,
                    end: rd(end_at),
                    start: rd(start_at),
                    delta: rd(delta_at).into_iter().map(|v| v as i16 as i32).collect(),
                    range: rd(range_at),
                    range_pos: (0..segs).map(|i| range_at + 2 * i).collect(),
                })
            }
            12 => {
                let n = be32(sub, 12)? as usize;
                let mut groups = Vec::with_capacity(n.min(4096));
                for i in 0..n {
                    let o = 16 + 12 * i;
                    match (be32(sub, o), be32(sub, o + 4), be32(sub, o + 8)) {
                        (Some(a), Some(b), Some(c)) => groups.push((a, b, c)),
                        _ => break,
                    }
                }
                Some(Cmap::Format12 { groups })
            }
            _ => None,
        }
    }

    fn lookup(&self, c: u32) -> Option<u16> {
        match self {
            Cmap::Format12 { groups } => {
                let i = groups.partition_point(|g| g.1 < c);
                groups.get(i).filter(|g| g.0 <= c).map(|g| (g.2 + (c - g.0)) as u16)
            }
            Cmap::Format4 { sub, segs, end, start, delta, range, range_pos } => {
                if c > 0xFFFF {
                    return None;
                }
                let c = c as u16;
                let mut lo = 0usize;
                let mut hi = *segs;
                while lo < hi {
                    let mid = (lo + hi) / 2;
                    if end[mid] < c {
                        lo = mid + 1;
                    } else {
                        hi = mid;
                    }
                }
                if lo >= *segs || c < start[lo] {
                    return None;
                }
                if range[lo] == 0 {
                    return Some(((c as i32 + delta[lo]) & 0xFFFF) as u16);
                }
                let at = range_pos[lo] + range[lo] as usize + 2 * (c - start[lo]) as usize;
                let g = be16(sub, at)?;
                if g == 0 {
                    None
                } else {
                    Some(((g as i32 + delta[lo]) & 0xFFFF) as u16)
                }
            }
        }
    }
}

/// A glyph ready to be drawn: its coverage bitmap and metrics, all in device
/// pixels for one particular size.
pub struct Glyph {
    pub left: i32,
    pub top: i32,
    pub advance: f32,
    pub bitmap: Option<Arc<Bitmap>>,
}

pub struct Font {
    data: Vec<u8>,
    tables: HashMap<[u8; 4], (usize, usize)>,
    upem: f32,
    loc_format: i16,
    num_glyphs: u16,
    num_h_metrics: u16,
    ascent: f32,
    descent: f32,
    line_gap: f32,
    cap_height: f32,
    x_height: f32,
    cmap: Cmap,
    cache: Mutex<HashMap<(u16, u16, u8), Arc<Glyph>>>,
    outlines: Mutex<HashMap<u16, Arc<Path>>>,
}

const ON_CURVE: u8 = 0x01;
const X_SHORT: u8 = 0x02;
const Y_SHORT: u8 = 0x04;
const REPEAT: u8 = 0x08;
const X_SAME: u8 = 0x10;
const Y_SAME: u8 = 0x20;

const ARG_WORDS: u16 = 0x0001;
const ARGS_XY: u16 = 0x0002;
const SCALE: u16 = 0x0008;
const MORE: u16 = 0x0020;
const XY_SCALE: u16 = 0x0040;
const TWO_BY_TWO: u16 = 0x0080;

impl Font {
    pub fn load(path: &std::path::Path) -> Result<Font, String> {
        let data = std::fs::read(path).map_err(|e| format!("{}: {}", path.display(), e))?;
        Font::from_bytes(data)
    }

    pub fn from_bytes(data: Vec<u8>) -> Result<Font, String> {
        let version = be32(&data, 0).ok_or("font is too short")?;
        if version != 0x0001_0000 && version != 0x7472_7565 {
            return Err("not a TrueType font".into());
        }
        let count = be16(&data, 4).ok_or("font is too short")? as usize;
        let mut tables = HashMap::new();
        for i in 0..count {
            let o = 12 + 16 * i;
            let tag = data.get(o..o + 4).ok_or("truncated table directory")?;
            let (off, len) = match (be32(&data, o + 8), be32(&data, o + 12)) {
                (Some(a), Some(b)) => (a as usize, b as usize),
                _ => return Err("truncated table directory".into()),
            };
            if off.saturating_add(len) <= data.len() {
                tables.insert([tag[0], tag[1], tag[2], tag[3]], (off, len));
            }
        }
        let table = |name: &[u8; 4]| -> Result<(usize, usize), String> {
            tables.get(name).copied().ok_or_else(|| format!("font has no {} table", String::from_utf8_lossy(name)))
        };
        let (head, _) = table(b"head")?;
        let upem = be16(&data, head + 18).ok_or("bad head")? as f32;
        let loc_format = be16(&data, head + 50).ok_or("bad head")? as i16;
        let (maxp, _) = table(b"maxp")?;
        let num_glyphs = be16(&data, maxp + 4).ok_or("bad maxp")?;
        let (hhea, _) = table(b"hhea")?;
        let ascent = be16(&data, hhea + 4).ok_or("bad hhea")? as i16 as f32;
        let descent = be16(&data, hhea + 6).ok_or("bad hhea")? as i16 as f32;
        let line_gap = be16(&data, hhea + 8).ok_or("bad hhea")? as i16 as f32;
        let num_h_metrics = be16(&data, hhea + 34).ok_or("bad hhea")?;
        let _ = table(b"hmtx")?;
        let _ = table(b"loca")?;
        let _ = table(b"glyf")?;
        let mut cap_height = 0.0;
        let mut x_height = 0.0;
        if let Some(&(os2, len)) = tables.get(b"OS/2") {
            if len >= 96 && be16(&data, os2).unwrap_or(0) >= 2 {
                cap_height = be16(&data, os2 + 88).unwrap_or(0) as i16 as f32;
                x_height = be16(&data, os2 + 86).unwrap_or(0) as i16 as f32;
            }
        }
        if cap_height <= 0.0 {
            cap_height = 0.7 * upem;
        }
        if x_height <= 0.0 {
            x_height = 0.5 * upem;
        }

        let (cmap, _) = table(b"cmap")?;
        let n = be16(&data, cmap + 2).ok_or("bad cmap")? as usize;
        let mut best: Option<(u8, Cmap)> = None;
        for i in 0..n {
            let o = cmap + 4 + 8 * i;
            let (platform, encoding, rel) = match (be16(&data, o), be16(&data, o + 2), be32(&data, o + 4)) {
                (Some(p), Some(e), Some(r)) => (p, e, r as usize),
                _ => continue,
            };
            let off = cmap + rel;
            if !matches!(be16(&data, off), Some(4) | Some(12)) {
                continue;
            }
            // The subtable parser checks its own bounds, so the whole
            // remaining file can be offered as the subtable.
            let len = data.len() - off;
            let rank = match (platform, encoding) {
                (3, 10) => 5,
                (0, _) => 4,
                (3, 1) => 3,
                (3, 0) => 2,
                _ => 1,
            };
            if best.as_ref().map_or(true, |(r, _)| rank > *r) {
                if let Some(c) = Cmap::parse(&data, off, len) {
                    best = Some((rank, c));
                }
            }
        }
        let cmap = best.map(|b| b.1).ok_or("font has no usable cmap subtable")?;

        Ok(Font {
            data,
            tables,
            upem,
            loc_format,
            num_glyphs,
            num_h_metrics,
            ascent,
            descent,
            line_gap,
            cap_height,
            x_height,
            cmap,
            cache: Mutex::new(HashMap::new()),
            outlines: Mutex::new(HashMap::new()),
        })
    }

    pub fn units_per_em(&self) -> f32 {
        self.upem
    }

    pub fn glyph_count(&self) -> u16 {
        self.num_glyphs
    }

    /// The glyph index for a character, or 0 (`.notdef`) when it is missing.
    pub fn glyph(&self, c: char) -> u16 {
        self.cmap.lookup(c as u32).unwrap_or(0)
    }

    pub fn has(&self, c: char) -> bool {
        self.cmap.lookup(c as u32).is_some()
    }

    fn hmtx(&self, gid: u16) -> (f32, f32) {
        let (off, len) = match self.tables.get(b"hmtx") {
            Some(t) => *t,
            None => return (self.upem * 0.5, 0.0),
        };
        let i = gid.min(self.num_h_metrics.saturating_sub(1)) as usize;
        let at = off + 4 * i;
        if at + 4 > off + len {
            return (self.upem * 0.5, 0.0);
        }
        let adv = be16(&self.data, at).unwrap_or(0) as f32;
        let lsb = be16(&self.data, at + 2).unwrap_or(0) as i16 as f32;
        (adv, lsb)
    }

    /// Advance width in font units.
    pub fn advance(&self, gid: u16) -> f32 {
        self.hmtx(gid).0
    }

    pub fn ascent(&self, size: f32) -> f32 {
        self.ascent / self.upem * size
    }

    pub fn descent(&self, size: f32) -> f32 {
        -self.descent / self.upem * size
    }

    pub fn line_height(&self, size: f32) -> f32 {
        (self.ascent - self.descent + self.line_gap) / self.upem * size
    }

    pub fn cap_height(&self, size: f32) -> f32 {
        self.cap_height / self.upem * size
    }

    pub fn x_height(&self, size: f32) -> f32 {
        self.x_height / self.upem * size
    }

    /// Width of `text` at `size` pixels per em.
    pub fn measure(&self, text: &str, size: f32) -> f32 {
        let s = size / self.upem;
        text.chars().map(|c| self.advance(self.glyph(c)) * s).sum()
    }

    /// Advance width of one character at `size` pixels per em.
    pub fn char_width(&self, c: char, size: f32) -> f32 {
        self.advance(self.glyph(c)) * size / self.upem
    }

    /// The outline of a glyph in font units.
    pub fn outline(&self, gid: u16) -> Arc<Path> {
        if let Ok(cache) = self.outlines.lock() {
            if let Some(p) = cache.get(&gid) {
                return p.clone();
            }
        }
        let mut path = Path::new();
        self.append_glyph(&mut path, gid, 0);
        let path = Arc::new(path);
        if let Ok(mut cache) = self.outlines.lock() {
            cache.insert(gid, path.clone());
        }
        path
    }

    fn glyph_range(&self, gid: u16) -> Option<(usize, usize)> {
        if gid >= self.num_glyphs {
            return None;
        }
        let (loca, _) = *self.tables.get(b"loca")?;
        let (glyf, _) = *self.tables.get(b"glyf")?;
        let i = gid as usize;
        let (a, b) = if self.loc_format == 0 {
            let a = be16(&self.data, loca + 2 * i)? as usize * 2;
            let b = be16(&self.data, loca + 2 * i + 2)? as usize * 2;
            (a, b)
        } else {
            (be32(&self.data, loca + 4 * i)? as usize, be32(&self.data, loca + 4 * i + 4)? as usize)
        };
        if b <= a || glyf + b > self.data.len() {
            return None;
        }
        Some((glyf + a, glyf + b))
    }

    fn append_glyph(&self, out: &mut Path, gid: u16, depth: u32) {
        if depth > 8 {
            return;
        }
        let (start, end) = match self.glyph_range(gid) {
            Some(r) => r,
            None => return,
        };
        let d = &self.data[start..end];
        let n = match be16(d, 0) {
            Some(v) => v as i16,
            None => return,
        };
        if n >= 0 {
            let n = n as usize;
            let mut pos = 10;
            let mut ends = Vec::with_capacity(n);
            for _ in 0..n {
                match be16(d, pos) {
                    Some(v) => ends.push(v as usize),
                    None => return,
                }
                pos += 2;
            }
            let total = match ends.last() {
                Some(&e) => e + 1,
                None => return,
            };
            if total > 4096 {
                return;
            }
            let ilen = match be16(d, pos) {
                Some(v) => v as usize,
                None => return,
            };
            pos += 2 + ilen;
            let mut flags: Vec<u8> = Vec::with_capacity(total);
            while flags.len() < total {
                let f = match d.get(pos) {
                    Some(&v) => v,
                    None => return,
                };
                pos += 1;
                flags.push(f);
                if f & REPEAT != 0 {
                    let times = match d.get(pos) {
                        Some(&v) => v,
                        None => return,
                    };
                    pos += 1;
                    for _ in 0..times {
                        if flags.len() < total {
                            flags.push(f);
                        }
                    }
                }
            }
            let mut xs = Vec::with_capacity(total);
            let mut x = 0i32;
            for &f in &flags {
                if f & X_SHORT != 0 {
                    let v = match d.get(pos) {
                        Some(&v) => v as i32,
                        None => return,
                    };
                    pos += 1;
                    x += if f & X_SAME != 0 { v } else { -v };
                } else if f & X_SAME == 0 {
                    let v = match be16(d, pos) {
                        Some(v) => v as i16 as i32,
                        None => return,
                    };
                    pos += 2;
                    x += v;
                }
                xs.push(x);
            }
            let mut ys = Vec::with_capacity(total);
            let mut y = 0i32;
            for &f in &flags {
                if f & Y_SHORT != 0 {
                    let v = match d.get(pos) {
                        Some(&v) => v as i32,
                        None => return,
                    };
                    pos += 1;
                    y += if f & Y_SAME != 0 { v } else { -v };
                } else if f & Y_SAME == 0 {
                    let v = match be16(d, pos) {
                        Some(v) => v as i16 as i32,
                        None => return,
                    };
                    pos += 2;
                    y += v;
                }
                ys.push(y);
            }
            let on = |i: usize| flags[i] & ON_CURVE != 0;
            let pt = |i: usize| (xs[i] as f32, ys[i] as f32);
            let mid = |a: (f32, f32), b: (f32, f32)| ((a.0 + b.0) * 0.5, (a.1 + b.1) * 0.5);
            let mut first = 0usize;
            for &e in &ends {
                let len = e + 1 - first;
                if len == 0 {
                    continue;
                }
                let pts: Vec<(f32, f32)> = (first..=e).map(pt).collect();
                let ons: Vec<bool> = (first..=e).map(on).collect();
                match ons.iter().position(|&o| o) {
                    None => {
                        // Every point is off the curve: start between the
                        // last and the first, and use midpoints as on-curve.
                        let s = mid(pts[len - 1], pts[0]);
                        out.move_to(s.0, s.1);
                        let mut prev = pts[len - 1];
                        for &p in &pts {
                            let m = mid(prev, p);
                            out.quad_to(prev.0, prev.1, m.0, m.1);
                            prev = p;
                        }
                        out.quad_to(prev.0, prev.1, s.0, s.1);
                    }
                    Some(k) => {
                        let s = pts[k];
                        out.move_to(s.0, s.1);
                        let mut prev_off: Option<(f32, f32)> = None;
                        for j in 1..=len {
                            let i = (k + j) % len;
                            let p = pts[i];
                            if ons[i] {
                                match prev_off.take() {
                                    Some(c) => out.quad_to(c.0, c.1, p.0, p.1),
                                    None => out.line_to(p.0, p.1),
                                }
                            } else {
                                if let Some(c) = prev_off {
                                    let m = mid(c, p);
                                    out.quad_to(c.0, c.1, m.0, m.1);
                                }
                                prev_off = Some(p);
                            }
                        }
                        if let Some(c) = prev_off {
                            out.quad_to(c.0, c.1, s.0, s.1);
                        } else {
                            out.line_to(s.0, s.1);
                        }
                    }
                }
                out.close();
                first = e + 1;
            }
        } else {
            // Composite glyph.
            let mut pos = 10;
            loop {
                let flags = match be16(d, pos) {
                    Some(v) => v,
                    None => return,
                };
                let index = match be16(d, pos + 2) {
                    Some(v) => v,
                    None => return,
                };
                pos += 4;
                let (dx, dy) = if flags & ARG_WORDS != 0 {
                    let a = match be16(d, pos) {
                        Some(v) => v as i16 as f32,
                        None => return,
                    };
                    let b = match be16(d, pos + 2) {
                        Some(v) => v as i16 as f32,
                        None => return,
                    };
                    pos += 4;
                    (a, b)
                } else {
                    let a = match d.get(pos) {
                        Some(&v) => v as i8 as f32,
                        None => return,
                    };
                    let b = match d.get(pos + 1) {
                        Some(&v) => v as i8 as f32,
                        None => return,
                    };
                    pos += 2;
                    (a, b)
                };
                let mut a = 1.0f32;
                let mut b = 0.0f32;
                let mut c = 0.0f32;
                let mut d2 = 1.0f32;
                let f2 = |o: usize| -> Option<f32> { be16(d, o).map(|v| v as i16 as f32 / 16384.0) };
                if flags & SCALE != 0 {
                    a = f2(pos).unwrap_or(1.0);
                    d2 = a;
                    pos += 2;
                } else if flags & XY_SCALE != 0 {
                    a = f2(pos).unwrap_or(1.0);
                    d2 = f2(pos + 2).unwrap_or(1.0);
                    pos += 4;
                } else if flags & TWO_BY_TWO != 0 {
                    a = f2(pos).unwrap_or(1.0);
                    b = f2(pos + 2).unwrap_or(0.0);
                    c = f2(pos + 4).unwrap_or(0.0);
                    d2 = f2(pos + 6).unwrap_or(1.0);
                    pos += 8;
                }
                let (e, f) = if flags & ARGS_XY != 0 { (dx, dy) } else { (0.0, 0.0) };
                let mut sub = Path::new();
                self.append_glyph(&mut sub, index, depth + 1);
                out.extend(&sub, a, b, c, d2, e, f);
                if flags & MORE == 0 {
                    break;
                }
            }
        }
    }

    /// Rasterise a glyph at `size` device pixels per em. `sub_x` is the
    /// fractional part of the pen position in quarter pixels (0..4).
    pub fn raster(&self, gid: u16, size: f32, sub_x: u8) -> Arc<Glyph> {
        let size_q = (size * 4.0).round().clamp(4.0, 1024.0) as u16;
        let sub = sub_x & 3;
        let key = (gid, size_q, sub);
        if let Ok(cache) = self.cache.lock() {
            if let Some(g) = cache.get(&key) {
                return g.clone();
            }
        }
        let size = size_q as f32 / 4.0;
        let s = size / self.upem;
        let (adv, _) = self.hmtx(gid);
        let path = self.outline(gid);
        let shift = sub as f32 * 0.25;
        let bitmap = fill_path(&path, [s, 0.0, 0.0, -s, shift, 0.0], None);
        let glyph = Arc::new(Glyph { left: 0, top: 0, advance: adv * s, bitmap: bitmap.map(Arc::new) });
        if let Ok(mut cache) = self.cache.lock() {
            if cache.len() > 6000 {
                cache.clear();
            }
            cache.insert(key, glyph.clone());
        }
        glyph
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BARLOW: &[u8] = include_bytes!("../../assets/fonts/Barlow-Regular.ttf");
    const PLEX: &[u8] = include_bytes!("../../assets/fonts/IBMPlexMono-Regular.ttf");

    fn font() -> Font {
        Font::from_bytes(BARLOW.to_vec()).unwrap()
    }

    #[test]
    fn parses_metrics_and_character_map() {
        let f = font();
        assert_eq!(f.units_per_em(), 1000.0);
        assert!(f.glyph_count() > 600);
        assert!(f.ascent(100.0) > 90.0 && f.ascent(100.0) < 110.0);
        assert!(f.descent(100.0) > 15.0 && f.descent(100.0) < 25.0);
        for c in "AZaz09 .,:;!?()[]{}<>/\\-_=+*&%$#@'\"".chars() {
            assert!(f.has(c), "missing {:?}", c);
        }
        assert!(!f.has('\u{4e2d}'));
        assert_eq!(f.glyph('\u{4e2d}'), 0);
    }

    #[test]
    fn outlines_have_the_expected_shape() {
        let f = font();
        let a = f.outline(f.glyph('A'));
        assert_eq!(a.contours(), 2, "A is an outer contour plus a counter");
        let (x0, y0, x1, y1) = a.bounds().unwrap();
        assert!(x1 - x0 > 300.0 && x1 - x0 < 800.0, "width {}", x1 - x0);
        assert!(y0 >= -10.0 && y0 < 30.0, "baseline {}", y0);
        assert!(y1 > 650.0 && y1 <= 730.0, "cap height {}", y1);
        // Space has no outline but still advances.
        assert!(f.outline(f.glyph(' ')).is_empty());
        assert!(f.advance(f.glyph(' ')) > 100.0);
        // A composite: e with an acute accent.
        let e = f.outline(f.glyph('e'));
        assert_eq!(e.contours(), 2);
        let acute = f.outline(f.glyph('\u{e9}'));
        assert_eq!(acute.contours(), 3);
        let (ex0, ey0, ex1, ey1) = e.bounds().unwrap();
        let (_, _, _, ay1) = acute.bounds().unwrap();
        assert!(ay1 > ey1 + 100.0, "the accent rises above the x-height: {} vs {}", ay1, ey1);
        assert!(ex0 >= -5.0 && ex1 < 600.0 && ey0 >= -15.0 && ey1 < 560.0, "e bounds {:?}", (ex0, ey0, ex1, ey1));
        // The base glyph is shared: its first contours match the plain e.
        let base = acute.cmds[..e.cmds.len()].to_vec();
        assert_eq!(base, e.cmds);
    }

    #[test]
    fn rasterised_glyphs_are_anti_aliased() {
        let f = font();
        let g = f.raster(f.glyph('I'), 48.0, 0);
        let b = g.bitmap.clone().expect("I is visible");
        assert!(b.w >= 3 && b.w <= 12, "width {}", b.w);
        assert!(b.h >= 30 && b.h <= 38, "height {}", b.h);
        // The bitmap is positioned relative to the pen origin on the baseline.
        assert!(b.left >= 0 && b.left <= 8, "left {}", b.left);
        assert!(b.top < 0 && b.top + b.h as i32 >= 0, "top {} height {}", b.top, b.h);
        let solid = b.data.iter().filter(|&&v| v == 255).count();
        let partial = b.data.iter().filter(|&&v| v > 0 && v < 255).count();
        assert!(solid > 60, "only {} solid pixels", solid);
        assert!(partial > 0, "no anti-aliased edge pixels");
        // The stem is the same width at every height.
        for row in [2, b.h / 2, b.h - 3] {
            let full = (0..b.w).filter(|&x| b.data[row * b.w + x] == 255).count();
            assert!(full >= 2, "row {} has {} solid pixels", row, full);
        }
        assert!(g.advance > 8.0 && g.advance < 20.0, "advance {}", g.advance);
        // Cached: the same request returns the same allocation.
        assert!(Arc::ptr_eq(&g, &f.raster(f.glyph('I'), 48.0, 0)));
    }

    #[test]
    fn coverage_grows_with_the_outline() {
        let f = font();
        let cover = |c: char, size: f32| -> u64 {
            let g = f.raster(f.glyph(c), size, 0);
            g.bitmap.as_ref().map(|b| b.data.iter().map(|&v| v as u64).sum()).unwrap_or(0)
        };
        let small = cover('O', 16.0);
        let large = cover('O', 64.0);
        assert!(small > 0);
        // Four times the size is about sixteen times the inked area.
        let ratio = large as f32 / small as f32;
        assert!(ratio > 12.0 && ratio < 20.0, "ratio {}", ratio);
        assert!(cover('O', 64.0) > cover('l', 64.0));
        assert!(cover('l', 64.0) > cover('.', 64.0));
        assert_eq!(cover(' ', 64.0), 0);
    }

    #[test]
    fn subpixel_positions_shift_the_bitmap() {
        let f = font();
        let a = f.raster(f.glyph('O'), 20.0, 0);
        let b = f.raster(f.glyph('O'), 20.0, 2);
        let (a, b) = (a.bitmap.clone().unwrap(), b.bitmap.clone().unwrap());
        assert_ne!(a.data, b.data);
        // The second bitmap is the first one moved half a pixel to the right.
        let centroid = |b: &Bitmap| -> f32 {
            let (mut sum, mut weight) = (0.0f32, 0.0f32);
            for y in 0..b.h {
                for x in 0..b.w {
                    let v = b.data[y * b.w + x] as f32;
                    sum += v * (b.left + x as i32) as f32;
                    weight += v;
                }
            }
            sum / weight
        };
        let shift = centroid(&b) - centroid(&a);
        assert!(shift > 0.35 && shift < 0.65, "shift {}", shift);
    }

    #[test]
    fn monospace_advances_are_uniform() {
        let f = Font::from_bytes(PLEX.to_vec()).unwrap();
        let w = f.advance(f.glyph('i'));
        for c in "WM.1".chars() {
            assert_eq!(f.advance(f.glyph(c)), w);
        }
        assert!(f.measure("hello", 10.0) > 29.9 && f.measure("hello", 10.0) < 30.1);
    }

    #[test]
    fn winding_direction_does_not_matter() {
        // The same square drawn clockwise and counter-clockwise fills.
        let mut cw = Path::new();
        cw.move_to(2.0, 2.0);
        cw.line_to(12.0, 2.0);
        cw.line_to(12.0, 12.0);
        cw.line_to(2.0, 12.0);
        cw.close();
        let mut ccw = Path::new();
        ccw.move_to(2.0, 2.0);
        ccw.line_to(2.0, 12.0);
        ccw.line_to(12.0, 12.0);
        ccw.line_to(12.0, 2.0);
        ccw.close();
        let m = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0];
        let a = fill_path(&cw, m, Some((0, 0, 16, 16))).unwrap();
        let b = fill_path(&ccw, m, Some((0, 0, 16, 16))).unwrap();
        assert_eq!(a.data, b.data);
        let inside = a.data[7 * a.w + 7];
        assert_eq!(inside, 255);
        assert_eq!(a.data[0], 0);
        // A hole: the inner contour winds the other way.
        ccw.move_to(5.0, 5.0);
        ccw.line_to(9.0, 5.0);
        ccw.line_to(9.0, 9.0);
        ccw.line_to(5.0, 9.0);
        ccw.close();
        let holed = fill_path(&ccw, m, Some((0, 0, 16, 16))).unwrap();
        assert_eq!(holed.data[7 * holed.w + 7], 0);
        assert_eq!(holed.data[3 * holed.w + 7], 255);
    }

    #[test]
    fn clipping_keeps_the_visible_part() {
        let mut p = Path::new();
        p.move_to(0.0, 0.0);
        p.line_to(100.0, 0.0);
        p.line_to(100.0, 100.0);
        p.line_to(0.0, 100.0);
        p.close();
        let m = [1.0, 0.0, 0.0, 1.0, 0.0, 0.0];
        let b = fill_path(&p, m, Some((40, 40, 20, 20))).unwrap();
        assert_eq!((b.left, b.top, b.w, b.h), (40, 40, 20, 20));
        assert!(b.data.iter().all(|&v| v == 255));
        assert!(fill_path(&p, m, Some((200, 200, 10, 10))).is_none());
    }

    #[test]
    fn malformed_fonts_are_rejected_without_panicking() {
        assert!(Font::from_bytes(Vec::new()).is_err());
        assert!(Font::from_bytes(b"OTTO".to_vec()).is_err());
        let mut truncated = BARLOW[..600].to_vec();
        assert!(Font::from_bytes(truncated.clone()).is_err());
        truncated.truncate(40);
        assert!(Font::from_bytes(truncated).is_err());
    }
}
