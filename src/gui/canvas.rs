//! The pixel buffer every frame is drawn into, and the drawing primitives.
//!
//! Coordinates handed to the primitives are logical pixels; the canvas
//! multiplies them by its scale to reach device pixels, so the same layout
//! code serves a 96 dpi display and a 200% scaled one. Pixels are
//! `0xAARRGGBB` with an opaque alpha channel.

use super::font::{fill_path, Font, Path};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Color(pub u32);

impl Color {
    pub const TRANSPARENT: Color = Color(0);
    pub const BLACK: Color = Color(0xFF00_0000);
    pub const WHITE: Color = Color(0xFFFF_FFFF);

    pub const fn rgb(r: u8, g: u8, b: u8) -> Color {
        Color(0xFF00_0000 | ((r as u32) << 16) | ((g as u32) << 8) | b as u32)
    }

    pub const fn rgba(r: u8, g: u8, b: u8, a: u8) -> Color {
        Color(((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | b as u32)
    }

    pub const fn from_hex(v: u32) -> Color {
        Color(0xFF00_0000 | (v & 0x00FF_FFFF))
    }

    pub fn alpha(self) -> u8 {
        (self.0 >> 24) as u8
    }

    pub fn red(self) -> u8 {
        (self.0 >> 16) as u8
    }

    pub fn green(self) -> u8 {
        (self.0 >> 8) as u8
    }

    pub fn blue(self) -> u8 {
        self.0 as u8
    }

    pub fn with_alpha(self, a: u8) -> Color {
        Color((self.0 & 0x00FF_FFFF) | ((a as u32) << 24))
    }

    /// The same colour at `opacity` (0.0..=1.0) of its current alpha.
    pub fn fade(self, opacity: f32) -> Color {
        let a = (self.alpha() as f32 * opacity.clamp(0.0, 1.0) + 0.5) as u32;
        Color((self.0 & 0x00FF_FFFF) | (a << 24))
    }

    pub fn lerp(self, other: Color, t: f32) -> Color {
        let t = t.clamp(0.0, 1.0);
        let mix = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * t + 0.5) as u8;
        Color::rgba(
            mix(self.red(), other.red()),
            mix(self.green(), other.green()),
            mix(self.blue(), other.blue()),
            mix(self.alpha(), other.alpha()),
        )
    }

    /// This colour composited over `under`.
    pub fn over(self, under: Color) -> Color {
        let a = self.alpha() as u32;
        if a == 255 {
            return Color(self.0 | 0xFF00_0000);
        }
        if a == 0 {
            return under;
        }
        let mix = |s: u8, d: u8| ((s as u32 * a + d as u32 * (255 - a) + 127) / 255) as u8;
        Color::rgb(mix(self.red(), under.red()), mix(self.green(), under.green()), mix(self.blue(), under.blue()))
    }
}

/// A rectangle in logical pixels.
#[derive(Clone, Copy, PartialEq, Debug, Default)]
pub struct Rect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl Rect {
    pub const fn new(x: f32, y: f32, w: f32, h: f32) -> Rect {
        Rect { x, y, w, h }
    }

    pub fn right(&self) -> f32 {
        self.x + self.w
    }

    pub fn bottom(&self) -> f32 {
        self.y + self.h
    }

    pub fn center(&self) -> (f32, f32) {
        (self.x + self.w * 0.5, self.y + self.h * 0.5)
    }

    pub fn contains(&self, x: f32, y: f32) -> bool {
        x >= self.x && y >= self.y && x < self.right() && y < self.bottom()
    }

    pub fn intersects(&self, o: &Rect) -> bool {
        self.x < o.right() && o.x < self.right() && self.y < o.bottom() && o.y < self.bottom()
    }

    pub fn inset(&self, dx: f32, dy: f32) -> Rect {
        Rect::new(self.x + dx, self.y + dy, (self.w - 2.0 * dx).max(0.0), (self.h - 2.0 * dy).max(0.0))
    }

    pub fn union(&self, o: &Rect) -> Rect {
        let x0 = self.x.min(o.x);
        let y0 = self.y.min(o.y);
        let x1 = self.right().max(o.right());
        let y1 = self.bottom().max(o.bottom());
        Rect::new(x0, y0, x1 - x0, y1 - y0)
    }

    /// The part of `self` inside `clip`.
    pub fn clipped(&self, clip: &Rect) -> Rect {
        let x0 = self.x.max(clip.x);
        let y0 = self.y.max(clip.y);
        let x1 = self.right().min(clip.right());
        let y1 = self.bottom().min(clip.bottom());
        Rect::new(x0, y0, (x1 - x0).max(0.0), (y1 - y0).max(0.0))
    }
}

/// Source over destination with `a` in 0..=256.
#[inline]
fn blend(dst: u32, src: u32, a: u32) -> u32 {
    let ia = 256 - a;
    let rb = (((dst & 0x00FF_00FF) * ia + (src & 0x00FF_00FF) * a) >> 8) & 0x00FF_00FF;
    let g = (((dst & 0x0000_FF00) * ia + (src & 0x0000_FF00) * a) >> 8) & 0x0000_FF00;
    0xFF00_0000 | rb | g
}

pub struct Canvas {
    pub w: u32,
    pub h: u32,
    pub scale: f32,
    pub px: Vec<u32>,
    clip: (i32, i32, i32, i32),
}

impl Canvas {
    pub fn new(w: u32, h: u32) -> Canvas {
        Canvas::with_scale(w, h, 1.0)
    }

    pub fn with_scale(w: u32, h: u32, scale: f32) -> Canvas {
        let scale = if scale.is_finite() { scale.clamp(0.5, 4.0) } else { 1.0 };
        Canvas { w, h, scale, px: vec![0xFF00_0000; w as usize * h as usize], clip: (0, 0, w as i32, h as i32) }
    }

    pub fn resize(&mut self, w: u32, h: u32) {
        if w != self.w || h != self.h {
            self.w = w;
            self.h = h;
            self.px = vec![0xFF00_0000; w as usize * h as usize];
            self.clip = (0, 0, w as i32, h as i32);
        }
    }

    /// Logical size.
    pub fn width(&self) -> f32 {
        self.w as f32 / self.scale
    }

    pub fn height(&self) -> f32 {
        self.h as f32 / self.scale
    }

    pub fn bounds(&self) -> Rect {
        Rect::new(0.0, 0.0, self.width(), self.height())
    }

    pub fn clear(&mut self, c: Color) {
        for p in self.px.iter_mut() {
            *p = c.0 | 0xFF00_0000;
        }
    }

    /// Restrict drawing to `r` (logical), or to the whole canvas with `None`.
    pub fn set_clip(&mut self, r: Option<Rect>) {
        self.clip = match r {
            None => (0, 0, self.w as i32, self.h as i32),
            Some(r) => {
                let x0 = (r.x * self.scale).floor() as i32;
                let y0 = (r.y * self.scale).floor() as i32;
                let x1 = (r.right() * self.scale).ceil() as i32;
                let y1 = (r.bottom() * self.scale).ceil() as i32;
                (x0.max(0), y0.max(0), (x1 - x0.max(0)).max(0), (y1 - y0.max(0)).max(0))
            }
        };
    }

    /// Blend one device pixel with `coverage` (0..=255) of `c`.
    #[inline]
    pub fn put(&mut self, x: i32, y: i32, c: Color, coverage: u8) {
        if x < 0 || y < 0 || x >= self.w as i32 || y >= self.h as i32 {
            return;
        }
        let (cx, cy, cw, ch) = self.clip;
        if x < cx || y < cy || x >= cx + cw || y >= cy + ch {
            return;
        }
        let a = (c.alpha() as u32 * coverage as u32 + 127) / 255;
        if a == 0 {
            return;
        }
        let i = y as usize * self.w as usize + x as usize;
        self.px[i] = if a >= 255 { c.0 | 0xFF00_0000 } else { blend(self.px[i], c.0, (a + 1).min(256)) };
    }

    pub fn fill_rect(&mut self, r: Rect, c: Color) {
        let a = c.alpha() as u32;
        if a == 0 {
            return;
        }
        let s = self.scale;
        let x0 = (r.x * s).round() as i32;
        let y0 = (r.y * s).round() as i32;
        let x1 = (r.right() * s).round() as i32;
        let y1 = (r.bottom() * s).round() as i32;
        let (cx, cy, cw, ch) = self.clip;
        let x0 = x0.max(cx);
        let y0 = y0.max(cy);
        let x1 = x1.min(cx + cw).min(self.w as i32);
        let y1 = y1.min(cy + ch).min(self.h as i32);
        if x1 <= x0 || y1 <= y0 {
            return;
        }
        let src = c.0 | 0xFF00_0000;
        let a256 = if a >= 255 { 256 } else { a + 1 };
        let w = self.w as usize;
        for y in y0 as usize..y1 as usize {
            let row = &mut self.px[y * w + x0 as usize..y * w + x1 as usize];
            if a >= 255 {
                for p in row.iter_mut() {
                    *p = src;
                }
            } else {
                for p in row.iter_mut() {
                    *p = blend(*p, src, a256);
                }
            }
        }
    }

    /// A rectangle with a horizontal fade: `c0` on the left edge to `c1` on
    /// the right edge.
    pub fn fill_gradient_h(&mut self, r: Rect, c0: Color, c1: Color) {
        let s = self.scale;
        let (x0, x1) = ((r.x * s).round() as i32, (r.right() * s).round() as i32);
        let (y0, y1) = ((r.y * s).round() as i32, (r.bottom() * s).round() as i32);
        let (cx, cy, cw, ch) = self.clip;
        let x0 = x0.max(cx);
        let y0 = y0.max(cy);
        let x1 = x1.min(cx + cw).min(self.w as i32);
        let y1 = y1.min(cy + ch).min(self.h as i32);
        if x1 <= x0 || y1 <= y0 || r.w <= 0.0 {
            return;
        }
        let w = self.w as usize;
        for x in x0..x1 {
            let t = (x as f32 + 0.5 - r.x * s) / (r.w * s);
            let c = c0.lerp(c1, t).0;
            for y in y0..y1 {
                let i = y as usize * w + x as usize;
                self.px[i] = blend(self.px[i], c, if c >> 24 >= 255 { 256 } else { (c >> 24) + 1 });
            }
        }
    }

    /// The horizontal extent of the rounded rectangle `r` (device pixels)
    /// along the row whose centre is `yc`, or `None` when the row misses it.
    fn rrect_span(r: &Rect, radius: f32, s: f32, yc: f32) -> Option<(f32, f32)> {
        let x0 = r.x * s;
        let x1 = r.right() * s;
        let y0 = r.y * s;
        let y1 = r.bottom() * s;
        if yc <= y0 || yc >= y1 || x1 <= x0 {
            return None;
        }
        let rad = radius * s;
        let cy = (y0 + y1) * 0.5;
        let hh = (y1 - y0) * 0.5;
        let hw = (x1 - x0) * 0.5;
        let rad = rad.min(hw).min(hh);
        let cx = (x0 + x1) * 0.5;
        if rad <= 0.0 {
            return Some((x0, x1));
        }
        let dy = (yc - cy).abs() - (hh - rad);
        if dy <= 0.0 {
            return Some((x0, x1));
        }
        let inside = rad * rad - dy * dy;
        if inside <= 0.0 {
            return None;
        }
        let ext = inside.sqrt();
        Some((cx - (hw - rad) - ext, cx + (hw - rad) + ext))
    }

    /// Per-pixel coverage of a rounded rectangle, row by row. `border` makes
    /// it a frame of that thickness instead of a solid shape.
    fn rrect_coverage(&mut self, r: Rect, radius: f32, border: Option<f32>, c: Color) {
        let a = c.alpha() as u32;
        if a == 0 || r.w <= 0.0 || r.h <= 0.0 {
            return;
        }
        let s = self.scale;
        let (cx0, cy0, cw, ch) = self.clip;
        let y0 = (r.y * s).floor() as i32;
        let y1 = (r.bottom() * s).ceil() as i32;
        let y0 = y0.max(cy0);
        let y1 = y1.min(cy0 + ch).min(self.h as i32);
        let inner = border.map(|t| r.inset(t, t));
        let inner_radius = border.map(|t| (radius - t).max(0.0)).unwrap_or(0.0);
        for y in y0..y1 {
            let yc = y as f32 + 0.5;
            let outer = match Canvas::rrect_span(&r, radius, s, yc) {
                Some(v) => v,
                None => continue,
            };
            let hole = inner.and_then(|i| Canvas::rrect_span(&i, inner_radius, s, yc));
            let xa = outer.0.floor() as i32;
            let xb = outer.1.ceil() as i32;
            for x in xa.max(cx0)..xb.min(cx0 + cw).min(self.w as i32) {
                let mut cov = ((x as f32 + 1.0).min(outer.1) - (x as f32).max(outer.0)).clamp(0.0, 1.0);
                if let Some((h0, h1)) = hole {
                    cov -= ((x as f32 + 1.0).min(h1) - (x as f32).max(h0)).clamp(0.0, 1.0);
                }
                if cov > 0.0 {
                    self.put(x, y, c, (cov * 255.0 + 0.5) as u8);
                }
            }
        }
    }

    pub fn fill_rrect(&mut self, r: Rect, radius: f32, c: Color) {
        self.rrect_coverage(r, radius, None, c);
    }

    pub fn stroke_rrect(&mut self, r: Rect, radius: f32, thickness: f32, c: Color) {
        self.rrect_coverage(r, radius, Some(thickness), c);
    }

    pub fn stroke_rect(&mut self, r: Rect, thickness: f32, c: Color) {
        self.stroke_rrect(r, 0.0, thickness, c);
    }

    /// A straight line with round ends.
    pub fn line(&mut self, x0: f32, y0: f32, x1: f32, y1: f32, thickness: f32, c: Color) {
        if c.alpha() == 0 || thickness <= 0.0 {
            return;
        }
        let s = self.scale;
        let (ax, ay, bx, by) = (x0 * s, y0 * s, x1 * s, y1 * s);
        let half = thickness * s * 0.5;
        let (cx0, cy0, cw, ch) = self.clip;
        let min_x = (ax.min(bx) - half - 1.0).floor() as i32;
        let max_x = (ax.max(bx) + half + 1.0).ceil() as i32;
        let min_y = (ay.min(by) - half - 1.0).floor() as i32;
        let max_y = (ay.max(by) + half + 1.0).ceil() as i32;
        let dx = bx - ax;
        let dy = by - ay;
        let len2 = dx * dx + dy * dy;
        for y in min_y.max(cy0)..max_y.min(cy0 + ch).min(self.h as i32) {
            for x in min_x.max(cx0)..max_x.min(cx0 + cw).min(self.w as i32) {
                let (px, py) = (x as f32 + 0.5 - ax, y as f32 + 0.5 - ay);
                let t = if len2 > 0.0 { ((px * dx + py * dy) / len2).clamp(0.0, 1.0) } else { 0.0 };
                let d = ((px - t * dx).powi(2) + (py - t * dy).powi(2)).sqrt();
                let cov = (half + 0.5 - d).clamp(0.0, 1.0);
                if cov > 0.0 {
                    self.put(x, y, c, (cov * 255.0 + 0.5) as u8);
                }
            }
        }
    }

    pub fn fill_circle(&mut self, cx: f32, cy: f32, radius: f32, c: Color) {
        self.ring(cx, cy, radius, 0.0, c);
    }

    pub fn stroke_circle(&mut self, cx: f32, cy: f32, radius: f32, thickness: f32, c: Color) {
        self.ring(cx, cy, radius, thickness, c);
    }

    fn ring(&mut self, cx: f32, cy: f32, radius: f32, thickness: f32, c: Color) {
        if c.alpha() == 0 || radius <= 0.0 {
            return;
        }
        let s = self.scale;
        let (ox, oy, rad) = (cx * s, cy * s, radius * s);
        let inner = if thickness > 0.0 { (radius - thickness).max(0.0) * s } else { 0.0 };
        let (cx0, cy0, cw, ch) = self.clip;
        let min_x = (ox - rad - 1.0).floor() as i32;
        let max_x = (ox + rad + 1.0).ceil() as i32;
        let min_y = (oy - rad - 1.0).floor() as i32;
        let max_y = (oy + rad + 1.0).ceil() as i32;
        for y in min_y.max(cy0)..max_y.min(cy0 + ch).min(self.h as i32) {
            for x in min_x.max(cx0)..max_x.min(cx0 + cw).min(self.w as i32) {
                let d = ((x as f32 + 0.5 - ox).powi(2) + (y as f32 + 0.5 - oy).powi(2)).sqrt();
                let mut cov = (rad + 0.5 - d).clamp(0.0, 1.0);
                if inner > 0.0 {
                    cov -= (inner + 0.5 - d).clamp(0.0, 1.0);
                }
                if cov > 0.0 {
                    self.put(x, y, c, (cov * 255.0 + 0.5) as u8);
                }
            }
        }
    }

    /// Part of a circle's outline, from angle `a0` to `a1` in radians
    /// (0 points right, a quarter turn points down on screen).
    pub fn arc(&mut self, cx: f32, cy: f32, radius: f32, thickness: f32, a0: f32, a1: f32, c: Color) {
        if c.alpha() == 0 || radius <= 0.0 || thickness <= 0.0 {
            return;
        }
        let (a0, a1) = if a1 >= a0 { (a0, a1) } else { (a1, a0) };
        let sweep = a1 - a0;
        if sweep >= std::f32::consts::TAU {
            return self.stroke_circle(cx, cy, radius, thickness, c);
        }
        let s = self.scale;
        let (ox, oy, rad) = (cx * s, cy * s, radius * s);
        let inner = (radius - thickness).max(0.0) * s;
        let (cx0, cy0, cw, ch) = self.clip;
        let min_x = (ox - rad - 1.0).floor() as i32;
        let max_x = (ox + rad + 1.0).ceil() as i32;
        let min_y = (oy - rad - 1.0).floor() as i32;
        let max_y = (oy + rad + 1.0).ceil() as i32;
        for y in min_y.max(cy0)..max_y.min(cy0 + ch).min(self.h as i32) {
            for x in min_x.max(cx0)..max_x.min(cx0 + cw).min(self.w as i32) {
                let (dx, dy) = (x as f32 + 0.5 - ox, y as f32 + 0.5 - oy);
                let d = (dx * dx + dy * dy).sqrt();
                let mut cov = (rad + 0.5 - d).clamp(0.0, 1.0);
                if inner > 0.0 {
                    cov -= (inner + 0.5 - d).clamp(0.0, 1.0);
                }
                if cov <= 0.0 {
                    continue;
                }
                let turn = (dy.atan2(dx) - a0).rem_euclid(std::f32::consts::TAU);
                if turn <= sweep {
                    self.put(x, y, c, (cov * 255.0 + 0.5) as u8);
                }
            }
        }
    }

    /// Fill a closed outline given in logical pixels.
    pub fn fill_path(&mut self, path: &Path, c: Color) {
        if c.alpha() == 0 {
            return;
        }
        let s = self.scale;
        let (cx, cy, cw, ch) = self.clip;
        if let Some(b) = fill_path(path, [s, 0.0, 0.0, s, 0.0, 0.0], Some((cx, cy, cw, ch))) {
            self.blit(&b, c);
        }
    }

    fn blit(&mut self, b: &super::font::Bitmap, c: Color) {
        let (cx, cy, cw, ch) = self.clip;
        let a = c.alpha() as u32;
        if a == 0 {
            return;
        }
        let w = self.w as usize;
        for row in 0..b.h {
            let y = b.top + row as i32;
            if y < cy || y >= cy + ch || y < 0 || y >= self.h as i32 {
                continue;
            }
            for col in 0..b.w {
                let v = b.data[row * b.w + col];
                if v == 0 {
                    continue;
                }
                let x = b.left + col as i32;
                if x < cx || x >= cx + cw || x < 0 || x >= self.w as i32 {
                    continue;
                }
                let i = y as usize * w + x as usize;
                let alpha = (a * v as u32 + 127) / 255;
                self.px[i] = if alpha >= 255 { c.0 | 0xFF00_0000 } else { blend(self.px[i], c.0, alpha + 1) };
            }
        }
    }

    /// Draw `text` with its baseline at `y`, starting at `x`. Returns the
    /// pen position after the last glyph.
    pub fn text(&mut self, font: &Font, x: f32, y: f32, text: &str, size: f32, c: Color) -> f32 {
        let s = self.scale;
        let device_size = size * s;
        let baseline = (y * s).round() as i32;
        let mut pen = x * s;
        for ch in text.chars() {
            let gid = font.glyph(ch);
            let sub = ((pen - pen.floor()) * 4.0) as u8;
            let g = font.raster(gid, device_size, sub);
            if let Some(b) = &g.bitmap {
                let ox = pen.floor() as i32;
                let shifted = super::font::Bitmap { w: b.w, h: b.h, left: b.left + ox, top: b.top + baseline, data: b.data.clone() };
                self.blit(&shifted, c);
            }
            pen += g.advance;
        }
        pen / s
    }

    /// Draw `text` centred horizontally in `r`, baseline at `y`.
    pub fn text_centered(&mut self, font: &Font, r: Rect, y: f32, text: &str, size: f32, c: Color) {
        let w = font.measure(text, size);
        self.text(font, r.x + (r.w - w) * 0.5, y, text, size, c);
    }

    /// Draw `text` right-aligned to `x`.
    pub fn text_right(&mut self, font: &Font, x: f32, y: f32, text: &str, size: f32, c: Color) {
        let w = font.measure(text, size);
        self.text(font, x - w, y, text, size, c);
    }

    /// `text` cut to fit `max_w`, with an ellipsis when it does not.
    pub fn text_clipped(&mut self, font: &Font, x: f32, y: f32, text: &str, size: f32, max_w: f32, c: Color) -> f32 {
        if font.measure(text, size) <= max_w {
            return self.text(font, x, y, text, size, c);
        }
        let ell = "…";
        let ell_w = font.measure(ell, size);
        let mut out = String::new();
        let mut w = 0.0;
        for ch in text.chars() {
            let cw = font.measure(&ch.to_string(), size);
            if w + cw + ell_w > max_w {
                break;
            }
            out.push(ch);
            w += cw;
        }
        out.push('…');
        self.text(font, x, y, &out, size, c)
    }

    /// The device pixels as tightly packed RGB bytes, top row first.
    pub fn to_rgb(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.px.len() * 3);
        for &p in &self.px {
            out.push((p >> 16) as u8);
            out.push((p >> 8) as u8);
            out.push(p as u8);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn px(c: &Canvas, x: u32, y: u32) -> u32 {
        c.px[y as usize * c.w as usize + x as usize]
    }

    #[test]
    fn colours_blend_and_mix() {
        assert_eq!(Color::rgb(10, 20, 30).0, 0xFF0A141E);
        assert_eq!(Color::rgba(10, 20, 30, 128).alpha(), 128);
        assert_eq!(Color::rgb(0, 0, 0).with_alpha(0).alpha(), 0);
        assert_eq!(Color::rgb(200, 0, 0).over(Color::rgb(0, 0, 200)), Color::rgb(200, 0, 0));
        assert_eq!(Color::rgb(200, 0, 0).with_alpha(0).over(Color::rgb(0, 0, 200)), Color::rgb(0, 0, 200));
        let half = Color::rgb(255, 255, 255).with_alpha(128).over(Color::rgb(0, 0, 0));
        assert!(half.red() >= 126 && half.red() <= 129, "{}", half.red());
        assert_eq!(Color::rgb(0, 0, 0).lerp(Color::rgb(100, 200, 255), 0.5), Color::rgb(50, 100, 128));
        assert_eq!(Color::rgb(0, 0, 0).lerp(Color::rgb(10, 10, 10), 7.0), Color::rgb(10, 10, 10));
        assert_eq!(Color::rgb(9, 9, 9).fade(0.5).alpha(), 128);
    }

    #[test]
    fn rectangles_respect_bounds_and_clip() {
        let mut c = Canvas::new(20, 10);
        c.clear(Color::rgb(0, 0, 0));
        c.fill_rect(Rect::new(2.0, 2.0, 4.0, 3.0), Color::rgb(255, 0, 0));
        assert_eq!(px(&c, 2, 2), 0xFFFF0000);
        assert_eq!(px(&c, 5, 4), 0xFFFF0000);
        assert_eq!(px(&c, 6, 4), 0xFF000000);
        assert_eq!(px(&c, 2, 5), 0xFF000000);
        // Off-canvas parts are dropped, not wrapped.
        c.fill_rect(Rect::new(-5.0, -5.0, 100.0, 100.0), Color::rgb(0, 255, 0));
        assert_eq!(px(&c, 19, 9), 0xFF00FF00);
        c.clear(Color::rgb(0, 0, 0));
        c.set_clip(Some(Rect::new(5.0, 0.0, 5.0, 10.0)));
        c.fill_rect(Rect::new(0.0, 0.0, 20.0, 10.0), Color::rgb(0, 0, 255));
        assert_eq!(px(&c, 4, 0), 0xFF000000);
        assert_eq!(px(&c, 5, 0), 0xFF0000FF);
        assert_eq!(px(&c, 9, 9), 0xFF0000FF);
        assert_eq!(px(&c, 10, 0), 0xFF000000);
        c.set_clip(None);
        c.fill_rect(Rect::new(0.0, 0.0, 1.0, 1.0), Color::rgb(1, 2, 3));
        assert_eq!(px(&c, 0, 0), 0xFF010203);
    }

    #[test]
    fn alpha_rectangles_blend() {
        let mut c = Canvas::new(4, 4);
        c.clear(Color::rgb(0, 0, 0));
        c.fill_rect(Rect::new(0.0, 0.0, 4.0, 4.0), Color::rgba(255, 255, 255, 128));
        let v = px(&c, 1, 1);
        assert!(v >= 0xFF7E7E7E && v <= 0xFF828282, "{:08X}", v);
        c.fill_rect(Rect::new(0.0, 0.0, 4.0, 4.0), Color::rgba(0, 0, 0, 0));
        assert_eq!(px(&c, 1, 1), v);
    }

    #[test]
    fn rounded_rectangles_have_soft_corners() {
        let mut c = Canvas::new(30, 30);
        c.clear(Color::BLACK);
        c.fill_rrect(Rect::new(5.0, 5.0, 20.0, 20.0), 6.0, Color::WHITE);
        assert_eq!(px(&c, 15, 15), 0xFFFFFFFF);
        assert_eq!(px(&c, 5, 5), 0xFF000000, "the corner pixel is outside");
        assert_eq!(px(&c, 5, 15), 0xFFFFFFFF, "the straight edge is solid");
        assert_eq!(px(&c, 6, 6), 0xFF000000, "the corner is cut away");
        let edge = px(&c, 6, 7);
        assert!(edge != 0xFF000000 && edge != 0xFFFFFFFF, "corner pixel is anti-aliased: {:08X}", edge);
        // A frame leaves the middle untouched.
        c.clear(Color::BLACK);
        c.stroke_rrect(Rect::new(5.0, 5.0, 20.0, 20.0), 6.0, 2.0, Color::WHITE);
        assert_eq!(px(&c, 15, 15), 0xFF000000);
        assert_eq!(px(&c, 5, 15), 0xFFFFFFFF);
        assert_eq!(px(&c, 6, 15), 0xFFFFFFFF);
        assert_eq!(px(&c, 7, 15), 0xFF000000);
        // Degenerate inputs do not panic.
        c.fill_rrect(Rect::new(0.0, 0.0, 0.0, 0.0), 3.0, Color::WHITE);
        c.fill_rrect(Rect::new(1.0, 1.0, 2.0, 2.0), 99.0, Color::WHITE);
        c.stroke_rect(Rect::new(-4.0, -4.0, 40.0, 40.0), 1.0, Color::WHITE);
    }

    #[test]
    fn lines_and_circles_are_anti_aliased() {
        let mut c = Canvas::new(40, 40);
        c.clear(Color::BLACK);
        c.line(4.0, 20.0, 36.0, 20.0, 3.0, Color::WHITE);
        assert_eq!(px(&c, 20, 20), 0xFFFFFFFF);
        assert_eq!(px(&c, 20, 17), 0xFF000000);
        assert_eq!(px(&c, 20, 19), 0xFFFFFFFF);
        let soft = px(&c, 20, 18);
        assert!(soft != 0 && soft != 0xFFFFFFFF, "{:08X}", soft);
        c.clear(Color::BLACK);
        c.fill_circle(20.0, 20.0, 10.0, Color::WHITE);
        assert_eq!(px(&c, 20, 20), 0xFFFFFFFF);
        assert_eq!(px(&c, 9, 20), 0xFF000000);
        assert!(px(&c, 10, 20) != 0xFF000000);
        c.clear(Color::BLACK);
        c.stroke_circle(20.0, 20.0, 10.0, 2.0, Color::WHITE);
        assert_eq!(px(&c, 20, 20), 0xFF000000);
        assert!(px(&c, 10, 20) & 0xFF > 240, "the ring is solid here: {:08X}", px(&c, 10, 20));
        assert!(px(&c, 11, 20) & 0xFF > 240);
        assert!(px(&c, 12, 20) & 0xFF < 12, "just inside the ring: {:08X}", px(&c, 12, 20));
        assert_eq!(px(&c, 9, 20), 0xFF000000);
        // A zero-length line is a dot.
        c.clear(Color::BLACK);
        c.line(10.0, 10.0, 10.0, 10.0, 4.0, Color::WHITE);
        assert_eq!(px(&c, 10, 10), 0xFFFFFFFF);
        // A quarter arc covers the right and bottom quadrants only.
        c.clear(Color::BLACK);
        c.arc(20.0, 20.0, 10.0, 2.0, 0.0, std::f32::consts::FRAC_PI_2, Color::WHITE);
        assert!(px(&c, 29, 20) & 0xFF > 200, "right");
        assert!(px(&c, 20, 29) & 0xFF > 200, "bottom");
        assert_eq!(px(&c, 9, 20), 0xFF000000, "left");
        assert_eq!(px(&c, 20, 9), 0xFF000000, "top");
        assert_eq!(px(&c, 20, 20), 0xFF000000, "centre");
        c.clear(Color::BLACK);
        c.arc(20.0, 20.0, 10.0, 2.0, 0.0, 10.0, Color::WHITE);
        assert!(px(&c, 10, 20) & 0xFF > 200, "a full turn is a ring");
    }

    #[test]
    fn scaled_canvases_keep_the_logical_layout() {
        let mut c = Canvas::with_scale(40, 40, 2.0);
        assert_eq!((c.width(), c.height()), (20.0, 20.0));
        c.clear(Color::BLACK);
        c.fill_rect(Rect::new(2.0, 2.0, 4.0, 4.0), Color::WHITE);
        assert_eq!(px(&c, 4, 4), 0xFFFFFFFF);
        assert_eq!(px(&c, 11, 11), 0xFFFFFFFF);
        assert_eq!(px(&c, 12, 12), 0xFF000000);
        assert_eq!(px(&c, 3, 3), 0xFF000000);
        c.set_clip(Some(Rect::new(0.0, 0.0, 4.0, 20.0)));
        c.fill_rect(Rect::new(0.0, 0.0, 20.0, 20.0), Color::rgb(255, 0, 0));
        // The clip is 4 logical pixels wide, so the left half of the white
        // square turns red and the right half stays.
        assert_eq!(px(&c, 3, 3), 0xFFFF0000);
        assert_eq!(px(&c, 7, 7), 0xFFFF0000);
        assert_eq!(px(&c, 8, 8), 0xFFFFFFFF);
        assert_eq!(px(&c, 12, 12), 0xFF000000);
        c.resize(10, 10);
        assert_eq!(c.px.len(), 100);
        assert_eq!((c.width(), c.height()), (5.0, 5.0));
    }

    #[test]
    fn text_is_drawn_and_measured() {
        let font = Font::from_bytes(include_bytes!("../../assets/fonts/Barlow-Regular.ttf").to_vec()).unwrap();
        let mut c = Canvas::new(200, 60);
        c.clear(Color::BLACK);
        let end = c.text(&font, 10.0, 30.0, "Hello", 20.0, Color::WHITE);
        let w = font.measure("Hello", 20.0);
        assert!((end - 10.0 - w).abs() < 0.01, "{} vs {}", end, w);
        let lit = c.px.iter().filter(|&&p| p != 0xFF000000).count();
        assert!(lit > 150, "only {} pixels drawn", lit);
        // Nothing above the ascent or below the descent.
        for y in 0..4 {
            assert!(c.px[y * 200..(y + 1) * 200].iter().all(|&p| p == 0xFF000000));
        }
        for y in 40..60 {
            assert!(c.px[y * 200..(y + 1) * 200].iter().all(|&p| p == 0xFF000000));
        }
        // Clipping and truncation.
        c.clear(Color::BLACK);
        c.set_clip(Some(Rect::new(0.0, 0.0, 20.0, 60.0)));
        c.text(&font, 10.0, 30.0, "Hello", 20.0, Color::WHITE);
        assert!(c.px[0..20].iter().all(|&p| p == 0xFF000000));
        assert!(c.px[20..].iter().any(|&p| p != 0xFF000000));
        c.set_clip(None);
        c.clear(Color::BLACK);
        c.text_clipped(&font, 5.0, 30.0, "a very long label that will not fit", 14.0, 80.0, Color::WHITE);
        let used: Vec<u32> = (0..200).filter(|&x| (0..60).any(|y| px(&c, x, y) != 0xFF000000)).collect();
        assert!(used.iter().all(|&x| x < 90), "text ran to {}", used.last().unwrap());
    }

    #[test]
    fn paths_fill_through_the_canvas() {
        let mut c = Canvas::with_scale(40, 40, 2.0);
        c.clear(Color::BLACK);
        let mut p = Path::new();
        p.move_to(2.0, 2.0);
        p.line_to(18.0, 2.0);
        p.line_to(10.0, 18.0);
        p.close();
        c.fill_path(&p, Color::WHITE);
        assert_eq!(px(&c, 20, 10), 0xFFFFFFFF);
        assert_eq!(px(&c, 3, 3), 0xFF000000);
        assert_eq!(px(&c, 36, 36), 0xFF000000);
        // The vertex on the baseline is half covered by the row above it.
        let tip = px(&c, 20, 35);
        assert!(tip != 0xFF000000 && tip != 0xFFFFFFFF, "{:08X}", tip);
    }
}
