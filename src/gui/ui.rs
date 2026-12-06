//! Immediate-mode widgets. Each one draws itself and reports what the user
//! did to it in the same call. Hit testing uses the regions registered by
//! the previous frame, so a click is recognised wherever the widget was
//! last drawn.

use super::canvas::{Canvas, Color, Rect};
use super::icons;
use super::input::FrameInput;
use super::theme::{fonts, size, space, theme, Fonts, Theme};
use crate::scan::models::{Severity, Verdict};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FontId {
    Regular,
    Medium,
    SemiBold,
    Bold,
    Mono,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ButtonKind {
    Primary,
    Secondary,
    Ghost,
    Danger,
}

/// A paragraph of a detail pane. Blocks stack downwards; each knows how
/// tall it is, so a pane can be measured before it is drawn.
#[derive(Clone, Debug)]
pub enum Block {
    Title(String),
    Text(String),
    Mono(String),
    Label(String),
    Pair(String, String),
    Badge(String, Color),
    Gap(f32),
    Rule,
}

pub struct Ui<'a> {
    pub cv: &'a mut Canvas,
    pub input: &'a FrameInput,
    pub now: f64,
    regions: Vec<(u64, Rect)>,
    hover: Option<u64>,
    press: &'a mut Option<u64>,
    pub focus: &'a mut Option<u64>,
    click: Option<u64>,
    field_clicked: bool,
}

impl<'a> Ui<'a> {
    /// Start a frame. `press` remembers which region the mouse button went
    /// down on and `focus` which text field has the keyboard.
    pub fn begin(
        cv: &'a mut Canvas,
        input: &'a FrameInput,
        now: f64,
        last: &'a [(u64, Rect)],
        press: &'a mut Option<u64>,
        focus: &'a mut Option<u64>,
    ) -> Ui<'a> {
        let at = |p: Option<(f32, f32)>| -> Option<u64> {
            p.and_then(|p| last.iter().rev().find(|(_, r)| r.contains(p.0, p.1)).map(|(id, _)| *id))
        };
        let hover = at(input.mouse);
        let mut click = None;
        if let Some(p) = input.pressed_at {
            *press = at(Some(p));
        }
        if let Some(r) = input.released_at {
            let target = at(Some(r));
            if target.is_some() && target == *press {
                click = target;
            }
            *press = None;
        }
        Ui { cv, input, now, regions: Vec::with_capacity(64), hover, press, focus, click, field_clicked: false }
    }

    /// Finish the frame and return the regions for the next one.
    pub fn end(self) -> Vec<(u64, Rect)> {
        self.regions
    }

    pub fn th(&self) -> &'static Theme {
        theme()
    }

    pub fn fonts(&self) -> &'static Fonts {
        fonts()
    }

    pub fn font(f: FontId) -> &'static super::font::Font {
        let fs = fonts();
        match f {
            FontId::Regular => &fs.regular,
            FontId::Medium => &fs.medium,
            FontId::SemiBold => &fs.semibold,
            FontId::Bold => &fs.bold,
            FontId::Mono => &fs.mono,
        }
    }

    pub fn region(&mut self, id: u64, r: Rect) {
        self.regions.push((id, r));
    }

    pub fn hovered(&self, id: u64) -> bool {
        self.hover == Some(id)
    }

    /// The button is held down and the pointer is still over it.
    pub fn active(&self, id: u64) -> bool {
        self.hover == Some(id) && *self.press == Some(id)
    }

    pub fn clicked(&self, id: u64) -> bool {
        self.click == Some(id)
    }

    /// Wheel movement over a region, in lines.
    pub fn wheel(&self, id: u64) -> f32 {
        if self.hover == Some(id) {
            self.input.wheel
        } else {
            0.0
        }
    }

    pub fn focused(&self, id: u64) -> bool {
        *self.focus == Some(id)
    }

    /// True when a click landed outside every text field this frame.
    pub fn clicked_elsewhere(&self) -> bool {
        self.input.pressed_at.is_some() && !self.field_clicked
    }

    /// The region that was clicked this frame, if any.
    pub fn click(&self) -> Option<u64> {
        self.click
    }

    // ---- text -----------------------------------------------------------

    pub fn text(&mut self, f: FontId, x: f32, y: f32, s: &str, size: f32, c: Color) -> f32 {
        self.cv.text(Ui::font(f), x, y, s, size, c)
    }

    pub fn text_w(&self, f: FontId, s: &str, size: f32) -> f32 {
        Ui::font(f).measure(s, size)
    }

    /// Text cut to `max_w` with an ellipsis.
    pub fn text_fit(&mut self, f: FontId, x: f32, y: f32, s: &str, size: f32, max_w: f32, c: Color) -> f32 {
        self.cv.text_clipped(Ui::font(f), x, y, s, size, max_w, c)
    }

    /// The baseline that centres lower-case text in a row of height `h`.
    pub fn mid_baseline(f: FontId, y: f32, h: f32, size: f32) -> f32 {
        y + h * 0.5 + Ui::font(f).cap_height(size) * 0.5
    }

    pub fn text_v(&mut self, f: FontId, r: Rect, s: &str, size: f32, c: Color) {
        let y = Ui::mid_baseline(f, r.y, r.h, size);
        self.cv.text(Ui::font(f), r.x, y, s, size, c);
    }

    pub fn text_v_fit(&mut self, f: FontId, r: Rect, s: &str, size: f32, c: Color) {
        let y = Ui::mid_baseline(f, r.y, r.h, size);
        self.cv.text_clipped(Ui::font(f), r.x, y, s, size, r.w, c);
    }

    pub fn text_center(&mut self, f: FontId, r: Rect, s: &str, size: f32, c: Color) {
        let y = Ui::mid_baseline(f, r.y, r.h, size);
        self.cv.text_centered(Ui::font(f), r, y, s, size, c);
    }

    pub fn text_right(&mut self, f: FontId, x: f32, y: f32, s: &str, size: f32, c: Color) {
        self.cv.text_right(Ui::font(f), x, y, s, size, c);
    }

    /// A small upper-case label.
    pub fn caps(&mut self, x: f32, y: f32, s: &str, c: Color) {
        let upper = s.to_uppercase();
        self.cv.text(Ui::font(FontId::SemiBold), x, y, &upper, size::TINY, c);
    }

    /// Break `s` into lines that fit `max_w`, on word boundaries where
    /// possible.
    pub fn wrap(&self, f: FontId, s: &str, size: f32, max_w: f32) -> Vec<String> {
        let font = Ui::font(f);
        let mut lines = Vec::new();
        for para in s.split('\n') {
            let mut line = String::new();
            for word in para.split(' ') {
                let candidate = if line.is_empty() { word.to_string() } else { format!("{} {}", line, word) };
                if font.measure(&candidate, size) <= max_w || line.is_empty() {
                    line = candidate;
                } else {
                    lines.push(std::mem::take(&mut line));
                    line = word.to_string();
                }
            }
            lines.push(line);
        }
        lines
    }

    /// Draw wrapped text; returns the y below the last line.
    pub fn text_wrapped(&mut self, f: FontId, x: f32, y: f32, s: &str, size: f32, max_w: f32, line_h: f32, c: Color) -> f32 {
        let mut y = y;
        for line in self.wrap(f, s, size, max_w) {
            self.cv.text_clipped(Ui::font(f), x, y, &line, size, max_w, c);
            y += line_h;
        }
        y
    }

    /// Break `s` anywhere, for text without spaces such as paths and
    /// hashes.
    pub fn wrap_any(&self, f: FontId, s: &str, size: f32, max_w: f32) -> Vec<String> {
        let font = Ui::font(f);
        let mut lines = Vec::new();
        for para in s.split('\n') {
            let mut line = String::new();
            let mut w = 0.0;
            for c in para.chars() {
                let cw = font.char_width(c, size);
                if w + cw > max_w && !line.is_empty() {
                    lines.push(std::mem::take(&mut line));
                    w = 0.0;
                }
                line.push(c);
                w += cw;
            }
            lines.push(line);
        }
        lines
    }

    fn block_height(&self, b: &Block, width: f32) -> f32 {
        match b {
            Block::Title(_) => 27.0,
            Block::Text(t) => self.wrap(FontId::Regular, t, size::SMALL, width).len().max(1) as f32 * 17.0,
            Block::Mono(t) => self.wrap_any(FontId::Mono, t, size::TINY, width).len().max(1) as f32 * 15.0,
            Block::Label(_) => 30.0,
            Block::Pair(_, v) => self.wrap_any(FontId::Mono, v, size::TINY, width * 0.62).len().max(1) as f32 * 16.0,
            Block::Badge(..) => 28.0,
            Block::Gap(h) => *h,
            Block::Rule => 13.0,
        }
    }

    pub fn blocks_height(&self, blocks: &[Block], width: f32) -> f32 {
        blocks.iter().map(|b| self.block_height(b, width)).sum()
    }

    /// Draw stacked blocks at `(x, y)`; returns the y below the last one.
    pub fn draw_blocks(&mut self, blocks: &[Block], x: f32, y: f32, width: f32) -> f32 {
        let th = theme();
        let mut y = y;
        for b in blocks {
            match b {
                Block::Title(t) => {
                    self.text(FontId::SemiBold, x, y + 19.0, t, size::LARGE, th.text);
                }
                Block::Text(t) => {
                    for (i, line) in self.wrap(FontId::Regular, t, size::SMALL, width).iter().enumerate() {
                        self.text(FontId::Regular, x, y + 13.0 + i as f32 * 17.0, line, size::SMALL, th.text_dim);
                    }
                }
                Block::Mono(t) => {
                    for (i, line) in self.wrap_any(FontId::Mono, t, size::TINY, width).iter().enumerate() {
                        self.text(FontId::Mono, x, y + 11.0 + i as f32 * 15.0, line, size::TINY, th.text_muted);
                    }
                }
                Block::Label(t) => self.caps(x, y + 20.0, t, th.text_muted),
                Block::Pair(k, v) => {
                    let vw = width * 0.62;
                    self.text(FontId::Regular, x, y + 12.0, k, size::SMALL, th.text_dim);
                    for (i, line) in self.wrap_any(FontId::Mono, v, size::TINY, vw).iter().enumerate() {
                        self.text_right(FontId::Mono, x + width, y + 12.0 + i as f32 * 16.0, line, size::TINY, th.text);
                    }
                }
                Block::Badge(t, c) => {
                    let w = self.text_w(FontId::SemiBold, t, size::TINY) + 18.0;
                    self.badge(Rect::new(x, y + 3.0, w, 21.0), t, *c);
                }
                Block::Gap(_) => {}
                Block::Rule => self.cv.fill_rect(Rect::new(x, y + 6.0, width, 1.0), th.border),
            }
            y += self.block_height(b, width);
        }
        y
    }

    // ---- surfaces -------------------------------------------------------

    pub fn card(&mut self, r: Rect) {
        let th = theme();
        self.cv.fill_rrect(r, space::RADIUS, th.surface);
        self.cv.stroke_rrect(r, space::RADIUS, 1.0, th.border);
    }

    pub fn dot(&mut self, cx: f32, cy: f32, radius: f32, c: Color) {
        self.cv.fill_circle(cx, cy, radius, c);
    }

    /// A small rounded label.
    pub fn badge(&mut self, r: Rect, text: &str, c: Color) {
        self.cv.fill_rrect(r, r.h * 0.5, c.fade(0.16));
        self.text_center(FontId::SemiBold, r, text, size::TINY, c);
    }

    pub fn progress(&mut self, r: Rect, fraction: f32, active: bool) {
        let th = theme();
        self.cv.fill_rrect(r, r.h * 0.5, th.surface_alt);
        let f = fraction.clamp(0.0, 1.0);
        if f > 0.0 {
            let w = (r.w * f).max(r.h);
            self.cv.fill_rrect(Rect::new(r.x, r.y, w.min(r.w), r.h), r.h * 0.5, th.accent);
        }
        if active {
            // A soft band travelling along the bar while work is in flight.
            let phase = (self.now * 0.9).fract() as f32;
            let bw = r.w * 0.18;
            let bx = r.x - bw + (r.w + bw) * phase;
            self.cv.set_clip(Some(Rect::new(r.x, r.y, (r.w * f).max(r.h).min(r.w), r.h)));
            self.cv.fill_rect(Rect::new(bx, r.y, bw, r.h), Color::WHITE.fade(0.22));
            self.cv.set_clip(None);
        }
    }

    /// A key on the left, a value on the right, on one line.
    pub fn kv(&mut self, r: Rect, key: &str, value: &str, mono: bool) {
        let th = theme();
        self.text_v_fit(FontId::Regular, Rect::new(r.x, r.y, r.w * 0.38, r.h), key, size::BODY, th.text_dim);
        let vw = r.w * 0.62;
        let f = if mono { FontId::Mono } else { FontId::Medium };
        let size = if mono { size::SMALL } else { size::BODY };
        let y = Ui::mid_baseline(f, r.y, r.h, size);
        self.cv.text_clipped(Ui::font(f), r.right() - vw, y, value, size, vw, th.text);
    }

    // ---- controls -------------------------------------------------------

    pub fn button(&mut self, id: u64, r: Rect, label: &str, kind: ButtonKind) -> bool {
        let th = theme();
        let hovered = self.hovered(id);
        let active = self.active(id);
        let (bg, fg, border) = match kind {
            ButtonKind::Primary => (
                if active {
                    th.accent.lerp(th.on_accent, 0.25)
                } else if hovered {
                    th.accent.lerp(Color::WHITE, 0.18)
                } else {
                    th.accent
                },
                th.on_accent,
                Color::TRANSPARENT,
            ),
            ButtonKind::Secondary => (
                if active {
                    th.hover
                } else if hovered {
                    th.surface_alt.lerp(th.hover, 0.6)
                } else {
                    th.surface_alt
                },
                th.text,
                th.border,
            ),
            ButtonKind::Ghost => (
                if active {
                    th.hover
                } else if hovered {
                    th.surface_alt
                } else {
                    Color::TRANSPARENT
                },
                if hovered { th.text } else { th.text_dim },
                Color::TRANSPARENT,
            ),
            ButtonKind::Danger => (
                if active {
                    th.danger.lerp(th.bg, 0.45)
                } else if hovered {
                    th.danger.fade(0.26)
                } else {
                    th.danger.fade(0.14)
                },
                th.danger,
                th.danger.fade(0.5),
            ),
        };
        self.cv.fill_rrect(r, 7.0, bg);
        if border.alpha() > 0 {
            self.cv.stroke_rrect(r, 7.0, 1.0, border);
        }
        self.text_center(FontId::SemiBold, r, label, size::BODY, fg);
        self.region(id, r);
        self.clicked(id)
    }

    /// A button that cannot be pressed; it is drawn muted.
    pub fn button_enabled(&mut self, id: u64, r: Rect, label: &str, kind: ButtonKind, enabled: bool) -> bool {
        if enabled {
            return self.button(id, r, label, kind);
        }
        let th = theme();
        self.cv.fill_rrect(r, 7.0, th.surface_alt.fade(0.4));
        self.text_center(FontId::SemiBold, r, label, size::BODY, th.text_muted.fade(0.6));
        false
    }

    /// A square button holding an icon.
    pub fn icon_button(&mut self, id: u64, r: Rect, draw: fn(&mut Canvas, f32, f32, f32, Color), kind: ButtonKind) -> bool {
        let th = theme();
        let hovered = self.hovered(id);
        let active = self.active(id);
        let (bg, fg) = match kind {
            ButtonKind::Danger => (if hovered { th.danger.fade(0.22) } else { Color::TRANSPARENT }, th.danger),
            _ => (
                if active {
                    th.hover
                } else if hovered {
                    th.surface_alt
                } else {
                    Color::TRANSPARENT
                },
                if hovered { th.text } else { th.text_dim },
            ),
        };
        self.cv.fill_rrect(r, 6.0, bg);
        let (cx, cy) = r.center();
        draw(self.cv, cx, cy, r.h * 0.62, fg);
        self.region(id, r);
        self.clicked(id)
    }

    /// An on/off switch 38 x 20. Returns the new state when it is clicked.
    pub fn toggle(&mut self, id: u64, x: f32, y: f32, on: bool) -> Option<bool> {
        let th = theme();
        let r = Rect::new(x, y, 38.0, 20.0);
        let hovered = self.hovered(id);
        let track = if on { th.accent } else { th.border };
        self.cv.fill_rrect(r, 10.0, if hovered { track.lerp(Color::WHITE, 0.12) } else { track });
        let kx = if on { x + 38.0 - 10.0 } else { x + 10.0 };
        self.cv.fill_circle(kx, y + 10.0, 7.5, if on { th.on_accent } else { th.text_dim });
        self.region(id, r);
        if self.clicked(id) {
            Some(!on)
        } else {
            None
        }
    }

    /// A row of mutually exclusive choices. Returns the index that was
    /// clicked.
    pub fn segmented(&mut self, id: u64, r: Rect, labels: &[&str], selected: usize) -> Option<usize> {
        let th = theme();
        self.cv.fill_rrect(r, 7.0, th.sidebar);
        self.cv.stroke_rrect(r, 7.0, 1.0, th.border);
        let n = labels.len().max(1) as f32;
        let w = (r.w - 4.0) / n;
        let mut hit = None;
        for (i, label) in labels.iter().enumerate() {
            let cell = Rect::new(r.x + 2.0 + w * i as f32, r.y + 2.0, w, r.h - 4.0);
            let cid = id.wrapping_add(i as u64 + 1);
            if i == selected {
                self.cv.fill_rrect(cell, 5.0, th.surface_alt);
            } else if self.hovered(cid) {
                self.cv.fill_rrect(cell, 5.0, th.surface);
            }
            let c = if i == selected { th.accent } else { th.text_dim };
            self.text_center(FontId::SemiBold, cell, label, size::SMALL, c);
            self.region(cid, cell);
            if self.clicked(cid) {
                hit = Some(i);
            }
        }
        hit
    }

    /// A minus button, a value and a plus button. Returns -1, 0 or 1.
    pub fn stepper(&mut self, id: u64, r: Rect, value: &str) -> i32 {
        let th = theme();
        let bw = r.h;
        let minus = Rect::new(r.x, r.y, bw, r.h);
        let plus = Rect::new(r.right() - bw, r.y, bw, r.h);
        let mid = Rect::new(r.x + bw, r.y, r.w - 2.0 * bw, r.h);
        let mut out = 0;
        for (i, (b, draw)) in [(&minus, icons::minus as fn(&mut Canvas, f32, f32, f32, Color)), (&plus, icons::plus)].iter().enumerate() {
            let bid = id.wrapping_add(i as u64 + 1);
            let hovered = self.hovered(bid);
            self.cv.fill_rrect(**b, 6.0, if hovered { th.hover } else { th.surface_alt });
            let (cx, cy) = b.center();
            draw(self.cv, cx, cy, b.h * 0.55, if hovered { th.text } else { th.text_dim });
            self.region(bid, **b);
            if self.clicked(bid) {
                out = if i == 0 { -1 } else { 1 };
            }
        }
        self.text_center(FontId::SemiBold, mid, value, size::BODY, th.text);
        out
    }

    /// A single-line text input. `cursor` is a byte offset into `value`.
    /// Returns true when the field was clicked.
    pub fn text_field(&mut self, id: u64, r: Rect, value: &str, cursor: usize, placeholder: &str) -> bool {
        let th = theme();
        let focused = self.focused(id);
        let hovered = self.hovered(id);
        self.cv.fill_rrect(r, 7.0, th.sidebar);
        let border = if focused {
            th.accent
        } else if hovered {
            th.border.lerp(th.text_muted, 0.5)
        } else {
            th.border
        };
        self.cv.stroke_rrect(r, 7.0, if focused { 1.5 } else { 1.0 }, border);
        let pad = 12.0;
        let inner = Rect::new(r.x + pad, r.y, r.w - 2.0 * pad, r.h);
        let font = Ui::font(FontId::Regular);
        let fs = size::BODY;
        let y = Ui::mid_baseline(FontId::Regular, r.y, r.h, fs);
        if value.is_empty() {
            self.cv.text_clipped(font, inner.x, y, placeholder, fs, inner.w, th.text_muted);
        } else {
            // Keep the caret in view by scrolling the text to the left.
            let caret = value[..cursor.min(value.len())].chars().map(|c| c.to_string()).collect::<String>();
            let cw = font.measure(&caret, fs);
            let shift = (cw - inner.w + 8.0).max(0.0);
            self.cv.set_clip(Some(inner));
            self.cv.text(font, inner.x - shift, y, value, fs, th.text);
            if focused {
                let blink = (self.now * 2.0).fract() < 0.6;
                if blink {
                    self.cv.fill_rect(Rect::new(inner.x - shift + cw, r.y + 7.0, 1.5, r.h - 14.0), th.accent);
                }
            }
            self.cv.set_clip(None);
        }
        if value.is_empty() && focused && (self.now * 2.0).fract() < 0.6 {
            self.cv.fill_rect(Rect::new(inner.x, r.y + 7.0, 1.5, r.h - 14.0), th.accent);
        }
        self.region(id, r);
        let hit = self.clicked(id);
        if hit {
            self.field_clicked = true;
            *self.focus = Some(id);
        }
        hit
    }

    /// A selectable list row. Returns true when it was clicked.
    pub fn row(&mut self, id: u64, r: Rect, selected: bool) -> bool {
        let th = theme();
        let hovered = self.hovered(id);
        if selected {
            self.cv.fill_rrect(r, 6.0, th.accent.fade(0.14));
            self.cv.fill_rect(Rect::new(r.x, r.y + 6.0, 3.0, r.h - 12.0), th.accent);
        } else if hovered {
            self.cv.fill_rrect(r, 6.0, th.surface_alt);
        }
        self.region(id, r);
        self.clicked(id)
    }

    /// Begin a scrolling area. Applies wheel input, clamps `scroll` and
    /// clips to `view`; the caller draws its content at the returned
    /// origin and then calls [`Ui::end_scroll`].
    pub fn scroll_view(&mut self, id: u64, view: Rect, content_h: f32, scroll: &mut f32) -> f32 {
        let max = (content_h - view.h).max(0.0);
        let w = self.wheel(id);
        if w != 0.0 {
            *scroll += w * 42.0;
        }
        *scroll = scroll.clamp(0.0, max);
        self.region(id, view);
        self.cv.set_clip(Some(view));
        view.y - *scroll
    }

    pub fn end_scroll(&mut self, view: Rect, content_h: f32, scroll: f32) {
        self.cv.set_clip(None);
        let th = theme();
        if content_h > view.h + 0.5 {
            let track = Rect::new(view.right() - 6.0, view.y + 2.0, 4.0, view.h - 4.0);
            let thumb_h = (track.h * view.h / content_h).max(28.0);
            let max = content_h - view.h;
            let ty = track.y + (track.h - thumb_h) * (scroll / max).clamp(0.0, 1.0);
            self.cv.fill_rrect(Rect::new(track.x, ty, track.w, thumb_h), 2.0, th.text_muted.fade(0.7));
        }
    }

    /// A centred message for an empty list: an icon, a title and a line of
    /// explanation.
    pub fn empty(&mut self, r: Rect, draw: fn(&mut Canvas, f32, f32, f32, Color), title: &str, detail: &str) {
        let th = theme();
        let (cx, cy) = r.center();
        self.cv.fill_circle(cx, cy - 34.0, 26.0, th.surface_alt);
        draw(self.cv, cx, cy - 34.0, 30.0, th.text_muted);
        let t = Rect::new(r.x, cy + 6.0, r.w, 24.0);
        self.text_center(FontId::SemiBold, t, title, size::LARGE, th.text);
        let d = Rect::new(r.x + r.w * 0.12, cy + 34.0, r.w * 0.76, 24.0);
        self.text_center(FontId::Regular, d, detail, size::BODY, th.text_dim);
    }
}

pub fn severity_color(s: Severity) -> Color {
    let th = theme();
    match s {
        Severity::Info => th.info,
        Severity::Low => th.text_dim,
        Severity::Medium => th.warning,
        Severity::High => th.danger.lerp(th.warning, 0.25),
        Severity::Critical => th.danger,
    }
}

pub fn verdict_color(v: Verdict) -> Color {
    let th = theme();
    match v {
        Verdict::Clean => th.success,
        Verdict::Suspicious => th.warning,
        Verdict::Malicious => th.danger,
    }
}

pub fn severity_of(name: &str) -> Severity {
    match name.to_ascii_lowercase().as_str() {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        "low" => Severity::Low,
        _ => Severity::Info,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gui::input::{InputEvent, MouseButton};
    use crate::gui::window::{Headless, Window};

    /// Drive a UI over two frames: draw once to learn the regions, then
    /// feed input and draw again. Returns the canvas and whatever the
    /// drawing closure returned.
    fn drive<T>(events: &[InputEvent], mut draw: impl FnMut(&mut Ui) -> T) -> (Canvas, T) {
        let mut cv = Canvas::new(400, 300);
        cv.clear(theme().bg);
        let input = FrameInput::default();
        let mut press = None;
        let mut focus = None;
        // The first frame teaches the UI where its widgets are.
        let regions = {
            let mut ui = Ui::begin(&mut cv, &input, 0.0, &[], &mut press, &mut focus);
            draw(&mut ui);
            ui.end()
        };
        let mut input = FrameInput::default();
        for e in events {
            input.feed(e);
        }
        let out = {
            let mut ui = Ui::begin(&mut cv, &input, 1.0, &regions, &mut press, &mut focus);
            draw(&mut ui)
        };
        (cv, out)
    }

    fn click(x: f32, y: f32) -> Vec<InputEvent> {
        vec![
            InputEvent::MouseDown { x, y, button: MouseButton::Left },
            InputEvent::MouseUp { x, y, button: MouseButton::Left },
        ]
    }

    const BUTTON: Rect = Rect::new(10.0, 10.0, 100.0, 34.0);

    #[test]
    fn buttons_report_clicks_only_inside_themselves() {
        let (_, hit) = drive(&click(50.0, 20.0), |ui| ui.button(7, BUTTON, "Press", ButtonKind::Primary));
        assert!(hit);
        let (_, hit) = drive(&click(200.0, 20.0), |ui| ui.button(7, BUTTON, "Press", ButtonKind::Primary));
        assert!(!hit);
        // Pressing inside and releasing outside is not a click.
        let (_, hit) = drive(
            &[
                InputEvent::MouseDown { x: 50.0, y: 20.0, button: MouseButton::Left },
                InputEvent::MouseUp { x: 300.0, y: 200.0, button: MouseButton::Left },
            ],
            |ui| ui.button(7, BUTTON, "Press", ButtonKind::Primary),
        );
        assert!(!hit);
        // Nor is pressing outside and releasing inside.
        let (_, hit) = drive(
            &[
                InputEvent::MouseDown { x: 300.0, y: 200.0, button: MouseButton::Left },
                InputEvent::MouseUp { x: 50.0, y: 20.0, button: MouseButton::Left },
            ],
            |ui| ui.button(7, BUTTON, "Press", ButtonKind::Primary),
        );
        assert!(!hit);
    }

    #[test]
    fn clicks_survive_across_frames() {
        fn frame(
            input: &FrameInput,
            cv: &mut Canvas,
            press: &mut Option<u64>,
            focus: &mut Option<u64>,
            regions: &[(u64, Rect)],
        ) -> (Vec<(u64, Rect)>, bool) {
            let mut ui = Ui::begin(cv, input, 0.0, regions, press, focus);
            let hit = ui.button(1, BUTTON, "Press", ButtonKind::Primary);
            (ui.end(), hit)
        }
        let mut cv = Canvas::new(400, 300);
        let mut press = None;
        let mut focus = None;
        let idle = FrameInput::default();
        let (regions, hit) = frame(&idle, &mut cv, &mut press, &mut focus, &[]);
        assert!(!hit);
        let mut down = FrameInput::default();
        down.feed(&InputEvent::MouseDown { x: 30.0, y: 20.0, button: MouseButton::Left });
        let (_, hit) = frame(&down, &mut cv, &mut press, &mut focus, &regions);
        assert!(!hit);
        assert_eq!(press, Some(1));
        let mut up = FrameInput::default();
        up.feed(&InputEvent::MouseUp { x: 32.0, y: 21.0, button: MouseButton::Left });
        let (_, hit) = frame(&up, &mut cv, &mut press, &mut focus, &regions);
        assert!(hit);
        assert_eq!(press, None);
    }

    #[test]
    fn toggles_segments_and_steppers_return_their_choice() {
        let toggle = |ui: &mut Ui| ui.toggle(1, 10.0, 10.0, false);
        assert_eq!(drive(&click(20.0, 20.0), toggle).1, Some(true));
        let segment = |ui: &mut Ui| ui.segmented(2, Rect::new(10.0, 50.0, 240.0, 32.0), &["A", "B", "C"], 0);
        assert_eq!(drive(&click(150.0, 66.0), segment).1, Some(1));
        assert_eq!(drive(&click(30.0, 66.0), segment).1, Some(0));
        assert_eq!(drive(&click(230.0, 66.0), segment).1, Some(2));
        assert_eq!(drive(&click(120.0, 20.0), segment).1, None);
        let step = |ui: &mut Ui| ui.stepper(3, Rect::new(10.0, 100.0, 150.0, 30.0), "4");
        assert_eq!(drive(&click(146.0, 115.0), step).1, 1);
        assert_eq!(drive(&click(24.0, 115.0), step).1, -1);
        assert_eq!(drive(&click(75.0, 115.0), step).1, 0);
    }

    #[test]
    fn text_fields_take_focus() {
        let mut cv = Canvas::new(400, 300);
        let mut press = None;
        let mut focus = None;
        let input = FrameInput::default();
        let regions = {
            let mut ui = Ui::begin(&mut cv, &input, 0.0, &[], &mut press, &mut focus);
            ui.text_field(9, Rect::new(10.0, 10.0, 200.0, 34.0), "abc", 3, "type here");
            ui.end()
        };
        let mut input = FrameInput::default();
        input.feed(&InputEvent::MouseDown { x: 60.0, y: 20.0, button: MouseButton::Left });
        input.feed(&InputEvent::MouseUp { x: 60.0, y: 20.0, button: MouseButton::Left });
        let mut ui = Ui::begin(&mut cv, &input, 0.0, &regions, &mut press, &mut focus);
        assert!(ui.text_field(9, Rect::new(10.0, 10.0, 200.0, 34.0), "abc", 3, "type here"));
        assert!(ui.focused(9));
        assert!(!ui.clicked_elsewhere());
        assert_eq!(*ui.focus, Some(9));
    }

    #[test]
    fn scrolling_follows_the_wheel_and_stays_in_range() {
        let mut cv = Canvas::new(400, 300);
        let mut press = None;
        let mut focus = None;
        let input = FrameInput::default();
        let view = Rect::new(0.0, 0.0, 200.0, 100.0);
        let regions = {
            let mut s = 0.0f32;
            let mut ui = Ui::begin(&mut cv, &input, 0.0, &[], &mut press, &mut focus);
            ui.scroll_view(5, view, 400.0, &mut s);
            ui.end()
        };
        let mut scroll = 0.0f32;
        let mut input = FrameInput::default();
        input.feed(&InputEvent::Wheel { x: 50.0, y: 50.0, dx: 0.0, dy: 3.0 });
        let origin;
        {
            let mut ui = Ui::begin(&mut cv, &input, 0.0, &regions, &mut press, &mut focus);
            origin = ui.scroll_view(5, view, 400.0, &mut scroll);
            ui.end_scroll(view, 400.0, scroll);
        }
        assert_eq!(scroll, 126.0);
        assert_eq!(origin, -126.0);
        // Far past the end clamps to the last page.
        let mut input = FrameInput::default();
        input.feed(&InputEvent::Wheel { x: 50.0, y: 50.0, dx: 0.0, dy: 100.0 });
        let mut ui = Ui::begin(&mut cv, &input, 0.0, &regions, &mut press, &mut focus);
        ui.scroll_view(5, view, 400.0, &mut scroll);
        assert_eq!(scroll, 300.0);
        // Content that fits never moves, and a wheel elsewhere does nothing.
        let mut s2 = 50.0;
        ui.scroll_view(6, view, 80.0, &mut s2);
        assert_eq!(s2, 0.0);
        let mut s3 = 0.0;
        ui.scroll_view(7, Rect::new(300.0, 300.0, 50.0, 50.0), 400.0, &mut s3);
        assert_eq!(s3, 0.0);
    }

    #[test]
    fn wrapping_breaks_on_words() {
        let mut cv = Canvas::new(10, 10);
        let input = FrameInput::default();
        let mut press = None;
        let mut focus = None;
        let ui = Ui::begin(&mut cv, &input, 0.0, &[], &mut press, &mut focus);
        let lines = ui.wrap(FontId::Regular, "one two three four five six seven", size::BODY, 100.0);
        assert!(lines.len() >= 3);
        for line in &lines {
            assert!(ui.text_w(FontId::Regular, line, size::BODY) <= 100.0 + 0.5 || line.split(' ').count() == 1);
        }
        assert_eq!(ui.wrap(FontId::Regular, "a\nb", size::BODY, 500.0), vec!["a".to_string(), "b".to_string()]);
        assert_eq!(ui.wrap(FontId::Regular, "", size::BODY, 500.0), vec![String::new()]);
        // Text without spaces is broken wherever it has to be.
        let hash = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
        let lines = ui.wrap_any(FontId::Mono, hash, size::TINY, 120.0);
        assert!(lines.len() >= 3);
        assert_eq!(lines.concat(), hash);
        for line in &lines {
            assert!(ui.text_w(FontId::Mono, line, size::TINY) <= 120.0 + 0.5);
        }
    }

    #[test]
    fn blocks_measure_what_they_draw() {
        let mut cv = Canvas::new(300, 400);
        let input = FrameInput::default();
        let mut press = None;
        let mut focus = None;
        let mut ui = Ui::begin(&mut cv, &input, 0.0, &[], &mut press, &mut focus);
        let blocks = vec![
            Block::Title("injector.exe".into()),
            Block::Mono("C:\\Users\\bob\\Downloads\\injector.exe".into()),
            Block::Badge("MALICIOUS · score 210".into(), theme().danger),
            Block::Label("Findings (3)".into()),
            Block::Text("A long description that will certainly need to wrap over more than one line in a narrow pane.".into()),
            Block::Pair("SHA-256".into(), "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".into()),
            Block::Rule,
            Block::Gap(8.0),
        ];
        let h = ui.blocks_height(&blocks, 200.0);
        assert!(h > 150.0, "{}", h);
        let end = ui.draw_blocks(&blocks, 10.0, 10.0, 200.0);
        assert!((end - 10.0 - h).abs() < 0.01);
        assert!(cv.px.iter().any(|&p| p != theme().bg.0));
    }

    #[test]
    fn a_headless_window_keeps_the_frame() {
        let mut w = Headless::new(300, 200);
        w.present(&Canvas::new(300, 200));
        assert_eq!(w.frames, 1);
        assert!(w.shown.is_some());
        w.close();
        assert_eq!(w.poll(), vec![InputEvent::Close]);
    }
}
