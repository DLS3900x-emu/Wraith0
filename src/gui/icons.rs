//! Small vector icons, drawn from lines and outlines so they stay crisp at
//! any scale and need no image files.

use super::canvas::{Canvas, Color, Rect};
use super::font::Path;

fn polyline(cv: &mut Canvas, pts: &[(f32, f32)], thickness: f32, c: Color) {
    for w in pts.windows(2) {
        cv.line(w[0].0, w[0].1, w[1].0, w[1].1, thickness, c);
    }
}

fn polygon(cv: &mut Canvas, pts: &[(f32, f32)], c: Color) {
    let mut p = Path::new();
    for (i, &(x, y)) in pts.iter().enumerate() {
        if i == 0 {
            p.move_to(x, y);
        } else {
            p.line_to(x, y);
        }
    }
    p.close();
    cv.fill_path(&p, c);
}

/// A shield, the product's mark. `fill` paints the body; pass a transparent
/// colour for an outline only.
pub fn shield(cv: &mut Canvas, cx: f32, cy: f32, s: f32, fill: Color, stroke: Color) {
    let pts: [(f32, f32); 9] = [
        (0.0, -0.5),
        (0.44, -0.34),
        (0.44, 0.02),
        (0.34, 0.26),
        (0.17, 0.42),
        (0.0, 0.5),
        (-0.17, 0.42),
        (-0.34, 0.26),
        (-0.44, 0.02),
    ];
    let pts: Vec<(f32, f32)> = pts.iter().map(|&(x, y)| (cx + x * s, cy + y * s)).collect();
    if fill.alpha() > 0 {
        polygon(cv, &pts, fill);
    }
    if stroke.alpha() > 0 {
        let mut closed = pts.clone();
        closed.push(pts[0]);
        polyline(cv, &closed, (s * 0.07).max(1.0), stroke);
    }
}

pub fn search(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    let t = (s * 0.09).max(1.2);
    let r = s * 0.27;
    cv.stroke_circle(cx - s * 0.08, cy - s * 0.08, r, t, c);
    cv.line(cx + s * 0.13, cy + s * 0.13, cx + s * 0.38, cy + s * 0.38, t * 1.2, c);
}

pub fn radar(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    let t = (s * 0.08).max(1.2);
    cv.stroke_circle(cx, cy, s * 0.4, t, c);
    cv.fill_circle(cx, cy, s * 0.1, c);
    cv.arc(cx, cy, s * 0.24, t, -std::f32::consts::FRAC_PI_2, 0.0, c);
}

pub fn lock(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    let t = (s * 0.09).max(1.2);
    let body = Rect::new(cx - s * 0.3, cy - s * 0.05, s * 0.6, s * 0.45);
    cv.stroke_rrect(body, s * 0.08, t, c);
    cv.arc(cx, cy - s * 0.05, s * 0.18, t, std::f32::consts::PI, std::f32::consts::TAU, c);
    cv.line(cx - s * 0.18, cy - s * 0.05, cx - s * 0.18, cy - s * 0.02, t, c);
    cv.line(cx + s * 0.18, cy - s * 0.05, cx + s * 0.18, cy - s * 0.02, t, c);
}

pub fn gear(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    let t = (s * 0.09).max(1.2);
    cv.stroke_circle(cx, cy, s * 0.2, t, c);
    for i in 0..8 {
        let a = i as f32 * std::f32::consts::TAU / 8.0;
        let (dx, dy) = (a.cos(), a.sin());
        cv.line(cx + dx * s * 0.3, cy + dy * s * 0.3, cx + dx * s * 0.42, cy + dy * s * 0.42, t * 1.3, c);
    }
}

pub fn info(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    let t = (s * 0.08).max(1.2);
    cv.stroke_circle(cx, cy, s * 0.4, t, c);
    cv.fill_circle(cx, cy - s * 0.17, t * 0.75, c);
    cv.line(cx, cy - s * 0.02, cx, cy + s * 0.2, t * 1.1, c);
}

pub fn grid(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    let q = s * 0.19;
    for (dx, dy) in [(-1.0, -1.0), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
        cv.fill_rrect(Rect::new(cx + dx * q - q, cy + dy * q - q, q * 2.0, q * 2.0), q * 0.45, c);
    }
}

pub fn check(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    polyline(cv, &[(cx - s * 0.3, cy + s * 0.02), (cx - s * 0.08, cy + s * 0.24), (cx + s * 0.34, cy - s * 0.22)], (s * 0.12).max(1.3), c);
}

pub fn cross(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    let t = (s * 0.12).max(1.3);
    cv.line(cx - s * 0.26, cy - s * 0.26, cx + s * 0.26, cy + s * 0.26, t, c);
    cv.line(cx + s * 0.26, cy - s * 0.26, cx - s * 0.26, cy + s * 0.26, t, c);
}

pub fn chevron_right(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    polyline(cv, &[(cx - s * 0.12, cy - s * 0.24), (cx + s * 0.14, cy), (cx - s * 0.12, cy + s * 0.24)], (s * 0.11).max(1.2), c);
}

pub fn chevron_down(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    polyline(cv, &[(cx - s * 0.24, cy - s * 0.12), (cx, cy + s * 0.14), (cx + s * 0.24, cy - s * 0.12)], (s * 0.11).max(1.2), c);
}

pub fn alert(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    let t = (s * 0.09).max(1.2);
    polyline(cv, &[(cx, cy - s * 0.38), (cx + s * 0.4, cy + s * 0.34), (cx - s * 0.4, cy + s * 0.34), (cx, cy - s * 0.38)], t, c);
    cv.line(cx, cy - s * 0.1, cx, cy + s * 0.12, t, c);
    cv.fill_circle(cx, cy + s * 0.23, t * 0.6, c);
}

pub fn folder(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    cv.fill_rrect(Rect::new(cx - s * 0.4, cy - s * 0.32, s * 0.36, s * 0.2), s * 0.05, c);
    cv.stroke_rrect(Rect::new(cx - s * 0.4, cy - s * 0.2, s * 0.8, s * 0.52), s * 0.07, (s * 0.09).max(1.2), c);
}

pub fn file(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    let t = (s * 0.09).max(1.2);
    polyline(
        cv,
        &[
            (cx - s * 0.26, cy - s * 0.38),
            (cx + s * 0.08, cy - s * 0.38),
            (cx + s * 0.26, cy - s * 0.2),
            (cx + s * 0.26, cy + s * 0.38),
            (cx - s * 0.26, cy + s * 0.38),
            (cx - s * 0.26, cy - s * 0.38),
        ],
        t,
        c,
    );
    polyline(cv, &[(cx + s * 0.08, cy - s * 0.38), (cx + s * 0.08, cy - s * 0.2), (cx + s * 0.26, cy - s * 0.2)], t, c);
}

pub fn play(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    polygon(cv, &[(cx - s * 0.24, cy - s * 0.32), (cx + s * 0.34, cy), (cx - s * 0.24, cy + s * 0.32)], c);
}

pub fn stop(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    cv.fill_rrect(Rect::new(cx - s * 0.28, cy - s * 0.28, s * 0.56, s * 0.56), s * 0.08, c);
}

pub fn refresh(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    let t = (s * 0.1).max(1.2);
    let a = std::f32::consts::FRAC_PI_2 * 0.3;
    cv.arc(cx, cy, s * 0.3, t, a, a + std::f32::consts::PI * 1.5, c);
    let tip = a + std::f32::consts::PI * 1.5;
    let (tx, ty) = (cx + tip.cos() * s * 0.3, cy + tip.sin() * s * 0.3);
    polyline(cv, &[(tx - s * 0.2, ty - s * 0.02), (tx, ty), (tx + s * 0.02, ty - s * 0.2)], t, c);
}

pub fn trash(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    let t = (s * 0.09).max(1.2);
    cv.line(cx - s * 0.34, cy - s * 0.22, cx + s * 0.34, cy - s * 0.22, t, c);
    cv.line(cx - s * 0.12, cy - s * 0.34, cx + s * 0.12, cy - s * 0.34, t, c);
    polyline(cv, &[(cx - s * 0.24, cy - s * 0.2), (cx - s * 0.2, cy + s * 0.36), (cx + s * 0.2, cy + s * 0.36), (cx + s * 0.24, cy - s * 0.2)], t, c);
}

pub fn plus(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    let t = (s * 0.12).max(1.3);
    cv.line(cx - s * 0.28, cy, cx + s * 0.28, cy, t, c);
    cv.line(cx, cy - s * 0.28, cx, cy + s * 0.28, t, c);
}

pub fn minus(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    cv.line(cx - s * 0.28, cy, cx + s * 0.28, cy, (s * 0.12).max(1.3), c);
}

pub fn download(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    let t = (s * 0.1).max(1.2);
    cv.line(cx, cy - s * 0.34, cx, cy + s * 0.14, t, c);
    polyline(cv, &[(cx - s * 0.18, cy - s * 0.04), (cx, cy + s * 0.16), (cx + s * 0.18, cy - s * 0.04)], t, c);
    polyline(cv, &[(cx - s * 0.32, cy + s * 0.2), (cx - s * 0.32, cy + s * 0.36), (cx + s * 0.32, cy + s * 0.36), (cx + s * 0.32, cy + s * 0.2)], t, c);
}

pub fn restore(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    let t = (s * 0.1).max(1.2);
    let a = -std::f32::consts::FRAC_PI_2 * 0.4;
    cv.arc(cx, cy, s * 0.3, t, a, a + std::f32::consts::PI * 1.5, c);
    let tip = a;
    let (tx, ty) = (cx + tip.cos() * s * 0.3, cy + tip.sin() * s * 0.3);
    polyline(cv, &[(tx - s * 0.02, ty + s * 0.2), (tx, ty), (tx + s * 0.2, ty + s * 0.02)], t, c);
}

pub fn shield_check(cv: &mut Canvas, cx: f32, cy: f32, s: f32, c: Color) {
    shield(cv, cx, cy, s, c.fade(0.14), c);
    check(cv, cx, cy + s * 0.04, s * 0.9, c);
}
