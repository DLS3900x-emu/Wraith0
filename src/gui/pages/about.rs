//! Version, paths and licences.

use super::super::app::App;
use super::super::canvas::Rect;
use super::super::icons;
use super::super::theme::{size, space, theme};
use super::super::ui::{FontId, Ui};
use crate::core::{fs as cfs, text};

pub fn draw(app: &mut App, ui: &mut Ui, area: Rect) {
    let th = theme();
    let left_w = (area.w * 0.4).min(460.0);
    let left = Rect::new(area.x, area.y, left_w, area.h);
    ui.card(left);
    let cx = left.x + left.w * 0.5;
    icons::shield(ui.cv, cx, left.y + 130.0, 120.0, th.accent.fade(0.14), th.accent);
    icons::check(ui.cv, cx, left.y + 132.0, 58.0, th.accent);
    ui.text_center(FontId::Bold, Rect::new(left.x, left.y + 196.0, left.w, 44.0), crate::PRODUCT, 34.0, th.text);
    ui.text_center(FontId::Medium, Rect::new(left.x, left.y + 240.0, left.w, 26.0), crate::TAGLINE, size::LARGE, th.accent);
    ui.text_center(FontId::Regular, Rect::new(left.x, left.y + 270.0, left.w, 24.0), &format!("Version {}", crate::VERSION), size::BODY, th.text_dim);
    let mut y = left.y + 320.0;
    for line in [
        "A dependency-free antivirus that looks for",
        "remote access trojans: in files, in running",
        "programs and in what they do on the network.",
    ] {
        ui.text_center(FontId::Regular, Rect::new(left.x + 24.0, y, left.w - 48.0, 22.0), line, size::BODY, th.text_dim);
        y += 22.0;
    }
    ui.text_center(FontId::Regular, Rect::new(left.x, left.bottom() - 70.0, left.w, 22.0), "MIT License · © 2026 dragon3900x", size::SMALL, th.text_muted);
    ui.text_center(FontId::Regular, Rect::new(left.x, left.bottom() - 48.0, left.w, 22.0), "Typefaces: Barlow and IBM Plex Mono, SIL Open Font License 1.1", size::TINY, th.text_muted);

    let right = Rect::new(left.right() + space::GAP, area.y, area.w - left_w - space::GAP, area.h);
    ui.card(right);
    ui.caps(right.x + 20.0, right.y + 32.0, "Details", th.text_muted);
    let rows = [
        ("Version", crate::VERSION.to_string()),
        ("Signature rules", format!("{} enabled of {}", text::format_count(app.db.enabled_rules as u64), text::format_count(app.db.rules as u64))),
        ("Custom rules", text::format_count(app.db.custom_rules as u64)),
        ("Pattern strings", text::format_count(app.db.strings as u64)),
        ("Known file hashes", text::format_count(app.db.hashes as u64)),
        ("Data folder", cfs::path_str(&app.ctx.data_dir)),
        ("Configuration", cfs::path_str(&app.ctx.config_path)),
        ("Quarantine vault", cfs::path_str(&app.ctx.vault_dir)),
        ("Allow-list", cfs::path_str(&app.ctx.allowlist_path)),
        ("Indicators", cfs::path_str(&app.ctx.intel_path)),
        ("Custom rules file", cfs::path_str(&app.ctx.rules_path)),
        ("Log", cfs::path_str(&app.ctx.log_path)),
        ("Platform", format!("{} {} ({})", app.sys.os, app.sys.kernel, app.sys.arch)),
    ];
    let mut y = right.y + 50.0;
    for (k, v) in &rows {
        if y + 26.0 > right.bottom() - 10.0 {
            break;
        }
        let mono = v.len() > 28 || v.contains('/') || v.contains('\\');
        ui.kv(Rect::new(right.x + 20.0, y, right.w - 40.0, 26.0), k, v, mono);
        y += 26.0;
    }
}
