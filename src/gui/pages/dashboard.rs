//! The first page: protection status, counters, recent detections and
//! facts about the machine.

use super::super::app::{App, Page, ScanKind};
use super::super::canvas::Rect;
use super::super::icons;
use super::super::theme::{size, space, theme};
use super::super::ui::{severity_color, ButtonKind, FontId, Ui};
use crate::core::{text, time};

pub fn draw(app: &mut App, ui: &mut Ui, area: Rect) {
    let th = theme();
    let id = Page::Dashboard.base();

    // ---- protection ------------------------------------------------------
    let hero = Rect::new(area.x, area.y, area.w, 128.0);
    ui.card(hero);
    let on = app.protection_on();
    let stopping = app.stopping.is_some();
    let tint = if on { th.success } else { th.text_muted };
    icons::shield(ui.cv, hero.x + 64.0, hero.y + 64.0, 70.0, tint.fade(0.14), tint);
    if on {
        icons::check(ui.cv, hero.x + 64.0, hero.y + 66.0, 36.0, tint);
    }
    let title = if on {
        "Real-time protection is on"
    } else if stopping {
        "Stopping protection…"
    } else {
        "Real-time protection is off"
    };
    ui.text(FontId::SemiBold, hero.x + 130.0, hero.y + 56.0, title, 21.0, th.text);
    let sub = if on {
        format!(
            "{} mode · watching {} · {} files scanned",
            app.config.protection_mode.as_str(),
            text::plural(app.config.watch_paths.len() as u64, "folder"),
            text::format_count(app.stats.files_scanned)
        )
    } else {
        "Nothing is being watched. Turn protection on to monitor files, processes and connections.".to_string()
    };
    for (i, line) in ui.wrap(FontId::Regular, &sub, size::BODY, (hero.w - 130.0 - 330.0).max(60.0)).iter().enumerate() {
        ui.text(FontId::Regular, hero.x + 130.0, hero.y + 82.0 + i as f32 * 18.0, line, size::BODY, th.text_dim);
    }

    let (bw, bh) = (132.0, 38.0);
    let b_on = Rect::new(hero.right() - 20.0 - bw, hero.y + 45.0, bw, bh);
    if ui.button(
        id + 1,
        b_on,
        if on { "Turn off" } else { "Turn on" },
        if on { ButtonKind::Secondary } else { ButtonKind::Primary },
    ) {
        app.set_protection(!on);
    }
    let b_scan = Rect::new(b_on.x - 12.0 - bw, b_on.y, bw, bh);
    if ui.button(id + 2, b_scan, "Quick scan", ButtonKind::Secondary) {
        app.start_scan(ScanKind::Quick);
    }

    // ---- counters --------------------------------------------------------
    let ty = hero.bottom() + space::GAP;
    let tile_w = (area.w - 3.0 * space::GAP) / 4.0;
    let (files, detections, quarantined, blocked, subs) = if on {
        (
            app.stats.files_scanned,
            app.stats.detections,
            app.stats.quarantined,
            app.stats.blocked + app.stats.terminated,
            [
                format!("{} examined", text::format_bytes(app.stats.bytes_scanned)),
                format!("{} malicious", text::format_count(app.stats.detections)),
                format!("{} in the vault", text::format_count(app.vault.len() as u64)),
                format!("{} connections · {} processes", text::format_count(app.stats.blocked), text::format_count(app.stats.terminated)),
            ],
        )
    } else if app.scan.last_total > 0 {
        (
            app.scan.last_total as u64,
            app.scan.last_threats as u64,
            app.vault.len() as u64,
            0,
            [
                format!("{} in the last scan", text::format_bytes(app.scan.last_bytes)),
                "in the last scan".to_string(),
                "in the vault".to_string(),
                "protection is off".to_string(),
            ],
        )
    } else {
        (
            0,
            0,
            app.vault.len() as u64,
            0,
            ["no scan yet".to_string(), "no scan yet".to_string(), "in the vault".to_string(), "protection is off".to_string()],
        )
    };
    let tiles = [
        ("Files scanned", files, th.text),
        ("Detections", detections, if detections > 0 { th.danger } else { th.text }),
        ("Quarantined", quarantined, if quarantined > 0 { th.warning } else { th.text }),
        ("Blocked", blocked, if blocked > 0 { th.info } else { th.text }),
    ];
    for (i, (label, value, color)) in tiles.iter().enumerate() {
        let r = Rect::new(area.x + (tile_w + space::GAP) * i as f32, ty, tile_w, 96.0);
        ui.card(r);
        ui.caps(r.x + 18.0, r.y + 30.0, label, th.text_muted);
        ui.text(FontId::Bold, r.x + 18.0, r.y + 64.0, &text::format_count(*value), size::STAT, *color);
        ui.text_fit(FontId::Regular, r.x + 18.0, r.y + 83.0, &subs[i], size::TINY, r.w - 36.0, th.text_muted);
    }

    // ---- detections and system -------------------------------------------
    let by = ty + 96.0 + space::GAP;
    let bh = (area.bottom() - by).max(0.0);
    let left_w = (area.w - space::GAP) * 0.6;
    let left = Rect::new(area.x, by, left_w, bh);
    let right = Rect::new(left.right() + space::GAP, by, area.w - left_w - space::GAP, bh);
    ui.card(left);
    ui.caps(left.x + 18.0, left.y + 28.0, "Recent detections", th.text_muted);
    let view = Rect::new(left.right() - 96.0, left.y + 12.0, 80.0, 26.0);
    if ui.button(id + 3, view, "View all", ButtonKind::Ghost) {
        app.set_page(Page::Protection);
    }
    let list = Rect::new(left.x + 10.0, left.y + 46.0, left.w - 20.0, left.h - 56.0);
    let recent: Vec<_> = app.recent_detections(6).into_iter().cloned().collect();
    if recent.is_empty() {
        ui.empty(list, icons::shield_check, "No detections", "Nothing malicious or suspicious has been seen on this machine.");
    } else {
        ui.cv.set_clip(Some(list));
        let mut y = list.y;
        for e in &recent {
            let row = Rect::new(list.x, y, list.w - 8.0, 50.0);
            ui.dot(row.x + 12.0, row.y + 18.0, 4.5, severity_color(e.severity));
            ui.text_fit(FontId::Medium, row.x + 28.0, row.y + 22.0, &e.title, size::BODY, row.w - 150.0, th.text);
            let detail = if e.path.is_empty() { e.detection.clone().unwrap_or_else(|| e.detail.clone()) } else { e.path.clone() };
            ui.text_fit(FontId::Mono, row.x + 28.0, row.y + 40.0, &detail, size::TINY, row.w - 150.0, th.text_muted);
            let when = time::format_relative(e.time);
            ui.text_right(FontId::Regular, row.right() - 8.0, row.y + 22.0, &when, size::TINY, th.text_muted);
            if !e.action.is_empty() {
                let aw = ui.text_w(FontId::SemiBold, &e.action, size::TINY) + 14.0;
                ui.badge(Rect::new(row.right() - 8.0 - aw, row.y + 28.0, aw, 18.0), &e.action, th.text_dim);
            }
            y += 50.0;
        }
        ui.cv.set_clip(None);
    }

    ui.card(right);
    ui.caps(right.x + 18.0, right.y + 28.0, "This machine", th.text_muted);
    let s = &app.sys;
    let mem_used = s.memory_total.saturating_sub(s.memory_available);
    let rows = [
        ("Operating system", format!("{} {}", s.os, s.arch), false),
        ("Kernel", s.kernel.clone(), false),
        ("Processor", text::plural(s.cpu_count as u64, "core"), false),
        ("Memory", format!("{} of {}", text::format_bytes(mem_used), text::format_bytes(s.memory_total)), false),
        ("Uptime", time::format_uptime(s.uptime_secs), false),
        ("Signed in as", format!("{}{}", s.username, if s.elevated { " (administrator)" } else { "" }), false),
        ("Host", s.hostname.clone(), false),
        ("Engine", format!("{} {}", crate::PRODUCT, crate::VERSION), false),
        ("Signatures", format!("{} rules · {} hashes", text::format_count(app.db.enabled_rules as u64), text::format_count(app.db.hashes as u64)), false),
        ("Protection mode", app.config.protection_mode.as_str().to_string(), false),
    ];
    let mut y = right.y + 44.0;
    for (k, v, mono) in &rows {
        if y + 24.0 > right.bottom() - 8.0 {
            break;
        }
        ui.kv(Rect::new(right.x + 18.0, y, right.w - 36.0, 24.0), k, v, *mono);
        y += 24.0;
    }
}
