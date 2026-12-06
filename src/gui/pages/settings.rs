//! Settings: scan behaviour, what protection does when it finds something,
//! and what is never scanned.

use super::super::app::{App, Page, FIELD_EXCLUSION, FIELD_EXTENSION};
use super::super::canvas::Rect;
use super::super::icons;
use super::super::theme::{size, space, theme};
use super::super::ui::{ButtonKind, FontId, Ui};

const SIZES: [u64; 9] = [16, 32, 64, 128, 256, 512, 1024, 2048, 4096];

fn label(ui: &mut Ui, r: Rect, title: &str, hint: &str) {
    let th = theme();
    ui.text_v(FontId::Medium, Rect::new(r.x, r.y, r.w * 0.42, r.h), title, size::BODY, th.text);
    ui.text_v_fit(FontId::Regular, Rect::new(r.x + r.w * 0.42, r.y, (r.w * 0.58 - 170.0).max(0.0), r.h), hint, size::SMALL, th.text_muted);
}

pub fn draw(app: &mut App, ui: &mut Ui, area: Rect) {
    let th = theme();
    let id = Page::Settings.base();
    let foot_h = 60.0;
    let view = Rect::new(area.x, area.y, area.w, (area.h - foot_h).max(0.0));
    let w = area.w - 14.0;

    let scan_h = 52.0 + 4.0 * 46.0 + 8.0;
    let resp_h = 52.0 + 2.0 * 46.0 + 8.0;
    let excl_h = 52.0 + app.config.exclusions.len().max(1) as f32 * 34.0 + 56.0;
    let ext_h = 52.0 + app.config.excluded_extensions.len().max(1) as f32 * 34.0 + 56.0;
    let content_h = scan_h + resp_h + excl_h + ext_h + 3.0 * space::GAP + 6.0;

    let oy = ui.scroll_view(id + 0x3000, view, content_h, &mut app.settings_scroll);
    let mut y = oy;

    // ---- scanning --------------------------------------------------------
    let c = Rect::new(area.x, y, w, scan_h);
    ui.card(c);
    ui.caps(c.x + 18.0, c.y + 30.0, "Scanning", th.text_muted);
    let mut ry = c.y + 46.0;
    let row = Rect::new(c.x + 18.0, ry, c.w - 36.0, 44.0);
    label(ui, row, "Worker threads", "0 uses every core");
    let value = if app.config.scan_threads == 0 { "auto".to_string() } else { app.config.scan_threads.to_string() };
    match ui.stepper(id + 0x100, Rect::new(row.right() - 150.0, row.y + 6.0, 150.0, 32.0), &value) {
        -1 => {
            app.config.scan_threads = app.config.scan_threads.saturating_sub(1);
            app.settings_dirty = true;
        }
        1 => {
            app.config.scan_threads = if app.config.scan_threads == 0 { 1 } else { (app.config.scan_threads + 1).min(64) };
            app.settings_dirty = true;
        }
        _ => {}
    }
    ry += 46.0;
    let row = Rect::new(c.x + 18.0, ry, c.w - 36.0, 44.0);
    label(ui, row, "Maximum file size", "Larger files are skipped");
    let pos = SIZES.iter().position(|&s| s >= app.config.max_file_size_mb).unwrap_or(SIZES.len() - 1);
    match ui.stepper(
        id + 0x110,
        Rect::new(row.right() - 150.0, row.y + 6.0, 150.0, 32.0),
        &format!("{} MB", app.config.max_file_size_mb),
    ) {
        -1 => {
            app.config.max_file_size_mb = SIZES[pos.saturating_sub(1)];
            app.settings_dirty = true;
        }
        1 => {
            app.config.max_file_size_mb = SIZES[(pos + 1).min(SIZES.len() - 1)];
            app.settings_dirty = true;
        }
        _ => {}
    }
    ry += 46.0;
    let row = Rect::new(c.x + 18.0, ry, c.w - 36.0, 44.0);
    label(ui, row, "Look inside archives", "ZIP, tar, gzip and nested archives");
    if let Some(v) = ui.toggle(id + 1, row.right() - 38.0, row.y + 12.0, app.config.scan_archives) {
        app.config.scan_archives = v;
        app.settings_dirty = true;
    }
    ry += 46.0;
    let row = Rect::new(c.x + 18.0, ry, c.w - 36.0, 44.0);
    label(ui, row, "Follow symbolic links", "May scan the same files twice");
    if let Some(v) = ui.toggle(id + 2, row.right() - 38.0, row.y + 12.0, app.config.scan_follow_symlinks) {
        app.config.scan_follow_symlinks = v;
        app.settings_dirty = true;
    }
    y += scan_h + space::GAP;

    // ---- response --------------------------------------------------------
    let c = Rect::new(area.x, y, w, resp_h);
    ui.card(c);
    ui.caps(c.x + 18.0, c.y + 30.0, "When something malicious is found", th.text_muted);
    let mut ry = c.y + 46.0;
    let row = Rect::new(c.x + 18.0, ry, c.w - 36.0, 44.0);
    label(ui, row, "Stop the process", "Aggressive mode only");
    if let Some(v) = ui.toggle(id + 3, row.right() - 38.0, row.y + 12.0, app.config.kill_on_detect) {
        app.config.kill_on_detect = v;
        app.settings_dirty = true;
    }
    ry += 46.0;
    let row = Rect::new(c.x + 18.0, ry, c.w - 36.0, 44.0);
    label(ui, row, "Block its network connections", "Aggressive mode only");
    if let Some(v) = ui.toggle(id + 4, row.right() - 38.0, row.y + 12.0, app.config.block_network_on_detect) {
        app.config.block_network_on_detect = v;
        app.settings_dirty = true;
    }
    y += resp_h + space::GAP;

    // ---- exclusions ------------------------------------------------------
    let c = Rect::new(area.x, y, w, excl_h);
    ui.card(c);
    ui.caps(c.x + 18.0, c.y + 30.0, "Excluded paths", th.text_muted);
    ui.text_right(FontId::Regular, c.right() - 18.0, c.y + 30.0, "Never scanned. A trailing * matches a prefix.", size::TINY, th.text_muted);
    let mut ry = c.y + 46.0;
    if app.config.exclusions.is_empty() {
        ui.text_v(FontId::Regular, Rect::new(c.x + 18.0, ry, c.w - 36.0, 32.0), "No exclusions.", size::BODY, th.text_muted);
        ry += 34.0;
    }
    let mut removed = None;
    for (i, e) in app.config.exclusions.iter().enumerate() {
        let r = Rect::new(c.x + 18.0, ry, c.w - 36.0, 32.0);
        ui.cv.fill_rrect(r, 6.0, th.sidebar);
        ui.text_v_fit(FontId::Mono, Rect::new(r.x + 12.0, r.y, r.w - 52.0, r.h), e, size::SMALL, th.text);
        if ui.icon_button(id + 0x1000 + i as u64, Rect::new(r.right() - 34.0, r.y + 4.0, 24.0, 24.0), icons::cross, ButtonKind::Danger) {
            removed = Some(i);
        }
        ry += 34.0;
    }
    if let Some(i) = removed {
        app.remove_exclusion(i);
    }
    let f = Rect::new(c.x + 18.0, ry + 6.0, c.w - 36.0 - 92.0, 34.0);
    let (value, cursor) = (app.new_exclusion.text.clone(), app.new_exclusion.cursor);
    ui.text_field(FIELD_EXCLUSION, f, &value, cursor, "C:\\Users\\you\\Projects");
    if ui.button(id + 20, Rect::new(f.right() + 8.0, f.y, 84.0, 34.0), "Add", ButtonKind::Secondary) {
        app.add_exclusion();
    }
    y += excl_h + space::GAP;

    // ---- extensions ------------------------------------------------------
    let c = Rect::new(area.x, y, w, ext_h);
    ui.card(c);
    ui.caps(c.x + 18.0, c.y + 30.0, "Excluded extensions", th.text_muted);
    let mut ry = c.y + 46.0;
    if app.config.excluded_extensions.is_empty() {
        ui.text_v(FontId::Regular, Rect::new(c.x + 18.0, ry, c.w - 36.0, 32.0), "No extensions are excluded.", size::BODY, th.text_muted);
        ry += 34.0;
    }
    let mut removed = None;
    for (i, e) in app.config.excluded_extensions.iter().enumerate() {
        let r = Rect::new(c.x + 18.0, ry, c.w - 36.0, 32.0);
        ui.cv.fill_rrect(r, 6.0, th.sidebar);
        ui.text_v(FontId::Mono, Rect::new(r.x + 12.0, r.y, r.w - 52.0, r.h), &format!(".{}", e), size::SMALL, th.text);
        if ui.icon_button(id + 0x2000 + i as u64, Rect::new(r.right() - 34.0, r.y + 4.0, 24.0, 24.0), icons::cross, ButtonKind::Danger) {
            removed = Some(i);
        }
        ry += 34.0;
    }
    if let Some(i) = removed {
        app.remove_extension(i);
    }
    let f = Rect::new(c.x + 18.0, ry + 6.0, c.w - 36.0 - 92.0, 34.0);
    let (value, cursor) = (app.new_extension.text.clone(), app.new_extension.cursor);
    ui.text_field(FIELD_EXTENSION, f, &value, cursor, "log");
    if ui.button(id + 21, Rect::new(f.right() + 8.0, f.y, 84.0, 34.0), "Add", ButtonKind::Secondary) {
        app.add_extension();
    }
    ui.end_scroll(view, content_h, app.settings_scroll);

    // ---- save ------------------------------------------------------------
    let fy = area.bottom() - foot_h + 12.0;
    let dirty = app.settings_dirty;
    if ui.button_enabled(id + 30, Rect::new(area.x, fy, 140.0, 36.0), "Save changes", ButtonKind::Primary, dirty) {
        app.save_settings(true);
        if app.protection_on() {
            app.restart_protection();
        }
    }
    if ui.button_enabled(id + 31, Rect::new(area.x + 148.0, fy, 96.0, 36.0), "Revert", ButtonKind::Ghost, dirty) {
        app.revert_settings();
    }
    let note = if dirty { "Unsaved changes" } else { "All changes are saved" };
    ui.text_v(FontId::Regular, Rect::new(area.x + 260.0, fy, 300.0, 36.0), note, size::SMALL, if dirty { th.warning } else { th.text_muted });
}
