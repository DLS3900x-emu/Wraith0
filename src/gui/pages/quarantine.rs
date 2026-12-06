//! The quarantine vault: what was isolated, and what to do with it.

use super::super::app::{App, Page};
use super::super::canvas::Rect;
use super::super::icons;
use super::super::theme::{size, space, theme};
use super::super::ui::{severity_color, severity_of, ButtonKind, FontId, Ui};
use crate::core::{text, time};

pub fn draw(app: &mut App, ui: &mut Ui, area: Rect) {
    let th = theme();
    let id = Page::Quarantine.base();

    let bar = Rect::new(area.x, area.y, area.w, 64.0);
    ui.card(bar);
    let has_selection = app.vault_selected.is_some();
    let mut x = bar.x + 16.0;
    let mut button = |ui: &mut Ui, n: u64, label: &str, kind: ButtonKind, enabled: bool| -> bool {
        let w = ui.text_w(FontId::SemiBold, label, size::BODY) + 30.0;
        let r = Rect::new(x, bar.y + 15.0, w, 34.0);
        x += w + 8.0;
        ui.button_enabled(id + n, r, label, kind, enabled)
    };
    if button(ui, 1, "Restore", ButtonKind::Secondary, has_selection) {
        app.restore_selected();
    }
    if button(ui, 2, "Delete", ButtonKind::Danger, has_selection) {
        app.delete_selected();
    }
    if button(ui, 3, "Verify", ButtonKind::Secondary, !app.vault.is_empty()) {
        app.verify_vault();
    }
    if button(ui, 4, "Refresh", ButtonKind::Ghost, true) {
        app.refresh_vault();
    }
    let summary = format!(
        "{} · {}",
        text::plural(app.vault.len() as u64, "object"),
        text::format_bytes(app.vault_total)
    );
    ui.text_right(FontId::Regular, bar.right() - 18.0, bar.y + 37.0, &summary, size::SMALL, th.text_dim);

    let mut top = bar.bottom() + space::GAP;
    if app.vault_tampered {
        let warn = Rect::new(area.x, top, area.w, 44.0);
        ui.cv.fill_rrect(warn, 8.0, th.danger.fade(0.12));
        ui.cv.stroke_rrect(warn, 8.0, 1.0, th.danger.fade(0.5));
        icons::alert(ui.cv, warn.x + 24.0, warn.y + 22.0, 20.0, th.danger);
        ui.text_v(FontId::Medium, Rect::new(warn.x + 46.0, warn.y, warn.w - 60.0, warn.h), "The vault index failed its integrity check. Its contents may have been altered.", size::SMALL, th.text);
        top = warn.bottom() + space::GAP;
    }

    let card = Rect::new(area.x, top, area.w, (area.bottom() - top).max(0.0));
    ui.card(card);
    if app.vault.is_empty() {
        ui.empty(card, icons::lock, "The vault is empty", "Files isolated by real-time protection or by a scan are kept here, encrypted.");
        return;
    }

    let table = Rect::new(card.x + 10.0, card.y + 10.0, card.w - 20.0, card.h - 20.0);
    let c_id = 150.0;
    let c_det = (table.w * 0.24).clamp(160.0, 300.0);
    let c_when = 110.0;
    let c_size = 84.0;
    let x_id = table.x + 12.0;
    let x_det = x_id + c_id;
    let x_path = x_det + c_det;
    let x_when = table.right() - c_size - c_when;
    let x_size = table.right() - 16.0;
    ui.caps(x_id, table.y + 18.0, "Id", th.text_muted);
    ui.caps(x_det, table.y + 18.0, "Detection", th.text_muted);
    ui.caps(x_path, table.y + 18.0, "Original path", th.text_muted);
    ui.caps(x_when, table.y + 18.0, "Quarantined", th.text_muted);
    ui.text_right(FontId::SemiBold, x_size, table.y + 18.0, "SIZE", size::TINY, th.text_muted);

    let body = Rect::new(table.x, table.y + 28.0, table.w, (table.h - 28.0).max(0.0));
    let content_h = app.vault.len() as f32 * 40.0;
    let oy = ui.scroll_view(id + 0x3000, body, content_h, &mut app.vault_scroll);
    let selected = app.vault_selected;
    let mut clicked = None;
    for (i, e) in app.vault.iter().enumerate() {
        let row = Rect::new(table.x, oy + i as f32 * 40.0, table.w - 10.0, 38.0);
        if ui.row(id + 0x1000 + i as u64, row, selected == Some(i)) {
            clicked = Some(i);
        }
        ui.text(FontId::Mono, x_id, row.y + 24.0, &e.id, size::SMALL, th.text_dim);
        let sev = severity_of(&e.severity);
        ui.dot(x_det + 5.0, row.y + 19.0, 4.0, severity_color(sev));
        ui.text_fit(FontId::Mono, x_det + 16.0, row.y + 24.0, e.detection.as_deref().unwrap_or("—"), size::TINY, c_det - 26.0, severity_color(sev));
        ui.text_fit(FontId::Mono, x_path, row.y + 24.0, &e.path, size::TINY, (x_when - x_path - 12.0).max(20.0), th.text);
        ui.text(FontId::Regular, x_when, row.y + 24.0, &time::format_relative(e.quarantined), size::SMALL, th.text_dim);
        ui.text_right(FontId::Medium, x_size, row.y + 24.0, &text::format_bytes(e.size), size::SMALL, th.text);
    }
    ui.end_scroll(body, content_h, app.vault_scroll);
    if let Some(i) = clicked {
        app.vault_selected = Some(i);
    }

    if let Some(e) = selected.and_then(|i| app.vault.get(i)) {
        let note = format!("SHA-256 {}", e.sha256);
        ui.text_right(FontId::Mono, card.right() - 18.0, card.bottom() - 12.0, &note, size::TINY, th.text_muted);
    }
}
