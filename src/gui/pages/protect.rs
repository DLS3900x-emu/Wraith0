//! Real-time protection: the switch, the response mode, the sensors and
//! the event feed.

use super::super::app::{App, Page};
use super::super::canvas::Rect;
use super::super::icons;
use super::super::theme::{size, space, theme};
use super::super::ui::{severity_color, ButtonKind, FontId, Ui};
use crate::core::config::ProtectionMode;
use crate::core::{text, time};

pub fn draw(app: &mut App, ui: &mut Ui, area: Rect) {
    let th = theme();
    let id = Page::Protection.base();
    let on = app.protection_on();
    let stopping = app.stopping.is_some();

    // ---- the switch and the mode -----------------------------------------
    let card = Rect::new(area.x, area.y, area.w, 150.0);
    ui.card(card);
    let tint = if on { th.accent } else { th.text_muted };
    icons::radar(ui.cv, card.x + 58.0, card.y + 52.0, 46.0, tint);
    ui.text(FontId::SemiBold, card.x + 104.0, card.y + 46.0, "Real-time protection", 18.0, th.text);
    let state = if on {
        "On. New and changed files, running processes, network connections and start-up entries are checked as they happen."
    } else if stopping {
        "Stopping… the sensors are finishing their current pass."
    } else {
        "Off. Nothing is being watched."
    };
    ui.text_fit(FontId::Regular, card.x + 104.0, card.y + 70.0, state, size::SMALL, card.w - 104.0 - 90.0, th.text_dim);
    let label = if on { "On" } else { "Off" };
    ui.text_right(FontId::SemiBold, card.right() - 70.0, card.y + 56.0, label, size::BODY, if on { th.accent } else { th.text_muted });
    if let Some(v) = ui.toggle(id + 1, card.right() - 20.0 - 38.0, card.y + 42.0, on) {
        app.set_protection(v);
    }

    let modes = ["Monitor", "Quarantine", "Aggressive"];
    let sel = match app.config.protection_mode {
        ProtectionMode::Monitor => 0,
        ProtectionMode::Quarantine => 1,
        ProtectionMode::Aggressive => 2,
    };
    if let Some(i) = ui.segmented(id + 0x100, Rect::new(card.x + 104.0, card.y + 96.0, 330.0, 34.0), &modes, sel) {
        app.set_mode([ProtectionMode::Monitor, ProtectionMode::Quarantine, ProtectionMode::Aggressive][i]);
    }
    ui.text_v_fit(
        FontId::Regular,
        Rect::new(card.x + 448.0, card.y + 96.0, (card.w - 448.0 - 20.0).max(0.0), 34.0),
        app.config.protection_mode.description(),
        size::SMALL,
        th.text_dim,
    );

    // ---- sensors ---------------------------------------------------------
    let sc = Rect::new(area.x, card.bottom() + space::GAP, area.w, 88.0);
    ui.card(sc);
    ui.caps(sc.x + 18.0, sc.y + 28.0, "Sensors", th.text_muted);
    let sensors = [
        ("Filesystem", "New and changed files", app.config.sensor_fs),
        ("Processes", "Programs as they start", app.config.sensor_process),
        ("Network", "Outbound connections", app.config.sensor_network),
        ("Persistence", "Start-up entries", app.config.sensor_persistence),
    ];
    let sw = (sc.w - 36.0) / 4.0;
    let mut changed = None;
    for (i, (name, hint, enabled)) in sensors.iter().enumerate() {
        let x = sc.x + 18.0 + sw * i as f32;
        if let Some(v) = ui.toggle(id + 10 + i as u64, x, sc.y + 48.0, *enabled) {
            changed = Some((i, v));
        }
        ui.text(FontId::Medium, x + 48.0, sc.y + 58.0, name, size::BODY, th.text);
        ui.text_fit(FontId::Regular, x + 48.0, sc.y + 74.0, hint, size::TINY, sw - 60.0, th.text_muted);
    }
    if let Some((i, v)) = changed {
        match i {
            0 => app.config.sensor_fs = v,
            1 => app.config.sensor_process = v,
            2 => app.config.sensor_network = v,
            _ => app.config.sensor_persistence = v,
        }
        app.save_settings(false);
        if app.protection_on() {
            app.restart_protection();
            app.toast("Protection restarted with the new sensor settings.", ToastKind::Info);
        }
    }

    // ---- events ----------------------------------------------------------
    let ev = Rect::new(area.x, sc.bottom() + space::GAP, area.w, (area.bottom() - sc.bottom() - space::GAP).max(0.0));
    ui.card(ev);
    ui.caps(ev.x + 18.0, ev.y + 28.0, "Events", th.text_muted);
    let count = text::format_count(app.events.len() as u64);
    ui.text(FontId::Regular, ev.x + 84.0, ev.y + 28.0, &count, size::SMALL, th.text_dim);
    let clear = Rect::new(ev.right() - 18.0 - 76.0, ev.y + 12.0, 76.0, 26.0);
    if ui.button(id + 2, clear, "Clear", ButtonKind::Ghost) {
        app.events.clear();
    }

    let list = Rect::new(ev.x + 10.0, ev.y + 46.0, ev.w - 20.0, (ev.h - 56.0).max(0.0));
    if app.events.is_empty() {
        ui.empty(list, icons::radar, "No events yet", "What the sensors see appears here, newest first.");
        return;
    }
    let c_time = 74.0;
    let c_kind = 92.0;
    let c_action = 104.0;
    let c_title = (list.w * 0.3).clamp(160.0, 360.0);
    let x_time = list.x + 10.0;
    let x_kind = x_time + c_time;
    let x_title = x_kind + c_kind;
    let x_path = x_title + c_title;
    let x_action = list.right() - c_action;
    ui.caps(x_time, ev.y + 62.0, "Time", th.text_muted);
    ui.caps(x_kind, ev.y + 62.0, "Sensor", th.text_muted);
    ui.caps(x_title, ev.y + 62.0, "Event", th.text_muted);
    ui.caps(x_path, ev.y + 62.0, "Detail", th.text_muted);
    ui.caps(x_action, ev.y + 62.0, "Action", th.text_muted);

    let body = Rect::new(list.x, ev.y + 70.0, list.w, (ev.h - 80.0).max(0.0));
    let rows: Vec<&crate::realtime::Event> = app.events.iter().rev().take(400).collect();
    let content_h = rows.len() as f32 * 32.0;
    let oy = ui.scroll_view(id + 0x3000, body, content_h, &mut app.events_scroll);
    for (i, e) in rows.iter().enumerate() {
        let row = Rect::new(list.x, oy + i as f32 * 32.0, list.w - 10.0, 30.0);
        if i % 2 == 1 {
            ui.cv.fill_rrect(row, 4.0, th.surface_alt.fade(0.35));
        }
        ui.text(FontId::Mono, x_time, row.y + 20.0, &time::format_time(e.time), size::TINY, th.text_muted);
        ui.dot(x_kind + 5.0, row.y + 15.0, 4.0, severity_color(e.severity));
        ui.text(FontId::Medium, x_kind + 16.0, row.y + 20.0, e.kind.as_str(), size::SMALL, th.text_dim);
        ui.text_fit(FontId::Medium, x_title, row.y + 20.0, &e.title, size::SMALL, c_title - 10.0, th.text);
        let detail = if e.path.is_empty() { e.detail.clone() } else { e.path.clone() };
        ui.text_fit(FontId::Mono, x_path, row.y + 20.0, &detail, size::TINY, (x_action - x_path - 10.0).max(20.0), th.text_muted);
        if !e.action.is_empty() {
            let c = if e.action == "quarantined" || e.action == "terminated" || e.action == "blocked" { th.warning } else { th.text_dim };
            ui.text(FontId::SemiBold, x_action, row.y + 20.0, &e.action, size::TINY, c);
        }
    }
    ui.end_scroll(body, content_h, app.events_scroll);
}

use super::super::app::ToastKind;
