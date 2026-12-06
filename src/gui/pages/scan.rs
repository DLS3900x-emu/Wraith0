//! On-demand scanning: choose what to scan, watch it run, and work through
//! what it found.

use super::super::app::{App, Page, ScanKind, FIELD_CUSTOM};
use super::super::canvas::Rect;
use super::super::icons;
use super::super::theme::{size, space, theme};
use super::super::ui::{verdict_color, Block, ButtonKind, FontId, Ui};
use crate::core::{fs as cfs, text, time};
use crate::scan::models::ScanReport;
use std::path::Path;

pub fn draw(app: &mut App, ui: &mut Ui, area: Rect) {
    let th = theme();
    let id = Page::Scan.base();

    // ---- what to scan ----------------------------------------------------
    let bar = Rect::new(area.x, area.y, area.w, 64.0);
    ui.card(bar);
    let sel = match app.scan.kind {
        ScanKind::Quick => 0,
        ScanKind::Full => 1,
        ScanKind::Custom => 2,
    };
    if let Some(i) = ui.segmented(id + 0x100, Rect::new(bar.x + 16.0, bar.y + 15.0, 258.0, 34.0), &["Quick", "Full", "Folder"], sel) {
        app.scan.kind = [ScanKind::Quick, ScanKind::Full, ScanKind::Custom][i];
        app.focus = None;
    }
    let btn_w = 128.0;
    let right = bar.right() - 16.0;
    let mid_x = bar.x + 16.0 + 258.0 + 14.0;
    let mid = Rect::new(mid_x, bar.y + 15.0, (right - btn_w - 14.0 - mid_x).max(40.0), 34.0);
    if app.scan.kind == ScanKind::Custom {
        let (value, cursor) = (app.scan.custom.text.clone(), app.scan.custom.cursor);
        ui.text_field(FIELD_CUSTOM, mid, &value, cursor, "Folder or file to scan");
    } else {
        let hint = match app.scan.kind {
            ScanKind::Quick => "Downloads, Desktop, Documents, temporary and start-up folders",
            ScanKind::Full => "Every drive on this computer",
            ScanKind::Custom => "",
        };
        ui.text_v_fit(FontId::Regular, mid, hint, size::SMALL, th.text_muted);
    }
    let running = app.scan.running();
    let b = Rect::new(right - btn_w, bar.y + 15.0, btn_w, 34.0);
    if running {
        if ui.button(id + 1, b, "Cancel", ButtonKind::Danger) {
            app.cancel_scan();
        }
    } else {
        let kind = app.scan.kind;
        if ui.button(id + 1, b, "Start scan", ButtonKind::Primary) {
            app.start_scan(kind);
        }
    }

    // ---- progress --------------------------------------------------------
    let pc = Rect::new(area.x, bar.bottom() + space::GAP, area.w, 64.0);
    ui.card(pc);
    let p = app.scan.progress.clone();
    let fraction = if p.collecting || p.total == 0 { 0.0 } else { p.done as f32 / p.total as f32 };
    ui.progress(Rect::new(pc.x + 16.0, pc.y + 17.0, pc.w - 32.0, 6.0), fraction, running);
    let elapsed = |ms: u64| time::format_duration(ms);
    let status = if running && p.collecting {
        format!("Listing files… {} found", text::format_count(p.collected as u64))
    } else if running {
        let spent = time::now_unix_ms().saturating_sub(app.scan.started_ms);
        format!(
            "{} of {} files · {} · {}",
            text::format_count(p.done as u64),
            text::format_count(p.total as u64),
            text::format_bytes(p.bytes),
            elapsed(spent)
        )
    } else if let Some(done) = app.scan.finished_ms {
        let spent = done.saturating_sub(app.scan.started_ms);
        let mut s = format!(
            "{} files · {} · {}",
            text::format_count((p.done + p.skipped) as u64),
            text::format_bytes(p.bytes),
            elapsed(spent)
        );
        if p.cancelled {
            s.push_str(" · cancelled");
        }
        if p.errors > 0 {
            s.push_str(&format!(" · {} could not be read", text::format_count(p.errors as u64)));
        }
        s
    } else {
        "No scan has run yet.".to_string()
    };
    ui.text(FontId::Regular, pc.x + 16.0, pc.y + 47.0, &status, size::SMALL, th.text_dim);
    if running && !p.current.is_empty() {
        ui.cv.set_clip(Some(Rect::new(pc.x + pc.w * 0.45, pc.y + 32.0, pc.w * 0.55 - 16.0, 24.0)));
        ui.text_right(FontId::Mono, pc.right() - 16.0, pc.y + 47.0, &p.current, size::TINY, th.text_muted);
        ui.cv.set_clip(None);
    }

    // ---- results ---------------------------------------------------------
    let card = Rect::new(area.x, pc.bottom() + space::GAP, area.w, (area.bottom() - pc.bottom() - space::GAP).max(0.0));
    ui.card(card);
    ui.caps(card.x + 18.0, card.y + 30.0, "Detections", th.text_muted);
    let summary = format!("{} malicious · {} suspicious", app.scan.malicious(), app.scan.suspicious());
    ui.text(FontId::Regular, card.x + 124.0, card.y + 30.0, &summary, size::SMALL, th.text_dim);
    let filter = Rect::new(card.right() - 18.0 - 252.0, card.y + 14.0, 252.0, 30.0);
    if let Some(i) = ui.segmented(id + 0x200, filter, &["All", "Malicious", "Suspicious"], app.scan.filter) {
        app.scan.filter = i;
    }

    let head_y = card.y + 50.0;
    let foot_h = 56.0;
    let table = Rect::new(card.x + 10.0, head_y, card.w * 0.58 - 16.0, (card.h - 50.0 - foot_h - 8.0).max(0.0));
    let detail = Rect::new(table.right() + 16.0, head_y, (card.right() - 20.0 - table.right() - 16.0).max(0.0), table.h);
    ui.cv.fill_rect(Rect::new(table.right() + 8.0, head_y, 1.0, table.h), th.border);

    let visible = app.scan.visible();
    let body = Rect::new(table.x, table.y + 26.0, table.w, (table.h - 26.0).max(0.0));
    let c_sev = 112.0;
    let c_score = 52.0;
    let c_det = (table.w * 0.34).clamp(120.0, 260.0);
    let c_file = (table.w - c_sev - c_score - c_det - 18.0).max(40.0);
    let x_sev = table.x + 10.0;
    let x_file = x_sev + c_sev;
    let x_det = x_file + c_file;
    let x_score = table.right() - 14.0;
    ui.caps(x_sev, table.y + 16.0, "Verdict", th.text_muted);
    ui.caps(x_file, table.y + 16.0, "File", th.text_muted);
    ui.caps(x_det, table.y + 16.0, "Detection", th.text_muted);
    ui.text_right(FontId::SemiBold, x_score, table.y + 16.0, "SCORE", size::TINY, th.text_muted);

    let selected = app.scan.selected;
    let mut clicked_row = None;
    if visible.is_empty() {
        if running {
            ui.empty(body, icons::search, "Scanning…", "Detections appear here as soon as they are found.");
        } else if app.scan.finished_ms.is_some() && app.scan.reports.is_empty() {
            ui.empty(body, icons::shield_check, "No threats found", "Every file that was scanned came back clean.");
        } else if !app.scan.reports.is_empty() {
            ui.empty(body, icons::search, "Nothing in this filter", "Switch back to All to see the other detections.");
        } else {
            ui.empty(body, icons::search, "Ready to scan", "Choose what to scan above and press Start scan.");
        }
    } else {
        let content_h = visible.len() as f32 * 44.0;
        let oy = ui.scroll_view(id + 0x3000, body, content_h, &mut app.scan.list_scroll);
        for (pos, &idx) in visible.iter().enumerate() {
            let r = &app.scan.reports[idx];
            let row = Rect::new(table.x, oy + pos as f32 * 44.0, table.w - 10.0, 42.0);
            if ui.row(id + 0x1000 + idx as u64, row, selected == Some(idx)) {
                clicked_row = Some(idx);
            }
            let color = verdict_color(r.verdict);
            ui.dot(x_sev + 6.0, row.y + 21.0, 4.5, color);
            ui.text(FontId::SemiBold, x_sev + 20.0, row.y + 26.0, r.verdict.as_str(), size::SMALL, color);
            let path = Path::new(&r.path);
            ui.text_fit(FontId::Medium, x_file, row.y + 18.0, &cfs::file_name(path), size::SMALL, c_file - 12.0, th.text);
            let dir = cfs::path_str(path.parent().unwrap_or(Path::new("")));
            ui.text_fit(FontId::Mono, x_file, row.y + 34.0, &dir, size::TINY, c_file - 12.0, th.text_muted);
            let det = r.detection.clone().unwrap_or_else(|| "—".into());
            ui.text_fit(FontId::Mono, x_det, row.y + 26.0, &det, size::TINY, c_det - 12.0, color);
            ui.text_right(FontId::SemiBold, x_score, row.y + 26.0, &r.score.to_string(), size::SMALL, th.text);
        }
        ui.end_scroll(body, content_h, app.scan.list_scroll);
    }
    if let Some(idx) = clicked_row {
        if selected != Some(idx) {
            app.scan.detail_scroll = 0.0;
        }
        app.scan.selected = Some(idx);
    }

    // ---- detail ----------------------------------------------------------
    let picked = app.scan.selected.and_then(|i| app.scan.reports.get(i)).cloned();
    if let Some(r) = &picked {
        let blocks = detail_blocks(r);
        let width = detail.w - 14.0;
        let content_h = ui.blocks_height(&blocks, width) + 8.0;
        let oy = ui.scroll_view(id + 0x4000, detail, content_h, &mut app.scan.detail_scroll);
        ui.draw_blocks(&blocks, detail.x, oy + 2.0, width);
        ui.end_scroll(detail, content_h, app.scan.detail_scroll);
    } else {
        let r = Rect::new(detail.x, detail.y, detail.w, detail.h);
        ui.text_center(FontId::Regular, Rect::new(r.x, r.y + r.h * 0.5 - 12.0, r.w, 24.0), "Select a detection", size::BODY, th.text_muted);
        ui.text_center(
            FontId::Regular,
            Rect::new(r.x, r.y + r.h * 0.5 + 10.0, r.w, 24.0),
            "to see what Wraith found in it",
            size::SMALL,
            th.text_muted,
        );
    }

    // ---- actions ---------------------------------------------------------
    let fy = card.bottom() - foot_h + 10.0;
    let has_selection = picked.is_some();
    let has_malicious = app.scan.malicious() > 0;
    let mut x = card.x + 14.0;
    let mut button = |ui: &mut Ui, n: u64, label: &str, kind: ButtonKind, enabled: bool| -> bool {
        let w = ui.text_w(FontId::SemiBold, label, size::BODY) + 30.0;
        let r = Rect::new(x, fy, w, 34.0);
        x += w + 8.0;
        ui.button_enabled(id + n, r, label, kind, enabled)
    };
    if button(ui, 2, "Quarantine", ButtonKind::Secondary, has_selection) {
        if let Some(i) = app.scan.selected {
            app.quarantine_report(i);
        }
    }
    if button(ui, 3, "Allow", ButtonKind::Secondary, has_selection) {
        if let Some(i) = app.scan.selected {
            app.allow_report(i);
        }
    }
    if button(ui, 4, "Quarantine all", ButtonKind::Danger, has_malicious && !running) {
        app.quarantine_all();
    }
    if button(ui, 5, "Export report", ButtonKind::Ghost, !app.scan.reports.is_empty()) {
        app.export_report();
    }
    let hint = if has_selection {
        "Quarantine moves the file into the vault; Allow stops its hash from being reported again."
    } else {
        "Select a row to act on it."
    };
    ui.text_right(FontId::Regular, card.right() - 18.0, fy + 22.0, hint, size::TINY, th.text_muted);
}

/// Everything Wraith learned about one file, as a stack of paragraphs.
pub fn detail_blocks(r: &ScanReport) -> Vec<Block> {
    let th = theme();
    let mut b = Vec::new();
    let path = Path::new(&r.path);
    b.push(Block::Title(cfs::file_name(path)));
    b.push(Block::Mono(r.path.clone()));
    b.push(Block::Gap(4.0));
    b.push(Block::Badge(format!("{} · SCORE {}", r.verdict.as_str().to_uppercase(), r.score), verdict_color(r.verdict)));
    if let Some(d) = &r.detection {
        b.push(Block::Badge(d.clone(), th.text_dim));
    }
    b.push(Block::Gap(6.0));
    if let Some(s) = &r.skipped {
        b.push(Block::Text(format!("Not analysed: {}", s)));
    }
    for e in &r.errors {
        b.push(Block::Text(format!("Error: {}", e)));
    }
    if let Some(info) = &r.info {
        b.push(Block::Label("Binary".into()));
        b.push(Block::Pair("Format".into(), format!("{} {}", info.format, info.arch)));
        if !info.subsystem.is_empty() {
            b.push(Block::Pair("Subsystem".into(), info.subsystem.clone()));
        }
        if !info.imphash.is_empty() {
            b.push(Block::Pair("Imphash".into(), info.imphash.clone()));
        }
        if !info.imports.is_empty() {
            b.push(Block::Pair("Imports".into(), format!("{} functions", info.imports.len())));
        }
        if info.entropy > 0.0 {
            b.push(Block::Pair("Entropy".into(), format!("{:.2}", info.entropy)));
        }
        if let Some(packed) = &info.packed {
            b.push(Block::Pair("Packed".into(), packed.clone()));
        }
    }
    if !r.findings.is_empty() {
        b.push(Block::Label(format!("Findings ({})", r.findings.len())));
        for f in &r.findings {
            b.push(Block::Pair(f.title.clone(), format!("+{}", f.score)));
            b.push(Block::Mono(f.id.clone()));
            if !f.description.is_empty() {
                b.push(Block::Text(f.description.clone()));
            }
            for e in f.evidence.iter().take(4) {
                b.push(Block::Mono(format!("· {}", e)));
            }
            if !f.mitre.is_empty() {
                b.push(Block::Mono(format!("MITRE {}", f.mitre.join(", "))));
            }
            b.push(Block::Gap(8.0));
        }
    }
    if let Some(c) = &r.config {
        b.push(Block::Label(format!("{} configuration · {}% · {}", c.family, c.confidence, c.method)));
        for (k, v) in &c.fields {
            b.push(Block::Pair(k.clone(), v.clone()));
        }
    }
    if !r.iocs.is_empty() {
        b.push(Block::Label(format!("Indicators ({})", r.iocs.len())));
        for i in &r.iocs {
            b.push(Block::Pair(format!("{} · {}%", i.kind.as_str(), i.confidence), i.value.clone()));
        }
    }
    if !r.members.is_empty() {
        b.push(Block::Label(format!("Archive members ({})", r.members.len())));
        for m in r.members.iter().take(12) {
            b.push(Block::Pair(format!("{} · {}", m.verdict.as_str(), m.score), m.path.clone()));
        }
    }
    b.push(Block::Label("Digests".into()));
    b.push(Block::Pair("SHA-256".into(), r.sha256.clone()));
    b.push(Block::Pair("SHA-1".into(), r.sha1.clone()));
    b.push(Block::Pair("MD5".into(), r.md5.clone()));
    b.push(Block::Pair("Size".into(), text::format_bytes(r.size)));
    b.push(Block::Pair("Type".into(), r.file_type.clone()));
    b
}
