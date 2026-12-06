//! Drives the desktop application through the flow a user would take:
//! scan a folder of samples, quarantine a detection, turn real-time
//! protection on and watch it catch a dropped file.

use std::time::Duration;
use wraith::cli::Context;
use wraith::gui::app::{App, Page, ScanKind};
use wraith::gui::canvas::Canvas;
use wraith::gui::input::{InputEvent, MouseButton};

/// Click the widget with the given region id, the way a mouse would.
fn click(app: &mut App, cv: &mut Canvas, id: u64) -> bool {
    let r = match app.regions.iter().find(|(i, _)| *i == id) {
        Some((_, r)) => *r,
        None => return false,
    };
    let (x, y) = r.center();
    app.handle(&InputEvent::MouseMove { x, y });
    app.handle(&InputEvent::MouseDown { x, y, button: MouseButton::Left });
    app.draw(cv);
    app.handle(&InputEvent::MouseUp { x, y, button: MouseButton::Left });
    app.draw(cv);
    true
}

fn wait_for(what: &str, mut done: impl FnMut(&mut App) -> bool, app: &mut App) {
    for _ in 0..600 {
        app.update();
        if done(app) {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("timed out waiting for {}", what);
}

#[test]
fn scan_quarantine_and_protect() {
    let base = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join("wraith-gui-flow");
    let _ = std::fs::remove_dir_all(&base);
    let ctx = Context::from_data_dir(&base.join("data"));
    let mut app = App::with_context(ctx);
    let mut cv = Canvas::new(1180, 760);
    app.draw(&mut cv);
    app.draw(&mut cv);
    assert_eq!(app.page, Page::Dashboard);
    assert!(!app.protection_on());

    // ---- scan a folder of generated samples -----------------------------
    let samples = base.join("samples");
    wraith::selftest::generate_samples(&samples).unwrap();
    app.scan.custom.text = samples.to_string_lossy().into_owned();
    app.scan.custom.cursor = app.scan.custom.text.len();
    app.start_scan(ScanKind::Custom);
    assert_eq!(app.page, Page::Scan);
    assert!(app.scan.running());
    app.draw(&mut cv);
    wait_for("the scan to finish", |a| !a.scan.running(), &mut app);
    assert!(app.scan.malicious() >= 10, "only {} malicious", app.scan.malicious());
    assert_eq!(app.scan.reports.len(), app.scan.malicious() + app.scan.suspicious());

    // ---- select the first detection and quarantine it -------------------
    app.draw(&mut cv);
    app.draw(&mut cv);
    let first = app.scan.visible()[0];
    assert!(click(&mut app, &mut cv, Page::Scan.base() + 0x1000 + first as u64));
    assert_eq!(app.scan.selected, Some(first));
    let path = app.scan.reports[first].path.clone();
    assert!(click(&mut app, &mut cv, Page::Scan.base() + 2));
    assert_eq!(app.vault.len(), 1, "the file was not quarantined: {:?}", app.toast);
    assert!(!std::path::Path::new(&path).exists(), "the original file is still on disk");

    // ---- the vault lists it, and verify passes --------------------------
    app.set_page(Page::Quarantine);
    app.draw(&mut cv);
    assert_eq!(app.vault[0].path, path);
    app.verify_vault();
    assert!(!app.vault_tampered);

    // ---- real-time protection catches a dropped file --------------------
    let watched = base.join("watched");
    std::fs::create_dir_all(&watched).unwrap();
    app.config.watch_paths = vec![watched.to_string_lossy().into_owned()];
    app.config.sensor_process = false;
    app.config.sensor_network = false;
    app.config.sensor_persistence = false;
    app.set_page(Page::Protection);
    app.draw(&mut cv);
    assert!(click(&mut app, &mut cv, Page::Protection.base() + 1));
    assert!(app.protection_on(), "protection did not start: {:?}", app.toast);
    std::fs::write(watched.join("dropper.com"), wraith::selftest::eicar()).unwrap();
    wait_for("the dropped file to be detected", |a| a.stats.detections > 0, &mut app);
    assert_eq!(app.stats.quarantined, 1);
    assert!(app.events.iter().any(|e| e.path.ends_with("dropper.com")));
    assert!(!watched.join("dropper.com").exists(), "the dropped file was not isolated");

    // ---- turning it off again stops the sensors -------------------------
    app.draw(&mut cv);
    assert!(click(&mut app, &mut cv, Page::Protection.base() + 1));
    wait_for("protection to stop", |a| !a.protection_on(), &mut app);
    app.shutdown();
    let _ = std::fs::remove_dir_all(&base);
}
