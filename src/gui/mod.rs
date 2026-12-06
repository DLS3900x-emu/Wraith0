//! The desktop interface: a software-rendered window with no toolkit behind
//! it. Everything is drawn into a pixel buffer by the code in this module
//! and handed to the operating system as an image.

pub mod app;
pub mod canvas;
pub mod font;
pub mod icons;
pub mod input;
pub mod pages;
pub mod png;
pub mod theme;
pub mod ui;
pub mod window;

#[cfg(windows)]
mod win32;

#[cfg(target_os = "macos")]
mod macos;

#[cfg(all(unix, not(target_os = "macos")))]
mod x11;

use app::App;
use canvas::Canvas;
use std::time::{Duration, Instant};
use window::Window;

/// Whether a window can be opened on this system.
pub fn available() -> bool {
    window::available()
}

/// Open the window and run until it is closed. Returns the exit code.
pub fn run() -> i32 {
    let (w, h) = app::DEFAULT_SIZE;
    match window::open(&format!("{} {}", crate::PRODUCT, crate::VERSION), w, h) {
        Ok(window) => run_window(window),
        Err(e) => {
            eprintln!("wraith: cannot open a window: {}", e);
            3
        }
    }
}

/// The frame loop: gather input, let the application react, redraw when
/// something changed, and sleep until the next thing to do.
pub fn run_window(mut window: Box<dyn Window>) -> i32 {
    let mut app = App::new();
    let (w, h) = window.size();
    let scale = window.scale();
    let mut canvas = Canvas::with_scale(w.max(1), h.max(1), scale);
    app.handle(&input::InputEvent::Resize { width: w.max(1), height: h.max(1), scale });
    let frame_gap = Duration::from_millis(12);
    let mut last_frame = Instant::now() - frame_gap;
    loop {
        let events = window.poll();
        for e in &events {
            app.handle(e);
        }
        app.update();
        if app.quit {
            break;
        }
        if app.dirty {
            let since = last_frame.elapsed();
            if since < frame_gap {
                window.wait((frame_gap - since).as_millis() as u32 + 1);
                continue;
            }
            let (w, h) = window.size();
            canvas.resize(w.max(1), h.max(1));
            if (canvas.scale - window.scale()).abs() > 0.01 {
                canvas.scale = window.scale();
            }
            app.draw(&mut canvas);
            window.present(&canvas);
            app.dirty = false;
            last_frame = Instant::now();
        }
        window.wait(app.next_wait_ms());
    }
    app.shutdown();
    0
}
