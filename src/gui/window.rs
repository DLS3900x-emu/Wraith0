//! The window: a device-pixel surface the application draws into and a
//! queue of input events. Each platform has its own implementation; the
//! application only ever sees this trait.

use super::canvas::Canvas;
use super::input::InputEvent;
use std::collections::VecDeque;

pub trait Window {
    /// Size in device pixels.
    fn size(&self) -> (u32, u32);
    /// Device pixels per logical pixel.
    fn scale(&self) -> f32;
    /// Take the events that arrived since the last call.
    fn poll(&mut self) -> Vec<InputEvent>;
    /// Block until input arrives or `ms` milliseconds have passed.
    fn wait(&mut self, ms: u32);
    /// Show the canvas on screen.
    fn present(&mut self, canvas: &Canvas);
    fn set_title(&mut self, title: &str);
    /// Ask the window to close; the next `poll` reports `Close`.
    fn close(&mut self);
}

/// A window that exists only in memory. Tests drive it with synthetic
/// events and inspect the frames it was shown.
pub struct Headless {
    pub w: u32,
    pub h: u32,
    pub scale: f32,
    pub events: VecDeque<InputEvent>,
    pub shown: Option<Canvas>,
    pub frames: u64,
    pub title: String,
    pub closed: bool,
}

impl Headless {
    pub fn new(w: u32, h: u32) -> Headless {
        Headless { w, h, scale: 1.0, events: VecDeque::new(), shown: None, frames: 0, title: String::new(), closed: false }
    }

    pub fn with_scale(w: u32, h: u32, scale: f32) -> Headless {
        let mut h = Headless::new(w, h);
        h.scale = scale;
        h
    }

    pub fn push(&mut self, e: InputEvent) {
        self.events.push_back(e);
    }
}

impl Window for Headless {
    fn size(&self) -> (u32, u32) {
        (self.w, self.h)
    }

    fn scale(&self) -> f32 {
        self.scale
    }

    fn poll(&mut self) -> Vec<InputEvent> {
        self.events.drain(..).collect()
    }

    fn wait(&mut self, _ms: u32) {}

    fn present(&mut self, canvas: &Canvas) {
        self.frames += 1;
        let mut copy = Canvas::with_scale(canvas.w, canvas.h, canvas.scale);
        copy.px.copy_from_slice(&canvas.px);
        self.shown = Some(copy);
    }

    fn set_title(&mut self, title: &str) {
        self.title = title.to_string();
    }

    fn close(&mut self) {
        self.closed = true;
        self.events.push_back(InputEvent::Close);
    }
}

/// Open a window for the current platform.
pub fn open(title: &str, width: u32, height: u32) -> Result<Box<dyn Window>, String> {
    #[cfg(windows)]
    {
        return super::win32::Win32Window::open(title, width, height).map(|w| Box::new(w) as Box<dyn Window>);
    }
    #[cfg(target_os = "macos")]
    {
        return super::macos::MacWindow::open(title, width, height).map(|w| Box::new(w) as Box<dyn Window>);
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        return super::x11::X11Window::open(title, width, height).map(|w| Box::new(w) as Box<dyn Window>);
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (title, width, height);
        Err("no windowing system is supported on this platform".into())
    }
}

/// Whether a window can be opened. A windowing system that is installed but
/// not running (no display) counts as unavailable.
pub fn available() -> bool {
    #[cfg(windows)]
    {
        true
    }
    #[cfg(target_os = "macos")]
    {
        super::macos::MacWindow::available()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        super::x11::X11Window::display_available()
    }
    #[cfg(not(any(windows, unix)))]
    {
        false
    }
}
