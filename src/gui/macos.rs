//! macOS window: an `NSWindow` with a custom `NSView` that blits the canvas
//! through Core Graphics, driven by a hand-written run loop.
//!
//! The Objective-C runtime is called directly: `objc_msgSend` is declared
//! here and cast to the signature of each call, which is how every
//! Objective-C call is made underneath. Nothing in this file has been run
//! on a Mac during development; it is checked by the compiler only.

use super::canvas::Canvas;
use super::input::{InputEvent, Key, Mods, MouseButton};
use super::window::Window;
use std::collections::VecDeque;
use std::ffi::{c_char, c_void, CStr, CString};
use std::sync::atomic::{AtomicPtr, Ordering};

type Id = *mut c_void;
type Sel = *mut c_void;
type Class = *mut c_void;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NSPoint {
    x: f64,
    y: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NSSize {
    width: f64,
    height: f64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct NSRect {
    origin: NSPoint,
    size: NSSize,
}

#[link(name = "objc")]
extern "C" {
    fn objc_getClass(name: *const c_char) -> Class;
    fn sel_registerName(name: *const c_char) -> Sel;
    fn objc_msgSend();
    fn objc_allocateClassPair(superclass: Class, name: *const c_char, extra_bytes: usize) -> Class;
    fn class_addMethod(cls: Class, name: Sel, imp: *const c_void, types: *const c_char) -> bool;
    fn objc_registerClassPair(cls: Class);
}

// A structure larger than two registers is returned through memory on
// x86-64, which has a dedicated entry point for it.
#[cfg(target_arch = "x86_64")]
extern "C" {
    fn objc_msgSend_stret();
}

#[link(name = "Foundation")]
extern "C" {}

#[link(name = "CoreGraphics")]
extern "C" {
    fn CGColorSpaceCreateDeviceRGB() -> *mut c_void;
    fn CGDataProviderCreateWithData(
        info: *mut c_void,
        data: *const c_void,
        size: usize,
        release: Option<unsafe extern "C" fn(*mut c_void, *const c_void, usize)>,
    ) -> *mut c_void;
    fn CGImageCreate(
        width: usize,
        height: usize,
        bits_per_component: usize,
        bits_per_pixel: usize,
        bytes_per_row: usize,
        space: *mut c_void,
        bitmap_info: u32,
        provider: *mut c_void,
        decode: *const f64,
        should_interpolate: bool,
        intent: u32,
    ) -> *mut c_void;
    fn CGContextDrawImage(context: *mut c_void, rect: NSRect, image: *mut c_void);
    fn CGImageRelease(image: *mut c_void);
    fn CGDataProviderRelease(provider: *mut c_void);
    fn CGColorSpaceRelease(space: *mut c_void);
}

#[link(name = "AppKit")]
extern "C" {}

// ---- calling Objective-C --------------------------------------------------

/// Declare a typed wrapper around `objc_msgSend`.
macro_rules! send {
    ($name:ident ( $($arg:ident : $ty:ty),* ) -> $ret:ty) => {
        unsafe fn $name(obj: Id, sel: Sel $(, $arg: $ty)*) -> $ret {
            let f: unsafe extern "C" fn(Id, Sel $(, $ty)*) -> $ret = std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
            f(obj, sel $(, $arg)*)
        }
    };
}

send!(msg0() -> Id);
send!(msg1(a: Id) -> Id);
send!(msg_isize(a: isize) -> Id);
send!(msg_bool(a: bool) -> Id);
send!(msg_f64(a: f64) -> Id);
send!(msg_cstr(a: *const c_char) -> Id);
send!(msg_size(a: NSSize) -> Id);
send!(msg_rect(a: NSRect) -> Id);
send!(msg_rect_usize_usize_bool(a: NSRect, b: usize, c: usize, d: bool) -> Id);
send!(msg_id_sel_id(a: Id, b: Sel, c: Id) -> Id);
send!(msg_usize_id_id_bool(a: usize, b: Id, c: Id, d: bool) -> Id);
send!(usize_of() -> usize);
send!(bool_of() -> bool);
send!(f64_of() -> f64);
send!(u16_of() -> u16);
send!(point_of() -> NSPoint);
send!(point_id_of(a: NSPoint, b: Id) -> NSPoint);

unsafe fn rect_of(obj: Id, sel: Sel) -> NSRect {
    #[cfg(target_arch = "x86_64")]
    {
        let f: unsafe extern "C" fn(*mut NSRect, Id, Sel) -> *mut NSRect = std::mem::transmute(objc_msgSend_stret as unsafe extern "C" fn());
        let mut r = NSRect::default();
        f(&mut r, obj, sel);
        r
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let f: unsafe extern "C" fn(Id, Sel) -> NSRect = std::mem::transmute(objc_msgSend as unsafe extern "C" fn());
        f(obj, sel)
    }
}

fn cstr(s: &str) -> CString {
    CString::new(s).unwrap_or_default()
}

fn class(name: &str) -> Class {
    unsafe { objc_getClass(cstr(name).as_ptr()) }
}

fn sel(name: &str) -> Sel {
    unsafe { sel_registerName(cstr(name).as_ptr()) }
}

unsafe fn nsstring(s: &str) -> Id {
    msg_cstr(msg0(class("NSString"), sel("alloc")), sel("initWithUTF8String:"), cstr(s).as_ptr())
}

// ---- event types and flags ------------------------------------------------

const EV_LEFT_DOWN: usize = 1;
const EV_LEFT_UP: usize = 2;
const EV_RIGHT_DOWN: usize = 3;
const EV_RIGHT_UP: usize = 4;
const EV_MOUSE_MOVED: usize = 5;
const EV_LEFT_DRAGGED: usize = 6;
const EV_RIGHT_DRAGGED: usize = 7;
const EV_KEY_DOWN: usize = 10;
const EV_KEY_UP: usize = 11;
const EV_SCROLL: usize = 22;
const EV_OTHER_DOWN: usize = 25;
const EV_OTHER_UP: usize = 26;
const EV_OTHER_DRAGGED: usize = 27;

const FLAG_SHIFT: usize = 1 << 17;
const FLAG_CONTROL: usize = 1 << 18;
const FLAG_OPTION: usize = 1 << 19;
const FLAG_COMMAND: usize = 1 << 20;

const WINDOW_STYLE: usize = 1 | 2 | 4 | 8;
const BACKING_BUFFERED: usize = 2;
/// `kCGImageAlphaNoneSkipLast | kCGBitmapByteOrder32Little`: a 32-bit
/// little-endian pixel with the colour in the low three bytes, which is what
/// the canvas stores.
const BITMAP_INFO: u32 = 0x5 | 0x2000;

/// The key a hardware key code stands for, when it is not a character.
fn mac_key(code: u16) -> Option<Key> {
    Some(match code {
        0x24 | 0x4c => Key::Enter,
        0x30 => Key::Tab,
        0x35 => Key::Escape,
        0x33 => Key::Backspace,
        0x75 => Key::Delete,
        0x7b => Key::Left,
        0x7c => Key::Right,
        0x7d => Key::Down,
        0x7e => Key::Up,
        0x73 => Key::Home,
        0x77 => Key::End,
        0x74 => Key::PageUp,
        0x79 => Key::PageDown,
        0x7a => Key::F(1),
        0x78 => Key::F(2),
        0x63 => Key::F(3),
        0x76 => Key::F(4),
        0x60 => Key::F(5),
        0x61 => Key::F(6),
        0x62 => Key::F(7),
        0x64 => Key::F(8),
        0x65 => Key::F(9),
        0x6d => Key::F(10),
        0x67 => Key::F(11),
        0x6f => Key::F(12),
        _ => return None,
    })
}

fn mods_of(flags: usize) -> Mods {
    Mods {
        shift: flags & FLAG_SHIFT != 0,
        ctrl: flags & FLAG_CONTROL != 0,
        alt: flags & FLAG_OPTION != 0,
        meta: flags & FLAG_COMMAND != 0,
    }
}

// ---- the window -----------------------------------------------------------

struct State {
    events: VecDeque<InputEvent>,
    frame: Vec<u32>,
    frame_w: usize,
    frame_h: usize,
    width: u32,
    height: u32,
    scale: f32,
    app: Id,
    window: Id,
    view: Id,
}

static STATE: AtomicPtr<State> = AtomicPtr::new(std::ptr::null_mut());

unsafe fn add_method(cls: Class, name: &str, imp: *const c_void, types: &str) {
    class_addMethod(cls, sel(name), imp, cstr(types).as_ptr());
}

unsafe fn register_classes() -> Result<(Class, Class), String> {
    let view = objc_allocateClassPair(class("NSView"), cstr("WraithView").as_ptr(), 0);
    if view.is_null() {
        return Err("the WraithView class already exists".into());
    }
    add_method(view, "drawRect:", draw_rect as unsafe extern "C" fn(Id, Sel, NSRect) as *const c_void, "v@:{CGRect={CGPoint=dd}{CGSize=dd}}");
    add_method(view, "isFlipped", yes as unsafe extern "C" fn(Id, Sel) -> bool as *const c_void, "B@:");
    add_method(view, "acceptsFirstResponder", yes as unsafe extern "C" fn(Id, Sel) -> bool as *const c_void, "B@:");
    // Keys are read from the event queue, so unhandled ones end here
    // instead of reaching the system beep.
    add_method(view, "keyDown:", swallow as unsafe extern "C" fn(Id, Sel, Id) as *const c_void, "v@:@");
    add_method(view, "keyUp:", swallow as unsafe extern "C" fn(Id, Sel, Id) as *const c_void, "v@:@");
    objc_registerClassPair(view);

    let delegate = objc_allocateClassPair(class("NSObject"), cstr("WraithDelegate").as_ptr(), 0);
    if delegate.is_null() {
        return Err("the WraithDelegate class already exists".into());
    }
    add_method(delegate, "windowWillClose:", window_will_close as unsafe extern "C" fn(Id, Sel, Id) as *const c_void, "v@:@");
    // Closing the window ends the frame loop, which shuts the application
    // down itself; AppKit must not terminate behind its back.
    add_method(delegate, "applicationShouldTerminateAfterLastWindowClosed:", no as unsafe extern "C" fn(Id, Sel) -> bool as *const c_void, "B@:");
    objc_registerClassPair(delegate);
    Ok((view, delegate))
}

unsafe extern "C" fn yes(_this: Id, _cmd: Sel) -> bool {
    true
}

unsafe extern "C" fn no(_this: Id, _cmd: Sel) -> bool {
    false
}

unsafe extern "C" fn swallow(_this: Id, _cmd: Sel, _event: Id) {}

unsafe extern "C" fn window_will_close(_this: Id, _cmd: Sel, _window: Id) {
    let p = STATE.load(Ordering::Acquire);
    if !p.is_null() {
        (*p).events.push_back(InputEvent::Close);
    }
}

unsafe extern "C" fn release_pixels(_info: *mut c_void, data: *const c_void, size: usize) {
    drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(data as *mut u32, size / 4)));
}

unsafe extern "C" fn draw_rect(_this: Id, _cmd: Sel, _rect: NSRect) {
    let p = STATE.load(Ordering::Acquire);
    if p.is_null() {
        return;
    }
    let s = &*p;
    let (w, h) = (s.frame_w, s.frame_h);
    if w == 0 || h == 0 || s.frame.len() < w * h {
        return;
    }
    let context = msg0(msg0(class("NSGraphicsContext"), sel("currentContext")), sel("CGContext"));
    if context.is_null() {
        return;
    }
    let data = Box::leak(s.frame[..w * h].to_vec().into_boxed_slice()) as *mut [u32] as *mut u32;
    let provider = CGDataProviderCreateWithData(std::ptr::null_mut(), data as *const c_void, w * h * 4, Some(release_pixels));
    if provider.is_null() {
        drop(Box::from_raw(std::ptr::slice_from_raw_parts_mut(data, w * h)));
        return;
    }
    let space = CGColorSpaceCreateDeviceRGB();
    let image = CGImageCreate(w, h, 8, 32, w * 4, space, BITMAP_INFO, provider, std::ptr::null(), false, 0);
    if !image.is_null() {
        // The view is flipped, so the image is drawn upright.
        let scale = s.scale as f64;
        let rect = NSRect { origin: NSPoint::default(), size: NSSize { width: w as f64 / scale, height: h as f64 / scale } };
        CGContextDrawImage(context, rect, image);
        CGImageRelease(image);
    }
    CGDataProviderRelease(provider);
    CGColorSpaceRelease(space);
}

pub struct MacWindow {
    state: *mut State,
}

impl MacWindow {
    pub fn open(title: &str, width: u32, height: u32) -> Result<MacWindow, String> {
        unsafe {
            let (view_class, delegate_class) = register_classes()?;
            let app = msg0(class("NSApplication"), sel("sharedApplication"));
            if app.is_null() {
                return Err("NSApplication is not available".into());
            }
            msg_isize(app, sel("setActivationPolicy:"), 0);

            // An application menu with a Quit item, so Command-Q works.
            let menu = msg0(msg0(class("NSMenu"), sel("alloc")), sel("init"));
            let quit = msg_id_sel_id(
                msg0(class("NSMenuItem"), sel("alloc")),
                sel("initWithTitle:action:keyEquivalent:"),
                nsstring(&format!("Quit {}", crate::PRODUCT)),
                sel("terminate:"),
                nsstring("q"),
            );
            msg1(menu, sel("addItem:"), quit);
            msg1(app, sel("setMainMenu:"), menu);

            let rect = NSRect { origin: NSPoint::default(), size: NSSize { width: width.max(1) as f64, height: height.max(1) as f64 } };
            let window = msg_rect_usize_usize_bool(msg0(class("NSWindow"), sel("alloc")), sel("initWithContentRect:styleMask:backing:defer:"), rect, WINDOW_STYLE, BACKING_BUFFERED, false);
            if window.is_null() {
                return Err("cannot create the window".into());
            }
            msg1(window, sel("setTitle:"), nsstring(title));
            msg_bool(window, sel("setReleasedWhenClosed:"), false);
            msg_bool(window, sel("setAcceptsMouseMovedEvents:"), true);
            msg_size(window, sel("setContentMinSize:"), NSSize { width: 900.0, height: 600.0 });
            let view = msg_rect(msg0(view_class, sel("alloc")), sel("initWithFrame:"), rect);
            if view.is_null() {
                return Err("cannot create the view".into());
            }
            msg1(window, sel("setContentView:"), view);
            let delegate = msg0(msg0(delegate_class, sel("alloc")), sel("init"));
            msg1(window, sel("setDelegate:"), delegate);
            msg1(app, sel("setDelegate:"), delegate);

            let state = Box::into_raw(Box::new(State {
                events: VecDeque::new(),
                frame: Vec::new(),
                frame_w: 0,
                frame_h: 0,
                width: width.max(1),
                height: height.max(1),
                scale: 1.0,
                app,
                window,
                view,
            }));
            STATE.store(state, Ordering::Release);
            let w = MacWindow { state };
            msg1(window, sel("makeKeyAndOrderFront:"), std::ptr::null_mut());
            msg0(window, sel("center"));
            msg0(app, sel("finishLaunching"));
            msg_bool(app, sel("activateIgnoringOtherApps:"), true);
            let scale = w.scale();
            (*state).scale = scale;
            let (pw, ph) = w.size();
            (*state).width = pw;
            (*state).height = ph;
            (*state).events.push_back(InputEvent::Resize { width: pw, height: ph, scale });
            Ok(w)
        }
    }

    /// Whether there is a screen to open a window on.
    pub fn available() -> bool {
        unsafe {
            if class("NSApplication").is_null() || class("NSScreen").is_null() {
                return false;
            }
            let screens = msg0(class("NSScreen"), sel("screens"));
            !screens.is_null() && usize_of(screens, sel("count")) > 0
        }
    }

    /// Take events from the queue until it is empty or `seconds` pass.
    /// Returns whether anything arrived.
    unsafe fn pump(&mut self, seconds: f64) -> bool {
        let s = &mut *self.state;
        let pool = msg0(msg0(class("NSAutoreleasePool"), sel("alloc")), sel("init"));
        let date = msg_f64(msg0(class("NSDate"), sel("dateWithTimeIntervalSinceNow:")), sel("dateWithTimeIntervalSinceNow:"), seconds);
        let mut got = false;
        loop {
            let event = msg_usize_id_id_bool(s.app, sel("nextEventMatchingMask:untilDate:inMode:dequeue:"), usize::MAX, date, nsstring("kCFRunLoopDefaultMode"), true);
            if event.is_null() {
                break;
            }
            got = true;
            dispatch(s, event);
        }
        // A window that was resized needs a new frame.
        let (w, h) = view_size(s);
        if w != s.width || h != s.height {
            s.width = w;
            s.height = h;
            s.events.push_back(InputEvent::Resize { width: w, height: h, scale: s.scale });
        }
        msg0(pool, sel("drain"));
        got
    }
}

/// The view's size in device pixels.
unsafe fn view_size(s: &State) -> (u32, u32) {
    let b = rect_of(s.view, sel("bounds"));
    let scale = s.scale as f64;
    let w = (b.size.width * scale).round().max(1.0) as u32;
    let h = (b.size.height * scale).round().max(1.0) as u32;
    (w, h)
}

unsafe fn view_scale(s: &State) -> f32 {
    let f = f64_of(s.window, sel("backingScaleFactor"));
    if f > 0.0 {
        f as f32
    } else {
        1.0
    }
}

/// The pointer position in the view's flipped coordinates, in points.
unsafe fn event_point(s: &State, event: Id) -> (f32, f32) {
    let in_window = point_of(event, sel("locationInWindow"));
    // With a nil view this converts from window coordinates, and the
    // flipped view puts the origin in the top-left corner.
    let p = point_id_of(s.view, sel("convertPoint:fromView:"), in_window, std::ptr::null_mut());
    (p.x as f32, p.y as f32)
}

unsafe fn event_key(event: Id) -> Option<Key> {
    if let Some(k) = mac_key(u16_of(event, sel("keyCode"))) {
        return Some(k);
    }
    let text = msg0(event, sel("charactersIgnoringModifiers"));
    if text.is_null() {
        return None;
    }
    let utf8 = msg0(text, sel("UTF8String")) as *const c_char;
    if utf8.is_null() {
        return None;
    }
    let text = CStr::from_ptr(utf8).to_string_lossy();
    let mut chars = text.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) => Some(Key::Char(c)),
        _ => None,
    }
}

/// Turn one event into input for the application, or hand it to AppKit.
unsafe fn dispatch(s: &mut State, event: Id) {
    let kind = usize_of(event, sel("type"));
    let mods = mods_of(usize_of(event, sel("modifierFlags")));
    match kind {
        EV_LEFT_DOWN | EV_RIGHT_DOWN | EV_OTHER_DOWN => {
            msg0(s.window, sel("makeKeyWindow"));
            msg_bool(s.app, sel("activateIgnoringOtherApps:"), true);
            let (x, y) = event_point(s, event);
            let button = match kind {
                EV_LEFT_DOWN => MouseButton::Left,
                EV_RIGHT_DOWN => MouseButton::Right,
                _ => MouseButton::Middle,
            };
            s.events.push_back(InputEvent::MouseDown { x, y, button });
        }
        EV_LEFT_UP | EV_RIGHT_UP | EV_OTHER_UP => {
            let (x, y) = event_point(s, event);
            let button = match kind {
                EV_LEFT_UP => MouseButton::Left,
                EV_RIGHT_UP => MouseButton::Right,
                _ => MouseButton::Middle,
            };
            s.events.push_back(InputEvent::MouseUp { x, y, button });
        }
        EV_MOUSE_MOVED | EV_LEFT_DRAGGED | EV_RIGHT_DRAGGED | EV_OTHER_DRAGGED => {
            let (x, y) = event_point(s, event);
            s.events.push_back(InputEvent::MouseMove { x, y });
        }
        EV_SCROLL => {
            let (x, y) = event_point(s, event);
            // A trackpad reports points; a wheel reports lines.
            let unit = if bool_of(event, sel("hasPreciseScrollingDeltas")) { 1.0 / 12.0 } else { 1.0 };
            let dy = f64_of(event, sel("scrollingDeltaY")) * unit;
            let dx = f64_of(event, sel("scrollingDeltaX")) * unit;
            s.events.push_back(InputEvent::Wheel { x, y, dx: dx as f32, dy: dy as f32 });
        }
        EV_KEY_DOWN => {
            // Command keys belong to the menu first.
            if mods.meta {
                msg1(s.app, sel("sendEvent:"), event);
            }
            if let Some(key) = event_key(event) {
                let repeat = bool_of(event, sel("isARepeat"));
                s.events.push_back(InputEvent::KeyDown { key, mods, repeat });
            }
        }
        EV_KEY_UP => {
            if let Some(key) = event_key(event) {
                s.events.push_back(InputEvent::KeyUp { key, mods });
            }
        }
        _ => {
            msg1(s.app, sel("sendEvent:"), event);
        }
    }
}

impl Drop for MacWindow {
    fn drop(&mut self) {
        unsafe {
            let s = &mut *self.state;
            STATE.store(std::ptr::null_mut(), Ordering::Release);
            msg0(s.window, sel("close"));
            drop(Box::from_raw(self.state));
        }
    }
}

impl Window for MacWindow {
    fn size(&self) -> (u32, u32) {
        unsafe { view_size(&*self.state) }
    }

    fn scale(&self) -> f32 {
        unsafe { view_scale(&*self.state) }
    }

    fn poll(&mut self) -> Vec<InputEvent> {
        unsafe {
            self.pump(0.0);
            (*self.state).events.drain(..).collect()
        }
    }

    fn wait(&mut self, ms: u32) {
        unsafe {
            if (*self.state).events.is_empty() {
                self.pump(ms as f64 / 1000.0);
            }
        }
    }

    fn present(&mut self, canvas: &Canvas) {
        let needed = canvas.w as usize * canvas.h as usize;
        if needed == 0 || canvas.px.len() < needed {
            return;
        }
        unsafe {
            let s = &mut *self.state;
            s.frame.clear();
            s.frame.extend_from_slice(&canvas.px[..needed]);
            s.frame_w = canvas.w as usize;
            s.frame_h = canvas.h as usize;
            msg_bool(s.view, sel("setNeedsDisplay:"), true);
            // Draw now rather than when the run loop next sleeps.
            msg0(s.window, sel("displayIfNeeded"));
        }
    }

    fn set_title(&mut self, title: &str) {
        unsafe {
            let s = &*self.state;
            msg1(s.window, sel("setTitle:"), nsstring(title));
        }
    }

    fn close(&mut self) {
        unsafe {
            let s = &*self.state;
            msg0(s.window, sel("performClose:"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_codes_become_keys() {
        assert_eq!(mac_key(0x24), Some(Key::Enter));
        assert_eq!(mac_key(0x4c), Some(Key::Enter));
        assert_eq!(mac_key(0x7e), Some(Key::Up));
        assert_eq!(mac_key(0x60), Some(Key::F(5)));
        assert_eq!(mac_key(0x6f), Some(Key::F(12)));
        assert_eq!(mac_key(0x00), None);
    }

    #[test]
    fn modifier_flags_are_decoded() {
        let m = mods_of(FLAG_SHIFT | FLAG_COMMAND);
        assert!(m.shift && m.meta && !m.ctrl && !m.alt);
        assert!(!mods_of(0).ctrl);
    }

    #[test]
    fn geometry_is_the_core_graphics_layout() {
        assert_eq!(std::mem::size_of::<NSPoint>(), 16);
        assert_eq!(std::mem::size_of::<NSRect>(), 32);
    }
}
