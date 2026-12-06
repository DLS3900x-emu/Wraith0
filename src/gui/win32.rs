//! Win32 window: one registered window class, a message loop, and frames
//! drawn straight from the canvas with `SetDIBitsToDevice`.
//!
//! The handful of system calls this needs are declared here, so the crate
//! still has no dependencies. Everything runs on the thread that opened the
//! window, which is what the message loop requires.

use super::canvas::Canvas;
use super::input::{InputEvent, Key, Mods, MouseButton};
use super::window::Window;
use std::collections::VecDeque;
use std::ffi::c_void;
use std::mem::size_of;

type Hwnd = *mut c_void;
type Hdc = *mut c_void;
type Hinstance = *mut c_void;
type Hicon = *mut c_void;
type Hcursor = *mut c_void;
type Hbrush = *mut c_void;
type Wparam = usize;
type Lparam = isize;
type Lresult = isize;
type WndProc = unsafe extern "system" fn(Hwnd, u32, Wparam, Lparam) -> Lresult;

#[repr(C)]
struct WndClassExW {
    cb_size: u32,
    style: u32,
    lpfn_wnd_proc: Option<WndProc>,
    cb_cls_extra: i32,
    cb_wnd_extra: i32,
    h_instance: Hinstance,
    h_icon: Hicon,
    h_cursor: Hcursor,
    hbr_background: Hbrush,
    lpsz_menu_name: *const u16,
    lpsz_class_name: *const u16,
    h_icon_sm: Hicon,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Point {
    x: i32,
    y: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rect {
    left: i32,
    top: i32,
    right: i32,
    bottom: i32,
}

#[repr(C)]
struct Msg {
    hwnd: Hwnd,
    message: u32,
    w_param: Wparam,
    l_param: Lparam,
    time: u32,
    pt: Point,
}

#[repr(C)]
struct CreateStruct {
    lp_create_params: *mut c_void,
    h_instance: Hinstance,
    h_menu: *mut c_void,
    h_parent: Hwnd,
    cy: i32,
    cx: i32,
    y: i32,
    x: i32,
    style: i32,
    lpsz_name: *const u16,
    lpsz_class: *const u16,
    dw_ex_style: u32,
}

#[repr(C)]
struct MinMaxInfo {
    pt_reserved: Point,
    pt_max_size: Point,
    pt_max_position: Point,
    pt_min_track_size: Point,
    pt_max_track_size: Point,
}

#[repr(C)]
struct PaintStruct {
    hdc: Hdc,
    f_erase: i32,
    rc_paint: Rect,
    f_restore: i32,
    f_inc_update: i32,
    rgb_reserved: [u8; 32],
}

#[repr(C)]
struct BitmapInfoHeader {
    bi_size: u32,
    bi_width: i32,
    bi_height: i32,
    bi_planes: u16,
    bi_bit_count: u16,
    bi_compression: u32,
    bi_size_image: u32,
    bi_x_pels_per_meter: i32,
    bi_y_pels_per_meter: i32,
    bi_clr_used: u32,
    bi_clr_important: u32,
}

#[repr(C)]
struct BitmapInfo {
    header: BitmapInfoHeader,
    colors: [u32; 3],
}

#[repr(C)]
struct TrackMouseEvent {
    cb_size: u32,
    flags: u32,
    track: Hwnd,
    hover_time: u32,
}

const NULL: *mut c_void = std::ptr::null_mut();

#[link(name = "user32")]
extern "system" {
    fn RegisterClassExW(wc: *const WndClassExW) -> u16;
    fn CreateWindowExW(
        ex_style: u32,
        class: *const u16,
        title: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: Hwnd,
        menu: *mut c_void,
        instance: Hinstance,
        param: *mut c_void,
    ) -> Hwnd;
    fn DestroyWindow(hwnd: Hwnd) -> i32;
    fn DefWindowProcW(hwnd: Hwnd, msg: u32, w: Wparam, l: Lparam) -> Lresult;
    fn ShowWindow(hwnd: Hwnd, cmd: i32) -> i32;
    fn UpdateWindow(hwnd: Hwnd) -> i32;
    fn PeekMessageW(msg: *mut Msg, hwnd: Hwnd, min: u32, max: u32, remove: u32) -> i32;
    fn TranslateMessage(msg: *const Msg) -> i32;
    fn DispatchMessageW(msg: *const Msg) -> Lresult;
    fn MsgWaitForMultipleObjects(count: u32, handles: *const *mut c_void, all: i32, ms: u32, mask: u32) -> u32;
    fn PostQuitMessage(code: i32);
    fn PostMessageW(hwnd: Hwnd, msg: u32, w: Wparam, l: Lparam) -> i32;
    fn GetDC(hwnd: Hwnd) -> Hdc;
    fn ReleaseDC(hwnd: Hwnd, hdc: Hdc) -> i32;
    fn BeginPaint(hwnd: Hwnd, ps: *mut PaintStruct) -> Hdc;
    fn EndPaint(hwnd: Hwnd, ps: *const PaintStruct) -> i32;
    fn InvalidateRect(hwnd: Hwnd, rect: *const Rect, erase: i32) -> i32;
    fn SetWindowTextW(hwnd: Hwnd, text: *const u16) -> i32;
    fn SetWindowPos(hwnd: Hwnd, after: Hwnd, x: i32, y: i32, w: i32, h: i32, flags: u32) -> i32;
    fn GetClientRect(hwnd: Hwnd, rect: *mut Rect) -> i32;
    fn AdjustWindowRectEx(rect: *mut Rect, style: u32, menu: i32, ex_style: u32) -> i32;
    fn ScreenToClient(hwnd: Hwnd, pt: *mut Point) -> i32;
    fn GetSystemMetrics(index: i32) -> i32;
    fn GetKeyState(vk: i32) -> i16;
    fn SetWindowLongPtrW(hwnd: Hwnd, index: i32, value: isize) -> isize;
    fn GetWindowLongPtrW(hwnd: Hwnd, index: i32) -> isize;
    fn LoadCursorW(instance: Hinstance, name: *const u16) -> Hcursor;
    fn SetCapture(hwnd: Hwnd) -> Hwnd;
    fn ReleaseCapture() -> i32;
    fn TrackMouseEvent(event: *mut TrackMouseEvent) -> i32;
    fn SetProcessDPIAware() -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(name: *const u16) -> Hinstance;
    fn GetProcAddress(module: Hinstance, name: *const u8) -> *mut c_void;
}

#[link(name = "gdi32")]
extern "system" {
    fn SetDIBitsToDevice(
        hdc: Hdc,
        x_dest: i32,
        y_dest: i32,
        width: u32,
        height: u32,
        x_src: i32,
        y_src: i32,
        start_scan: u32,
        scan_lines: u32,
        bits: *const c_void,
        info: *const BitmapInfo,
        usage: u32,
    ) -> i32;
    fn GetDeviceCaps(hdc: Hdc, index: i32) -> i32;
}

// ---- constants ------------------------------------------------------------

const CS_HREDRAW: u32 = 0x0002;
const CS_VREDRAW: u32 = 0x0001;
const WS_OVERLAPPEDWINDOW: u32 = 0x00cf_0000;
const SW_SHOW: i32 = 5;
const PM_REMOVE: u32 = 0x0001;
const QS_ALL_INPUT: u32 = 0x04ff;
const SWP_NOZORDER: u32 = 0x0004;
const SWP_NOACTIVATE: u32 = 0x0010;
const GWLP_USERDATA: i32 = -21;
const SM_CXSCREEN: i32 = 0;
const SM_CYSCREEN: i32 = 1;
const LOGPIXELSX: i32 = 88;
const DIB_RGB_COLORS: u32 = 0;
const BI_RGB: u32 = 0;
const IDC_ARROW: usize = 32512;
const TME_LEAVE: u32 = 0x0000_0002;

const WM_CREATE: u32 = 0x0001;
const WM_DESTROY: u32 = 0x0002;
const WM_SIZE: u32 = 0x0005;
const WM_PAINT: u32 = 0x000f;
const WM_CLOSE: u32 = 0x0010;
const WM_QUIT: u32 = 0x0012;
const WM_ERASEBKGND: u32 = 0x0014;
const WM_GETMINMAXINFO: u32 = 0x0024;
const WM_KEYDOWN: u32 = 0x0100;
const WM_KEYUP: u32 = 0x0101;
const WM_CHAR: u32 = 0x0102;
const WM_SYSKEYDOWN: u32 = 0x0104;
const WM_SYSKEYUP: u32 = 0x0105;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
const WM_LBUTTONUP: u32 = 0x0202;
const WM_RBUTTONDOWN: u32 = 0x0204;
const WM_RBUTTONUP: u32 = 0x0205;
const WM_MBUTTONDOWN: u32 = 0x0207;
const WM_MBUTTONUP: u32 = 0x0208;
const WM_MOUSEWHEEL: u32 = 0x020a;
const WM_MOUSEHWHEEL: u32 = 0x020e;
const WM_DPICHANGED: u32 = 0x02e0;
const WM_MOUSELEAVE: u32 = 0x02a3;

const VK_SHIFT: i32 = 0x10;
const VK_CONTROL: i32 = 0x11;
const VK_MENU: i32 = 0x12;
const VK_LWIN: i32 = 0x5b;
const VK_RWIN: i32 = 0x5c;

static CLASS_NAME: [u16; 13] = [b'W' as u16, b'r' as u16, b'a' as u16, b'i' as u16, b't' as u16, b'h' as u16, b'W' as u16, b'i' as u16, b'n' as u16, b'd' as u16, b'o' as u16, b'w' as u16, 0];

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn low_word(v: usize) -> i16 {
    (v & 0xffff) as u16 as i16
}

fn high_word(v: usize) -> i16 {
    ((v >> 16) & 0xffff) as u16 as i16
}

/// The key a virtual-key code stands for, when it is not a character.
fn vk_to_key(vk: u32) -> Option<Key> {
    Some(match vk {
        0x08 => Key::Backspace,
        0x09 => Key::Tab,
        0x0d => Key::Enter,
        0x1b => Key::Escape,
        0x2e => Key::Delete,
        0x25 => Key::Left,
        0x26 => Key::Up,
        0x27 => Key::Right,
        0x28 => Key::Down,
        0x24 => Key::Home,
        0x23 => Key::End,
        0x21 => Key::PageUp,
        0x22 => Key::PageDown,
        0x70..=0x7b => Key::F((vk - 0x70 + 1) as u8),
        _ => return None,
    })
}

/// The key a virtual-key code stands for when Ctrl is held: the shortcuts.
///
/// Letters and digits are not reported from `WM_KEYDOWN` on a plain press
/// (`WM_CHAR` delivers the text they type), but with Ctrl held `WM_CHAR`
/// carries a control code instead of the letter, so the shortcut is taken
/// from the virtual key. Ctrl+Alt is AltGr on most layouts and types a
/// character, which `WM_CHAR` reports, so it is left alone here.
fn vk_to_shortcut(vk: u32, m: Mods) -> Option<Key> {
    if !m.ctrl || m.alt {
        return None;
    }
    Some(Key::Char(match vk {
        0x30..=0x39 => (b'0' + (vk - 0x30) as u8) as char,
        0x41..=0x5a => (b'a' + (vk - 0x41) as u8) as char,
        _ => return None,
    }))
}

/// The key a `WM_CHAR` code unit stands for.
///
/// Only text is reported here. Control codes (Enter, Tab, Backspace,
/// Escape, Delete) are left out on purpose: those keys already arrive as
/// `WM_KEYDOWN` with a virtual-key code, and reporting them again would
/// act on every key press twice.
fn char_to_key(unit: u32) -> Option<Key> {
    match unit {
        0x20..=0xd7ff | 0xe000..=0xfffd | 0x1_0000..=0x10_ffff => Some(Key::Char(char::from_u32(unit)?)),
        _ => None,
    }
}

unsafe fn mods() -> Mods {
    let down = |vk: i32| GetKeyState(vk) as u16 & 0x8000 != 0;
    Mods { shift: down(VK_SHIFT), ctrl: down(VK_CONTROL), alt: down(VK_MENU), meta: down(VK_LWIN) || down(VK_RWIN) }
}

// ---- the window -----------------------------------------------------------

/// Everything the window procedure needs; owned by the `Win32Window` and
/// reached through `GWLP_USERDATA`.
struct State {
    events: VecDeque<InputEvent>,
    frame: Vec<u32>,
    frame_w: u32,
    frame_h: u32,
    width: u32,
    height: u32,
    scale: f32,
    mouse: (f32, f32),
    quit: bool,
    close_reported: bool,
    high_surrogate: Option<u32>,
    tracking: bool,
}

impl State {
    fn new(width: u32, height: u32) -> State {
        State {
            events: VecDeque::new(),
            frame: Vec::new(),
            frame_w: 0,
            frame_h: 0,
            width,
            height,
            scale: 1.0,
            mouse: (-1.0, -1.0),
            quit: false,
            close_reported: false,
            high_surrogate: None,
            tracking: false,
        }
    }

    fn point(&self, x: i32, y: i32) -> (f32, f32) {
        (x as f32 / self.scale, y as f32 / self.scale)
    }

    fn push_mouse(&mut self, l: Lparam, button: MouseButton, down: bool) {
        let (x, y) = self.point(low_word(l as usize) as i32, high_word(l as usize) as i32);
        self.mouse = (x, y);
        self.events.push_back(if down { InputEvent::MouseDown { x, y, button } } else { InputEvent::MouseUp { x, y, button } });
    }

    unsafe fn wheel(&mut self, hwnd: Hwnd, w: Wparam, l: Lparam, vertical: bool) {
        let delta = high_word(w) as f32 / 120.0;
        let mut pt = Point { x: low_word(l as usize) as i32, y: high_word(l as usize) as i32 };
        ScreenToClient(hwnd, &mut pt);
        let (x, y) = self.point(pt.x, pt.y);
        self.mouse = (x, y);
        self.events.push_back(if vertical { InputEvent::Wheel { x, y, dx: 0.0, dy: delta } } else { InputEvent::Wheel { x, y, dx: delta, dy: 0.0 } });
    }

    unsafe fn text(&mut self, w: Wparam, l: Lparam) {
        let unit = w as u32;
        let unit = match (self.high_surrogate.take(), unit) {
            (Some(high), low) if (0xdc00..=0xdfff).contains(&low) => Some(0x1_0000 + ((high - 0xd800) << 10) + (low - 0xdc00)),
            (_, high) if (0xd800..=0xdbff).contains(&high) => {
                self.high_surrogate = Some(high);
                None
            }
            (_, unit) => Some(unit),
        };
        let Some(key) = unit.and_then(char_to_key) else {
            return;
        };
        let m = mods();
        let repeat = (l >> 30) & 1 != 0;
        self.events.push_back(InputEvent::KeyDown { key, mods: m, repeat });
    }

    unsafe fn paint(&self, hwnd: Hwnd) {
        let mut ps: PaintStruct = std::mem::zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        if !hdc.is_null() && !self.frame.is_empty() {
            let (w, h) = (self.frame_w, self.frame_h);
            let info = BitmapInfo {
                header: BitmapInfoHeader {
                    bi_size: size_of::<BitmapInfoHeader>() as u32,
                    bi_width: w as i32,
                    // Negative: the first row of the buffer is the top one.
                    bi_height: -(h as i32),
                    bi_planes: 1,
                    bi_bit_count: 32,
                    bi_compression: BI_RGB,
                    bi_size_image: w * h * 4,
                    bi_x_pels_per_meter: 0,
                    bi_y_pels_per_meter: 0,
                    bi_clr_used: 0,
                    bi_clr_important: 0,
                },
                colors: [0; 3],
            };
            SetDIBitsToDevice(hdc, 0, 0, w, h, 0, 0, 0, h, self.frame.as_ptr() as *const c_void, &info, DIB_RGB_COLORS);
        }
        EndPaint(hwnd, &ps);
    }

    /// Handle one message. `Some` means it was handled.
    unsafe fn on_message(&mut self, hwnd: Hwnd, msg: u32, w: Wparam, l: Lparam) -> Option<Lresult> {
        match msg {
            WM_SIZE => {
                let width = low_word(l as usize).max(0) as u32;
                let height = high_word(l as usize).max(0) as u32;
                if width > 0 && height > 0 && (width != self.width || height != self.height) {
                    self.width = width;
                    self.height = height;
                    self.events.push_back(InputEvent::Resize { width, height, scale: self.scale });
                }
                Some(0)
            }
            WM_DPICHANGED => {
                let dpi = low_word(w).max(96) as f32;
                self.scale = dpi / 96.0;
                if l != 0 {
                    let r = &*(l as *const Rect);
                    SetWindowPos(hwnd, NULL, r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
                }
                let (width, height) = (self.width, self.height);
                self.events.push_back(InputEvent::Resize { width, height, scale: self.scale });
                Some(0)
            }
            WM_GETMINMAXINFO => {
                let info = &mut *(l as *mut MinMaxInfo);
                info.pt_min_track_size = Point { x: (900.0 * self.scale) as i32, y: (640.0 * self.scale) as i32 };
                Some(0)
            }
            WM_PAINT => {
                self.paint(hwnd);
                Some(0)
            }
            // The frame covers the whole client area, so there is nothing
            // to erase; skipping it avoids flicker.
            WM_ERASEBKGND => Some(1),
            WM_CLOSE => {
                self.events.push_back(InputEvent::Close);
                Some(0)
            }
            WM_DESTROY => {
                PostQuitMessage(0);
                Some(0)
            }
            WM_KEYDOWN | WM_SYSKEYDOWN => {
                let repeat = (l >> 30) & 1 != 0;
                let m = mods();
                let key = vk_to_key(w as u32).or_else(|| vk_to_shortcut(w as u32, m));
                if let Some(key) = key {
                    self.events.push_back(InputEvent::KeyDown { key, mods: m, repeat });
                }
                None
            }
            WM_KEYUP | WM_SYSKEYUP => {
                if let Some(key) = vk_to_key(w as u32) {
                    self.events.push_back(InputEvent::KeyUp { key, mods: mods() });
                }
                None
            }
            // `WM_SYSCHAR` (Alt+key) belongs to the system menu; the key
            // itself already arrived as `WM_SYSKEYDOWN`.
            WM_CHAR => {
                self.text(w, l);
                None
            }
            WM_MOUSEMOVE => {
                let (x, y) = self.point(low_word(l as usize) as i32, high_word(l as usize) as i32);
                self.mouse = (x, y);
                self.events.push_back(InputEvent::MouseMove { x, y });
                if !self.tracking {
                    let mut t = TrackMouseEvent { cb_size: size_of::<TrackMouseEvent>() as u32, flags: TME_LEAVE, track: hwnd, hover_time: 0 };
                    self.tracking = TrackMouseEvent(&mut t) != 0;
                }
                Some(0)
            }
            // The pointer left the window: park it outside so nothing stays
            // highlighted.
            WM_MOUSELEAVE => {
                self.tracking = false;
                self.mouse = (-1.0, -1.0);
                self.events.push_back(InputEvent::MouseMove { x: -1.0, y: -1.0 });
                Some(0)
            }
            WM_LBUTTONDOWN | WM_RBUTTONDOWN | WM_MBUTTONDOWN => {
                let button = match msg {
                    WM_LBUTTONDOWN => MouseButton::Left,
                    WM_RBUTTONDOWN => MouseButton::Right,
                    _ => MouseButton::Middle,
                };
                // Keep receiving the pointer until the button is released,
                // even when that happens outside the window.
                SetCapture(hwnd);
                self.push_mouse(l, button, true);
                Some(0)
            }
            WM_LBUTTONUP | WM_RBUTTONUP | WM_MBUTTONUP => {
                let button = match msg {
                    WM_LBUTTONUP => MouseButton::Left,
                    WM_RBUTTONUP => MouseButton::Right,
                    _ => MouseButton::Middle,
                };
                ReleaseCapture();
                self.push_mouse(l, button, false);
                Some(0)
            }
            WM_MOUSEWHEEL => {
                self.wheel(hwnd, w, l, true);
                Some(0)
            }
            WM_MOUSEHWHEEL => {
                self.wheel(hwnd, w, l, false);
                Some(0)
            }
            _ => None,
        }
    }
}

unsafe extern "system" fn wnd_proc(hwnd: Hwnd, msg: u32, w: Wparam, l: Lparam) -> Lresult {
    if msg == WM_CREATE {
        let cs = l as *const CreateStruct;
        if !cs.is_null() {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, (*cs).lp_create_params as isize);
        }
        return 0;
    }
    let state = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut State;
    if !state.is_null() {
        if let Some(r) = (*state).on_message(hwnd, msg, w, l) {
            return r;
        }
    }
    DefWindowProcW(hwnd, msg, w, l)
}

/// Make the process per-monitor DPI aware where the system supports it, so
/// the window stays sharp on a display with a different scaling factor, and
/// system-DPI aware otherwise.
unsafe fn set_dpi_awareness() {
    type SetContext = unsafe extern "system" fn(isize) -> i32;
    let user32 = GetModuleHandleW(wide("user32.dll").as_ptr());
    if !user32.is_null() {
        let f = GetProcAddress(user32, b"SetProcessDpiAwarenessContext\0".as_ptr());
        if !f.is_null() {
            // SAFETY: the address came from `GetProcAddress` for a function
            // with this exact signature; `DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2` is -4.
            let f: SetContext = std::mem::transmute(f);
            if f(-4) != 0 {
                return;
            }
        }
    }
    SetProcessDPIAware();
}

pub struct Win32Window {
    hwnd: Hwnd,
    state: *mut State,
}

impl Win32Window {
    pub fn open(title: &str, width: u32, height: u32) -> Result<Win32Window, String> {
        unsafe {
            set_dpi_awareness();
            let instance = GetModuleHandleW(std::ptr::null());
            let class = WndClassExW {
                cb_size: size_of::<WndClassExW>() as u32,
                style: CS_HREDRAW | CS_VREDRAW,
                lpfn_wnd_proc: Some(wnd_proc),
                cb_cls_extra: 0,
                cb_wnd_extra: 0,
                h_instance: instance,
                h_icon: NULL,
                h_cursor: LoadCursorW(NULL, IDC_ARROW as *const u16),
                hbr_background: NULL,
                lpsz_menu_name: std::ptr::null(),
                lpsz_class_name: CLASS_NAME.as_ptr(),
                h_icon_sm: NULL,
            };
            // Zero means the class was registered before, which is fine.
            RegisterClassExW(&class);

            let (width, height) = (width.max(1) as i32, height.max(1) as i32);
            let mut frame = Rect { left: 0, top: 0, right: width, bottom: height };
            AdjustWindowRectEx(&mut frame, WS_OVERLAPPEDWINDOW, 0, 0);
            let outer_w = frame.right - frame.left;
            let outer_h = frame.bottom - frame.top;
            let x = ((GetSystemMetrics(SM_CXSCREEN) - outer_w) / 2).max(0);
            let y = ((GetSystemMetrics(SM_CYSCREEN) - outer_h) / 2).max(0);

            let state = Box::into_raw(Box::new(State::new(width as u32, height as u32)));
            let title_w = wide(title);
            let hwnd = CreateWindowExW(0, CLASS_NAME.as_ptr(), title_w.as_ptr(), WS_OVERLAPPEDWINDOW, x, y, outer_w, outer_h, NULL, NULL, instance, state as *mut c_void);
            if hwnd.is_null() {
                drop(Box::from_raw(state));
                return Err("CreateWindowExW failed".into());
            }
            let hdc = GetDC(hwnd);
            let dpi = if hdc.is_null() { 96 } else { GetDeviceCaps(hdc, LOGPIXELSX) };
            if !hdc.is_null() {
                ReleaseDC(hwnd, hdc);
            }
            let scale = if dpi > 0 { dpi as f32 / 96.0 } else { 1.0 };
            (*state).scale = scale;
            (*state).events.push_back(InputEvent::Resize { width: width as u32, height: height as u32, scale });
            ShowWindow(hwnd, SW_SHOW);
            UpdateWindow(hwnd);
            Ok(Win32Window { hwnd, state })
        }
    }
}

impl Drop for Win32Window {
    fn drop(&mut self) {
        unsafe {
            SetWindowLongPtrW(self.hwnd, GWLP_USERDATA, 0);
            DestroyWindow(self.hwnd);
            drop(Box::from_raw(self.state));
        }
    }
}

impl Window for Win32Window {
    fn size(&self) -> (u32, u32) {
        unsafe {
            let mut r = Rect::default();
            if GetClientRect(self.hwnd, &mut r) != 0 && r.right > 0 && r.bottom > 0 {
                return (r.right as u32, r.bottom as u32);
            }
        }
        let s = unsafe { &*self.state };
        (s.width, s.height)
    }

    fn scale(&self) -> f32 {
        unsafe { (*self.state).scale }
    }

    fn poll(&mut self) -> Vec<InputEvent> {
        unsafe {
            let mut msg: Msg = std::mem::zeroed();
            while PeekMessageW(&mut msg, NULL, 0, 0, PM_REMOVE) != 0 {
                if msg.message == WM_QUIT {
                    (*self.state).quit = true;
                    continue;
                }
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            let state = &mut *self.state;
            if state.quit && !state.close_reported {
                state.close_reported = true;
                state.events.push_back(InputEvent::Close);
            }
            state.events.drain(..).collect()
        }
    }

    fn wait(&mut self, ms: u32) {
        unsafe {
            if !(*self.state).events.is_empty() {
                return;
            }
            MsgWaitForMultipleObjects(0, std::ptr::null(), 0, ms, QS_ALL_INPUT);
        }
    }

    fn present(&mut self, canvas: &Canvas) {
        let state = unsafe { &mut *self.state };
        let needed = canvas.w as usize * canvas.h as usize;
        if needed == 0 || canvas.px.len() < needed {
            return;
        }
        state.frame.clear();
        state.frame.extend_from_slice(&canvas.px[..needed]);
        state.frame_w = canvas.w;
        state.frame_h = canvas.h;
        unsafe {
            InvalidateRect(self.hwnd, std::ptr::null(), 0);
        }
    }

    fn set_title(&mut self, title: &str) {
        let title_w = wide(title);
        unsafe {
            SetWindowTextW(self.hwnd, title_w.as_ptr());
        }
    }

    fn close(&mut self) {
        unsafe {
            PostMessageW(self.hwnd, WM_CLOSE, 0, 0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_keys_become_keys() {
        assert_eq!(vk_to_key(0x0d), Some(Key::Enter));
        assert_eq!(vk_to_key(0x25), Some(Key::Left));
        assert_eq!(vk_to_key(0x7b), Some(Key::F(12)));
        assert_eq!(vk_to_key(0x70), Some(Key::F(1)));
        assert_eq!(vk_to_key(b'A' as u32), None);
    }

    #[test]
    fn characters_become_keys() {
        assert_eq!(char_to_key('a' as u32), Some(Key::Char('a')));
        assert_eq!(char_to_key(0xe9), Some(Key::Char('é')));
        assert_eq!(char_to_key(0x1f600), Some(Key::Char('😀')));
        // Control codes arrive as virtual keys instead (see vk_to_key).
        assert_eq!(char_to_key(0x0d), None);
        assert_eq!(char_to_key(0x09), None);
        assert_eq!(char_to_key(0x08), None);
        assert_eq!(char_to_key(0x1b), None);
        assert_eq!(char_to_key(0x7f), None);
        assert_eq!(char_to_key(0xd800), None);
    }

    #[test]
    fn ctrl_shortcuts_come_from_virtual_keys() {
        let ctrl = Mods { ctrl: true, ..Default::default() };
        let altgr = Mods { ctrl: true, alt: true, ..Default::default() };
        let plain = Mods::default();
        assert_eq!(vk_to_shortcut(b'Q' as u32, ctrl), Some(Key::Char('q')));
        assert_eq!(vk_to_shortcut(0x31, ctrl), Some(Key::Char('1')));
        assert_eq!(vk_to_shortcut(0x36, ctrl), Some(Key::Char('6')));
        assert_eq!(vk_to_shortcut(b'Q' as u32, plain), None);
        assert_eq!(vk_to_shortcut(b'Q' as u32, altgr), None);
        assert_eq!(vk_to_shortcut(0x10, ctrl), None);
        assert_eq!(vk_to_shortcut(0x2e, ctrl), None);
    }

    #[test]
    fn words_and_surrogates_are_decoded() {
        assert_eq!(low_word(0x1234_5678), 0x5678);
        assert_eq!(high_word(0x1234_5678), 0x1234);
        assert_eq!(low_word(0x0000_ffff), -1);
        assert_eq!(wide("hi"), vec![b'h' as u16, b'i' as u16, 0]);
        assert_eq!(CLASS_NAME.len(), "WraithWindow".len() + 1);
    }

    #[test]
    fn struct_layouts_match_the_api() {
        assert_eq!(size_of::<BitmapInfoHeader>(), 40);
        assert_eq!(size_of::<TrackMouseEvent>(), if size_of::<usize>() == 8 { 24 } else { 16 });
        assert_eq!(size_of::<Msg>(), if size_of::<usize>() == 8 { 48 } else { 28 });
        assert_eq!(size_of::<PaintStruct>(), if size_of::<usize>() == 8 { 72 } else { 64 });
        assert_eq!(size_of::<WndClassExW>(), if size_of::<usize>() == 8 { 80 } else { 48 });
    }
}
