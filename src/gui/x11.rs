//! X11 window that speaks the core X protocol directly over a socket.
//!
//! There is no Xlib here and nothing to link against: the client half of
//! the protocol is a handful of fixed-layout requests, so the connection is
//! opened with the standard library, the window is created with
//! `CreateWindow`, and every frame goes out as `PutImage` requests.

use super::canvas::Canvas;
use super::input::{InputEvent, Key, Mods, MouseButton};
use super::window::Window;
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

// ---- protocol constants ---------------------------------------------------

const OP_CREATE_WINDOW: u8 = 1;
const OP_MAP_WINDOW: u8 = 8;
const OP_INTERN_ATOM: u8 = 16;
const OP_CHANGE_PROPERTY: u8 = 18;
const OP_CREATE_GC: u8 = 55;
const OP_PUT_IMAGE: u8 = 72;
const OP_GET_KEYBOARD_MAPPING: u8 = 101;

const CW_BACK_PIXEL: u32 = 0x2;
const CW_BORDER_PIXEL: u32 = 0x8;
const CW_EVENT_MASK: u32 = 0x800;
const GC_GRAPHICS_EXPOSURES: u32 = 0x1_0000;

const EV_KEY_PRESS: u8 = 2;
const EV_KEY_RELEASE: u8 = 3;
const EV_BUTTON_PRESS: u8 = 4;
const EV_BUTTON_RELEASE: u8 = 5;
const EV_MOTION: u8 = 6;
const EV_FOCUS_IN: u8 = 9;
const EV_FOCUS_OUT: u8 = 10;
const EV_EXPOSE: u8 = 12;
const EV_CONFIGURE: u8 = 22;
const EV_CLIENT_MESSAGE: u8 = 33;
const EV_MAPPING: u8 = 34;

const EVENT_MASK: u32 = 0x1 | 0x2 | 0x4 | 0x8 | 0x40 | 0x8000 | 0x2_0000 | 0x20_0000;

const ATOM_WM_NAME: u32 = 39;
const ATOM_WM_NORMAL_HINTS: u32 = 40;
const ATOM_WM_SIZE_HINTS: u32 = 41;
const ATOM_WM_CLASS: u32 = 67;
const ATOM_STRING: u32 = 31;
const ATOM_ATOM: u32 = 4;

const STATE_SHIFT: u16 = 0x1;
const STATE_LOCK: u16 = 0x2;
const STATE_CTRL: u16 = 0x4;
const STATE_ALT: u16 = 0x8;
const STATE_MOD2: u16 = 0x10;
const STATE_SUPER: u16 = 0x40;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

// ---- the socket -----------------------------------------------------------

trait Stream: Read + Write {
    fn set_timeout(&mut self, d: Option<Duration>) -> io::Result<()>;
    fn set_nonblocking(&mut self, on: bool) -> io::Result<()>;
}

impl Stream for UnixStream {
    fn set_timeout(&mut self, d: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(d)
    }
    fn set_nonblocking(&mut self, on: bool) -> io::Result<()> {
        UnixStream::set_nonblocking(self, on)
    }
}

impl Stream for TcpStream {
    fn set_timeout(&mut self, d: Option<Duration>) -> io::Result<()> {
        self.set_read_timeout(d)
    }
    fn set_nonblocking(&mut self, on: bool) -> io::Result<()> {
        TcpStream::set_nonblocking(self, on)
    }
}

// ---- connecting -----------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
enum Target {
    /// A socket in the file system.
    Unix(PathBuf),
    /// A Linux abstract-namespace socket.
    Abstract(String),
    /// A server on the network.
    Tcp(String, u16),
}

/// Split a `DISPLAY` value such as `:0`, `unix:1.0` or `host:2`.
fn parse_display(display: &str) -> Result<(Target, u16), String> {
    let d = display.trim();
    if d.is_empty() {
        return Err("DISPLAY is not set".into());
    }
    let (host, rest) = d
        .rsplit_once(':')
        .ok_or_else(|| format!("malformed DISPLAY {:?}", display))?;
    let number: u16 = rest
        .split('.')
        .next()
        .unwrap_or("")
        .parse()
        .map_err(|_| format!("malformed display number in {:?}", display))?;
    if host.is_empty() || host == "unix" {
        Ok((Target::Unix(PathBuf::from(format!("/tmp/.X11-unix/X{}", number))), number))
    } else {
        Ok((Target::Tcp(host.to_string(), 6000u16.saturating_add(number)), number))
    }
}

fn connect(target: &Target) -> Result<Box<dyn Stream>, String> {
    match target {
        Target::Unix(path) => UnixStream::connect(path)
            .map(|s| Box::new(s) as Box<dyn Stream>)
            .map_err(|e| format!("cannot connect to the X server at {}: {}", path.display(), e)),
        Target::Abstract(name) => {
            #[cfg(target_os = "linux")]
            {
                use std::os::linux::net::SocketAddrExt;
                let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())
                    .map_err(|e| format!("bad socket name {}: {}", name, e))?;
                UnixStream::connect_addr(&addr)
                    .map(|s| Box::new(s) as Box<dyn Stream>)
                    .map_err(|e| format!("cannot connect to the X server at {}: {}", name, e))
            }
            #[cfg(not(target_os = "linux"))]
            {
                Err("abstract sockets are not available on this system".into())
            }
        }
        Target::Tcp(host, port) => TcpStream::connect((host.as_str(), *port))
            .map(|s| Box::new(s) as Box<dyn Stream>)
            .map_err(|e| format!("cannot connect to the X server at {}:{}: {}", host, port, e)),
    }
}

/// One entry of an `.Xauthority` file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XAuthEntry {
    pub family: u16,
    pub address: Vec<u8>,
    pub number: Vec<u8>,
    pub name: Vec<u8>,
    pub data: Vec<u8>,
}

/// Read every entry of an `.Xauthority` file. Each entry is a two-byte
/// family followed by four length-prefixed fields.
fn parse_xauthority(bytes: &[u8]) -> Vec<XAuthEntry> {
    fn field(b: &[u8], at: &mut usize) -> Option<Vec<u8>> {
        if *at + 2 > b.len() {
            return None;
        }
        let n = u16::from_be_bytes([b[*at], b[*at + 1]]) as usize;
        *at += 2;
        if *at + n > b.len() {
            return None;
        }
        let v = b[*at..*at + n].to_vec();
        *at += n;
        Some(v)
    }
    let mut out = Vec::new();
    let mut at = 0;
    while at + 2 <= bytes.len() {
        let family = u16::from_be_bytes([bytes[at], bytes[at + 1]]);
        at += 2;
        let e = (|| {
            Some(XAuthEntry {
                family,
                address: field(bytes, &mut at)?,
                number: field(bytes, &mut at)?,
                name: field(bytes, &mut at)?,
                data: field(bytes, &mut at)?,
            })
        })();
        match e {
            Some(e) => out.push(e),
            None => break,
        }
    }
    out
}

/// The credentials to offer the server: a MIT-MAGIC-COOKIE-1 for this
/// display, preferring an entry for this host.
fn find_auth(entries: &[XAuthEntry], number: u16, host: &str, local: &str) -> Option<(String, Vec<u8>)> {
    let wanted = number.to_string();
    let mut best: Option<(u8, &XAuthEntry)> = None;
    for e in entries {
        if e.name != b"MIT-MAGIC-COOKIE-1" || e.number != wanted.as_bytes() || e.data.is_empty() {
            continue;
        }
        let rank = match e.family {
            65535 => 2,
            256 if e.address == local.as_bytes() => 3,
            0 if host != "" && e.address == host.as_bytes() => 2,
            _ => 1,
        };
        if best.map(|(r, _)| rank > r).unwrap_or(true) {
            best = Some((rank, e));
        }
    }
    best.map(|(_, e)| (String::from_utf8_lossy(&e.name).into_owned(), e.data.clone()))
}

fn load_auth(number: u16, host: &str) -> Option<(String, Vec<u8>)> {
    let path = std::env::var_os("XAUTHORITY")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".Xauthority")))?;
    let bytes = std::fs::read(path).ok()?;
    let local = std::fs::read_to_string("/proc/sys/kernel/hostname")
        .map(|h| h.trim().to_string())
        .unwrap_or_default();
    find_auth(&parse_xauthority(&bytes), number, host, &local)
}

// ---- setup ----------------------------------------------------------------

#[derive(Debug, Clone)]
struct Setup {
    id_base: u32,
    id_mask: u32,
    /// Largest request, in four-byte units.
    max_request: u32,
    lsb_first: bool,
    min_keycode: u8,
    max_keycode: u8,
    root: u32,
    root_visual: u32,
    root_depth: u8,
    red: (u32, u32),
    green: (u32, u32),
    blue: (u32, u32),
    screen_w: u16,
    screen_h: u16,
}

fn pad4(n: usize) -> usize {
    (n + 3) & !3
}

fn u16_at(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn u32_at(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

/// Where a channel sits in a pixel: (shift, bits).
fn channel(mask: u32) -> (u32, u32) {
    (mask.trailing_zeros(), mask.count_ones())
}

impl Setup {
    fn parse(body: &[u8]) -> Result<Setup, String> {
        if body.len() < 32 {
            return Err("the X server sent a truncated setup".into());
        }
        let vendor_len = u16_at(body, 16) as usize;
        let formats = body[21] as usize;
        let screens = body[20] as usize;
        let mut at = 32 + pad4(vendor_len);
        if body.len() < at + formats * 8 {
            return Err("the X server sent a truncated setup".into());
        }
        if screens == 0 || body.len() < at + formats * 8 + 40 {
            return Err("the X server offers no screen".into());
        }
        let s = &body[at + formats * 8..at + formats * 8 + 40];
        let root_depth = s[38];
        let mut bits_per_pixel = 0;
        for i in 0..formats {
            let f = &body[at + i * 8..at + i * 8 + 8];
            if f[0] == root_depth {
                bits_per_pixel = f[1];
            }
        }
        at += formats * 8;
        let root_visual = u32_at(s, 32);
        let depths = s[39] as usize;
        let mut masks = (0xff0000u32, 0xff00u32, 0xffu32);
        let mut dat = at + 40;
        'search: for _ in 0..depths {
            if body.len() < dat + 8 {
                break;
            }
            let visuals = u16_at(body, dat + 2) as usize;
            dat += 8;
            for v in 0..visuals {
                let o = dat + v * 24;
                if body.len() < o + 24 {
                    break 'search;
                }
                if u32_at(body, o) == root_visual {
                    masks = (u32_at(body, o + 8), u32_at(body, o + 12), u32_at(body, o + 16));
                    break 'search;
                }
            }
            dat += visuals * 24;
        }
        if bits_per_pixel != 32 {
            return Err(format!("unsupported pixel format: {} bits per pixel at depth {}", bits_per_pixel, root_depth));
        }
        Ok(Setup {
            id_base: u32_at(body, 4),
            id_mask: u32_at(body, 8),
            max_request: u16_at(body, 18) as u32,
            lsb_first: body[22] == 0,
            min_keycode: body[26],
            max_keycode: body[27],
            root: u32_at(s, 0),
            root_visual,
            root_depth,
            red: channel(masks.0),
            green: channel(masks.1),
            blue: channel(masks.2),
            screen_w: u16_at(s, 20),
            screen_h: u16_at(s, 22),
        })
    }

    fn pack(&self, argb: u32) -> u32 {
        fn put(v: u32, (shift, bits): (u32, u32)) -> u32 {
            let c = if bits >= 8 { v << (bits - 8) } else { v >> (8 - bits) };
            (c & ((1u32 << bits) - 1).max(0)) << shift
        }
        put((argb >> 16) & 0xff, self.red) | put((argb >> 8) & 0xff, self.green) | put(argb & 0xff, self.blue)
    }
}

// ---- the keyboard ---------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct Keymap {
    first: u8,
    per: usize,
    syms: Vec<u32>,
}

impl Keymap {
    fn syms(&self, keycode: u8) -> &[u32] {
        if self.per == 0 || keycode < self.first {
            return &[];
        }
        let row = (keycode - self.first) as usize;
        let start = row * self.per;
        if start + self.per > self.syms.len() {
            return &[];
        }
        &self.syms[start..start + self.per]
    }

    /// The key a keycode produces in the given modifier state.
    fn key(&self, keycode: u8, state: u16) -> Option<Key> {
        let syms = self.syms(keycode);
        let base = *syms.first()?;
        let second = syms.get(1).copied().unwrap_or(0);
        let shift = state & STATE_SHIFT != 0;
        let caps = state & STATE_LOCK != 0;
        let numlock = state & STATE_MOD2 != 0;
        let keypad = (0xff80..=0xffbd).contains(&base);
        let mut sym = if keypad && numlock && keysym_to_key(second).is_some() {
            second
        } else if shift && second != 0 {
            second
        } else if shift && (0x61..=0x7a).contains(&base) {
            base - 0x20
        } else {
            base
        };
        if keypad && numlock && (0x30..=0x39).contains(&sym) && shift {
            sym = base;
        }
        match keysym_to_key(sym)? {
            Key::Char(c) if caps && c.is_ascii_alphabetic() => Some(Key::Char(if c.is_ascii_uppercase() { c.to_ascii_lowercase() } else { c.to_ascii_uppercase() })),
            other => Some(other),
        }
    }
}

/// Turn an X keysym into a key, if it means anything to the application.
fn keysym_to_key(sym: u32) -> Option<Key> {
    Some(match sym {
        0 => return None,
        0x20..=0x7e => Key::Char(sym as u8 as char),
        0xa0..=0xff => Key::Char(char::from_u32(sym)?),
        0x0100_0000..=0x0110_ffff => Key::Char(char::from_u32(sym & 0x1f_ffff)?),
        0xff0d | 0xff8d => Key::Enter,
        0xff1b => Key::Escape,
        0xff08 => Key::Backspace,
        0xff09 | 0xfe20 => Key::Tab,
        0xffff => Key::Delete,
        0xff51 => Key::Left,
        0xff52 => Key::Up,
        0xff53 => Key::Right,
        0xff54 => Key::Down,
        0xff50 => Key::Home,
        0xff57 => Key::End,
        0xff55 => Key::PageUp,
        0xff56 => Key::PageDown,
        0xffbe..=0xffc9 => Key::F((sym - 0xffbe + 1) as u8),
        0xffb0..=0xffb9 => Key::Char((b'0' + (sym - 0xffb0) as u8) as char),
        0xffae => Key::Char('.'),
        0xffab => Key::Char('+'),
        0xffad => Key::Char('-'),
        0xffaa => Key::Char('*'),
        0xffaf => Key::Char('/'),
        _ => return None,
    })
}

fn mods_of(state: u16) -> Mods {
    Mods {
        shift: state & STATE_SHIFT != 0,
        ctrl: state & STATE_CTRL != 0,
        alt: state & STATE_ALT != 0,
        meta: state & STATE_SUPER != 0,
    }
}

// ---- the window -----------------------------------------------------------

pub struct X11Window {
    stream: Box<dyn Stream>,
    setup: Setup,
    win: u32,
    gc: u32,
    next_id: u32,
    inbuf: Vec<u8>,
    events: VecDeque<InputEvent>,
    width: u32,
    height: u32,
    keymap: Keymap,
    mapping_dirty: bool,
    wm_protocols: u32,
    wm_delete: u32,
    net_wm_name: u32,
    utf8_string: u32,
    last_release: Option<(u8, u32)>,
    closed: bool,
    close_reported: bool,
    timeout: Duration,
}

impl X11Window {
    /// Open a window on the display named by `DISPLAY`.
    pub fn open(title: &str, width: u32, height: u32) -> Result<X11Window, String> {
        let display = std::env::var("DISPLAY").unwrap_or_default();
        let (target, number) = parse_display(&display)?;
        let host = match &target {
            Target::Tcp(h, _) => h.clone(),
            _ => String::new(),
        };
        let auth = load_auth(number, &host);
        let mut last = String::new();
        let mut stream = None;
        for candidate in fallbacks(&target) {
            match connect(&candidate) {
                Ok(s) => {
                    stream = Some(s);
                    break;
                }
                Err(e) => last = e,
            }
        }
        let stream = stream.ok_or(last)?;
        X11Window::start(stream, auth, title, width, height)
    }

    /// Open a window on a server listening on `path`. `auth` is the
    /// credential to offer. The tests use this to reach a server of their
    /// own.
    #[cfg(test)]
    pub fn open_at(path: &std::path::Path, auth: Option<(&str, &[u8])>, title: &str, width: u32, height: u32) -> Result<X11Window, String> {
        let stream = connect(&Target::Unix(path.to_path_buf()))?;
        let auth = auth.map(|(n, d)| (n.to_string(), d.to_vec()));
        X11Window::start(stream, auth, title, width, height)
    }

    /// Whether `DISPLAY` names a server that can be reached.
    pub fn display_available() -> bool {
        let display = std::env::var("DISPLAY").unwrap_or_default();
        let Ok((target, _)) = parse_display(&display) else {
            return false;
        };
        match &target {
            Target::Tcp(host, port) => {
                use std::net::ToSocketAddrs;
                match (host.as_str(), *port).to_socket_addrs() {
                    Ok(mut addrs) => addrs.any(|a| TcpStream::connect_timeout(&a, Duration::from_millis(300)).is_ok()),
                    Err(_) => false,
                }
            }
            other => fallbacks(other).iter().any(|t| match t {
                Target::Unix(p) => p.exists(),
                other => connect(other).is_ok(),
            }),
        }
    }

    fn start(mut stream: Box<dyn Stream>, auth: Option<(String, Vec<u8>)>, title: &str, width: u32, height: u32) -> Result<X11Window, String> {
        stream.set_nonblocking(false).map_err(|e| e.to_string())?;
        stream.set_timeout(Some(HANDSHAKE_TIMEOUT)).map_err(|e| e.to_string())?;
        let (name, data) = auth.unwrap_or_default();
        let mut req = Vec::with_capacity(12 + pad4(name.len()) + pad4(data.len()));
        req.extend_from_slice(&[b'l', 0]);
        req.extend_from_slice(&11u16.to_le_bytes());
        req.extend_from_slice(&0u16.to_le_bytes());
        req.extend_from_slice(&(name.len() as u16).to_le_bytes());
        req.extend_from_slice(&(data.len() as u16).to_le_bytes());
        req.extend_from_slice(&[0, 0]);
        req.extend_from_slice(name.as_bytes());
        req.resize(12 + pad4(name.len()), 0);
        req.extend_from_slice(&data);
        req.resize(12 + pad4(name.len()) + pad4(data.len()), 0);
        stream.write_all(&req).map_err(|e| format!("cannot greet the X server: {}", e))?;
        stream.flush().map_err(|e| format!("cannot greet the X server: {}", e))?;

        let mut head = [0u8; 8];
        read_all(&mut stream, &mut head).map_err(|e| format!("no reply from the X server: {}", e))?;
        let extra = u16_at(&head, 6) as usize * 4;
        let mut body = vec![0u8; extra];
        read_all(&mut stream, &mut body).map_err(|e| format!("no reply from the X server: {}", e))?;
        match head[0] {
            1 => {}
            0 => return Err(format!("the X server refused the connection: {}", String::from_utf8_lossy(&body).trim())),
            2 => return Err("the X server requires authentication this client cannot provide".into()),
            other => return Err(format!("the X server answered the connection with code {}", other)),
        }
        let setup = Setup::parse(&body)?;

        let mut w = X11Window {
            stream,
            setup,
            win: 0,
            gc: 0,
            next_id: 0,
            inbuf: Vec::new(),
            events: VecDeque::new(),
            width: width.max(1),
            height: height.max(1),
            keymap: Keymap::default(),
            mapping_dirty: false,
            wm_protocols: 0,
            wm_delete: 0,
            net_wm_name: 0,
            utf8_string: 0,
            last_release: None,
            closed: false,
            close_reported: false,
            timeout: HANDSHAKE_TIMEOUT,
        };
        w.win = w.new_id();
        w.gc = w.new_id();
        w.utf8_string = w.intern_atom("UTF8_STRING")?;
        w.net_wm_name = w.intern_atom("_NET_WM_NAME")?;
        w.wm_protocols = w.intern_atom("WM_PROTOCOLS")?;
        w.wm_delete = w.intern_atom("WM_DELETE_WINDOW")?;
        w.load_keymap()?;
        w.create_window(width.max(1), height.max(1))?;
        w.set_title(title);
        Ok(w)
    }

    fn new_id(&mut self) -> u32 {
        self.next_id += 1;
        self.setup.id_base | (self.next_id & self.setup.id_mask)
    }

    /// Send one request. A failed write means the server is gone.
    fn send(&mut self, req: &[u8]) {
        if self.closed {
            return;
        }
        let _ = self.stream.set_nonblocking(false);
        let _ = self.stream.set_timeout(Some(HANDSHAKE_TIMEOUT));
        if self.stream.write_all(req).and_then(|_| self.stream.flush()).is_err() {
            self.closed = true;
        }
    }

    /// Read whatever is available. With `blocking` the read waits up to
    /// `self.timeout`; without it, it returns at once.
    fn fill(&mut self, blocking: bool) -> io::Result<usize> {
        if blocking {
            self.stream.set_nonblocking(false)?;
            self.stream.set_timeout(Some(self.timeout))?;
        } else {
            self.stream.set_nonblocking(true)?;
        }
        let mut tmp = [0u8; 16384];
        let n = match self.stream.read(&mut tmp) {
            Ok(0) => {
                self.closed = true;
                0
            }
            Ok(n) => n,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => 0,
            Err(e) => return Err(e),
        };
        self.inbuf.extend_from_slice(&tmp[..n]);
        Ok(n)
    }

    /// The reply to the request just sent; events that arrive first are
    /// queued.
    fn reply(&mut self, what: &str) -> Result<Vec<u8>, String> {
        self.timeout = HANDSHAKE_TIMEOUT;
        for _ in 0..1024 {
            while self.inbuf.len() < 32 {
                if self.closed {
                    return Err(format!("the X server closed the connection during {}", what));
                }
                self.fill(true).map_err(|e| format!("no reply to {}: {}", what, e))?;
            }
            let head: Vec<u8> = self.inbuf.drain(..32).collect();
            match head[0] {
                0 => return Err(format!("the X server rejected {} (error {})", what, head[1])),
                1 => {
                    let extra = u32_at(&head, 4) as usize * 4;
                    while self.inbuf.len() < extra {
                        if self.closed {
                            return Err(format!("the X server closed the connection during {}", what));
                        }
                        self.fill(true).map_err(|e| format!("no reply to {}: {}", what, e))?;
                    }
                    let mut full = head;
                    full.extend_from_slice(&self.inbuf[..extra]);
                    self.inbuf.drain(..extra);
                    return Ok(full);
                }
                _ => self.decode(&head),
            }
        }
        Err(format!("the X server did not answer {}", what))
    }

    fn intern_atom(&mut self, name: &str) -> Result<u32, String> {
        let mut req = vec![OP_INTERN_ATOM, 0, 0, 0, 0, 0, 0, 0];
        req[4..6].copy_from_slice(&(name.len() as u16).to_le_bytes());
        req.extend_from_slice(name.as_bytes());
        req.resize(8 + pad4(name.len()), 0);
        let len = (req.len() / 4) as u16;
        req[2..4].copy_from_slice(&len.to_le_bytes());
        self.send(&req);
        let reply = self.reply(&format!("InternAtom({})", name))?;
        Ok(u32_at(&reply, 8))
    }

    fn change_property(&mut self, property: u32, ty: u32, format: u8, data: &[u8]) {
        let mut req = Vec::with_capacity(24 + pad4(data.len()));
        req.push(OP_CHANGE_PROPERTY);
        req.push(0);
        req.extend_from_slice(&[0, 0]);
        req.extend_from_slice(&self.win.to_le_bytes());
        req.extend_from_slice(&property.to_le_bytes());
        req.extend_from_slice(&ty.to_le_bytes());
        req.push(format);
        req.extend_from_slice(&[0, 0, 0]);
        req.extend_from_slice(&((data.len() / (format as usize / 8)) as u32).to_le_bytes());
        req.extend_from_slice(data);
        req.resize(24 + pad4(data.len()), 0);
        let len = (req.len() / 4) as u16;
        req[2..4].copy_from_slice(&len.to_le_bytes());
        self.send(&req);
    }

    fn load_keymap(&mut self) -> Result<(), String> {
        let first = self.setup.min_keycode;
        let count = self.setup.max_keycode.saturating_sub(first).saturating_add(1);
        let req = [OP_GET_KEYBOARD_MAPPING, 0, 2, 0, first, count, 0, 0];
        self.send(&req);
        let reply = self.reply("GetKeyboardMapping")?;
        let per = reply[1] as usize;
        let n = (reply.len().saturating_sub(32)) / 4;
        let syms = (0..n).map(|i| u32_at(&reply, 32 + i * 4)).collect();
        self.keymap = Keymap { first, per, syms };
        self.mapping_dirty = false;
        Ok(())
    }

    fn create_window(&mut self, width: u32, height: u32) -> Result<(), String> {
        let (w, h) = (width.min(u16::MAX as u32) as u16, height.min(u16::MAX as u32) as u16);
        let x = ((self.setup.screen_w as i32 - w as i32) / 2).max(0) as u16;
        let y = ((self.setup.screen_h as i32 - h as i32) / 2).max(0) as u16;
        let mut req = Vec::with_capacity(48);
        req.push(OP_CREATE_WINDOW);
        req.push(self.setup.root_depth);
        req.extend_from_slice(&11u16.to_le_bytes());
        req.extend_from_slice(&self.win.to_le_bytes());
        req.extend_from_slice(&self.setup.root.to_le_bytes());
        req.extend_from_slice(&x.to_le_bytes());
        req.extend_from_slice(&y.to_le_bytes());
        req.extend_from_slice(&w.to_le_bytes());
        req.extend_from_slice(&h.to_le_bytes());
        req.extend_from_slice(&0u16.to_le_bytes());
        req.extend_from_slice(&1u16.to_le_bytes());
        req.extend_from_slice(&self.setup.root_visual.to_le_bytes());
        req.extend_from_slice(&(CW_BACK_PIXEL | CW_BORDER_PIXEL | CW_EVENT_MASK).to_le_bytes());
        req.extend_from_slice(&0u32.to_le_bytes());
        req.extend_from_slice(&0u32.to_le_bytes());
        req.extend_from_slice(&EVENT_MASK.to_le_bytes());
        self.send(&req);

        let mut gc = Vec::with_capacity(20);
        gc.push(OP_CREATE_GC);
        gc.push(0);
        gc.extend_from_slice(&5u16.to_le_bytes());
        gc.extend_from_slice(&self.gc.to_le_bytes());
        gc.extend_from_slice(&self.win.to_le_bytes());
        gc.extend_from_slice(&GC_GRAPHICS_EXPOSURES.to_le_bytes());
        gc.extend_from_slice(&0u32.to_le_bytes());
        self.send(&gc);

        // Tell the window manager how it may close the window.
        self.change_property(self.wm_protocols, ATOM_ATOM, 32, &self.wm_delete.to_le_bytes());
        self.change_property(ATOM_WM_CLASS, ATOM_STRING, 8, b"wraith\0Wraith\0");
        // PMinSize: nothing smaller than this is usable.
        let mut hints = [0u32; 18];
        hints[0] = 1 << 4;
        hints[4] = 900;
        hints[5] = 600;
        let mut bytes = Vec::with_capacity(72);
        for v in hints {
            bytes.extend_from_slice(&v.to_le_bytes());
        }
        self.change_property(ATOM_WM_NORMAL_HINTS, ATOM_WM_SIZE_HINTS, 32, &bytes);

        let mut m = Vec::with_capacity(8);
        m.push(OP_MAP_WINDOW);
        m.push(0);
        m.extend_from_slice(&2u16.to_le_bytes());
        m.extend_from_slice(&self.win.to_le_bytes());
        self.send(&m);
        Ok(())
    }

    fn decode(&mut self, ev: &[u8]) {
        let code = ev[0];
        let time = u32_at(ev, 4);
        match code {
            EV_KEY_PRESS | EV_KEY_RELEASE => {
                let keycode = ev[1];
                let state = u16_at(ev, 28);
                let Some(key) = self.keymap.key(keycode, state) else {
                    return;
                };
                let mods = mods_of(state);
                if code == EV_KEY_PRESS {
                    let repeat = self.last_release == Some((keycode, time));
                    self.last_release = None;
                    self.events.push_back(InputEvent::KeyDown { key, mods, repeat });
                } else {
                    self.last_release = Some((keycode, time));
                    self.events.push_back(InputEvent::KeyUp { key, mods });
                }
            }
            EV_BUTTON_PRESS | EV_BUTTON_RELEASE => {
                let x = u16_at(ev, 24) as i16 as f32;
                let y = u16_at(ev, 26) as i16 as f32;
                let down = code == EV_BUTTON_PRESS;
                match ev[1] {
                    1 => self.events.push_back(if down { InputEvent::MouseDown { x, y, button: MouseButton::Left } } else { InputEvent::MouseUp { x, y, button: MouseButton::Left } }),
                    2 => self.events.push_back(if down { InputEvent::MouseDown { x, y, button: MouseButton::Middle } } else { InputEvent::MouseUp { x, y, button: MouseButton::Middle } }),
                    3 => self.events.push_back(if down { InputEvent::MouseDown { x, y, button: MouseButton::Right } } else { InputEvent::MouseUp { x, y, button: MouseButton::Right } }),
                    4 if down => self.events.push_back(InputEvent::Wheel { x, y, dx: 0.0, dy: 1.0 }),
                    5 if down => self.events.push_back(InputEvent::Wheel { x, y, dx: 0.0, dy: -1.0 }),
                    6 if down => self.events.push_back(InputEvent::Wheel { x, y, dx: -1.0, dy: 0.0 }),
                    7 if down => self.events.push_back(InputEvent::Wheel { x, y, dx: 1.0, dy: 0.0 }),
                    _ => {}
                }
            }
            EV_MOTION => {
                let x = u16_at(ev, 24) as i16 as f32;
                let y = u16_at(ev, 26) as i16 as f32;
                self.events.push_back(InputEvent::MouseMove { x, y });
            }
            EV_FOCUS_IN => self.events.push_back(InputEvent::Focus(true)),
            EV_FOCUS_OUT => self.events.push_back(InputEvent::Focus(false)),
            EV_EXPOSE => {
                let (w, h) = (self.width, self.height);
                self.events.push_back(InputEvent::Resize { width: w, height: h, scale: 1.0 });
            }
            EV_CONFIGURE => {
                let w = u16_at(ev, 20) as u32;
                let h = u16_at(ev, 22) as u32;
                if w > 0 && h > 0 && (w != self.width || h != self.height) {
                    self.width = w;
                    self.height = h;
                    self.events.push_back(InputEvent::Resize { width: w, height: h, scale: 1.0 });
                }
            }
            EV_CLIENT_MESSAGE => {
                if u32_at(ev, 8) == self.wm_protocols && u32_at(ev, 12) == self.wm_delete {
                    self.events.push_back(InputEvent::Close);
                }
            }
            EV_MAPPING => self.mapping_dirty = true,
            0 => crate::core::log::warn(&format!("x11: the server reported error {} for request {}", ev[1], ev[10])),
            _ => {}
        }
    }

    fn drain_events(&mut self) {
        while self.inbuf.len() >= 32 {
            let mut ev = [0u8; 32];
            ev.copy_from_slice(&self.inbuf[..32]);
            self.inbuf.drain(..32);
            self.decode(&ev);
        }
        if self.mapping_dirty {
            let _ = self.load_keymap();
        }
    }
}

/// The places a local display may be listening, in the order to try.
fn fallbacks(target: &Target) -> Vec<Target> {
    match target {
        Target::Unix(p) => {
            let mut v = vec![Target::Unix(p.clone())];
            if let Some(name) = p.file_name().and_then(|n| n.to_str()) {
                v.push(Target::Abstract(format!("/tmp/.X11-unix/{}", name)));
            }
            v
        }
        other => vec![other.clone()],
    }
}

fn read_all(stream: &mut Box<dyn Stream>, buf: &mut [u8]) -> io::Result<()> {
    let mut got = 0;
    while got < buf.len() {
        match stream.read(&mut buf[got..]) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the X server closed the connection")),
            Ok(n) => got += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

impl Window for X11Window {
    fn size(&self) -> (u32, u32) {
        (self.width, self.height)
    }

    fn scale(&self) -> f32 {
        1.0
    }

    fn poll(&mut self) -> Vec<InputEvent> {
        while !self.closed {
            match self.fill(false) {
                Ok(0) => break,
                Ok(_) => {}
                Err(_) => {
                    self.closed = true;
                    break;
                }
            }
        }
        self.drain_events();
        if self.closed && !self.close_reported {
            self.close_reported = true;
            self.events.push_back(InputEvent::Close);
        }
        self.events.drain(..).collect()
    }

    fn wait(&mut self, ms: u32) {
        if !self.inbuf.is_empty() || self.closed {
            return;
        }
        self.timeout = Duration::from_millis(ms.max(1) as u64);
        let _ = self.fill(true);
    }

    fn present(&mut self, canvas: &Canvas) {
        if self.closed || canvas.w == 0 || canvas.h == 0 || canvas.px.len() < (canvas.w as usize * canvas.h as usize) {
            return;
        }
        let w = (canvas.w.min(u16::MAX as u32)) as usize;
        let h = (canvas.h.min(u16::MAX as u32)) as usize;
        let row_bytes = w * 4;
        let budget = (self.setup.max_request as usize * 4).saturating_sub(24);
        let rows_per = (budget / row_bytes).max(1).min(h);
        let mut out = Vec::with_capacity(h * row_bytes + (h / rows_per + 1) * 24 + 16);
        let setup = self.setup.clone();
        let mut row = vec![0u8; row_bytes];
        let mut y = 0;
        while y < h {
            let rows = (h - y).min(rows_per);
            let data_len = rows * row_bytes;
            let len = 6 + (data_len + 3) / 4;
            out.push(OP_PUT_IMAGE);
            out.push(2);
            out.extend_from_slice(&(len as u16).to_le_bytes());
            out.extend_from_slice(&self.win.to_le_bytes());
            out.extend_from_slice(&self.gc.to_le_bytes());
            out.extend_from_slice(&(w as u16).to_le_bytes());
            out.extend_from_slice(&(rows as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&(y as u16).to_le_bytes());
            out.push(0);
            out.push(setup.root_depth);
            out.extend_from_slice(&[0, 0]);
            for r in 0..rows {
                let src = &canvas.px[(y + r) * canvas.w as usize..(y + r) * canvas.w as usize + w];
                for (i, &px) in src.iter().enumerate() {
                    let v = setup.pack(px);
                    if setup.lsb_first {
                        row[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
                    } else {
                        row[i * 4..i * 4 + 4].copy_from_slice(&v.to_be_bytes());
                    }
                }
                out.extend_from_slice(&row);
            }
            out.resize(out.len() + (pad4(data_len) - data_len), 0);
            y += rows;
        }
        self.send(&out);
    }

    fn set_title(&mut self, title: &str) {
        if self.net_wm_name != 0 && self.utf8_string != 0 {
            self.change_property(self.net_wm_name, self.utf8_string, 8, title.as_bytes());
        }
        let ascii: Vec<u8> = title.chars().map(|c| if c.is_ascii() { c as u8 } else { b'?' }).collect();
        self.change_property(ATOM_WM_NAME, ATOM_STRING, 8, &ascii);
    }

    fn close(&mut self) {
        self.events.push_back(InputEvent::Close);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::os::unix::net::UnixListener;
    use std::sync::{mpsc, Arc, Mutex};
    use std::thread;

    /// The largest request the fake server accepts, in four-byte units.
    /// Small on purpose, so that a frame needs many `PutImage` requests.
    const MAX_REQUEST: u16 = 64;
    const ROOT: u32 = 0x100;
    const WINDOW: u32 = 0x200_001;

    const KEYSYMS: [u32; 10] = [
        0x61, 0x41, // 8: a A
        0x32, 0x40, // 9: 2 @
        0xff0d, 0, // 10: Return
        0xff51, 0, // 11: Left
        0xffb2, 0x32, // 12: keypad 2 / 2
    ];

    #[derive(Default)]
    struct ServerState {
        auth: (String, Vec<u8>),
        created: Option<(u32, u16, u16)>,
        mapped: Option<u32>,
        gc: Option<u32>,
        atoms: HashMap<String, u32>,
        properties: Vec<(u32, u32, u32, u8, Vec<u8>)>,
        frame: Vec<u32>,
        puts: usize,
        stop: bool,
    }

    struct FakeServer {
        path: PathBuf,
        dir: PathBuf,
        state: Arc<Mutex<ServerState>>,
        tx: mpsc::Sender<Vec<u8>>,
    }

    impl FakeServer {
        fn start(tag: &str) -> FakeServer {
            let dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .join("target")
                .join(format!("wraith-x11-{}-{}", tag, std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let path = dir.join("X0");
            let listener = UnixListener::bind(&path).unwrap();
            let state = Arc::new(Mutex::new(ServerState::default()));
            let (tx, rx) = mpsc::channel();
            let st = state.clone();
            thread::spawn(move || serve(listener, st, rx));
            FakeServer { path, dir, state, tx }
        }

        fn send(&self, ev: Vec<u8>) {
            self.tx.send(ev).unwrap();
        }

        fn property(&self, atom: u32) -> Option<Vec<u8>> {
            let st = self.state.lock().unwrap();
            st.properties.iter().rev().find(|p| p.1 == atom).map(|p| p.4.clone())
        }

        fn atom(&self, name: &str) -> u32 {
            *self.state.lock().unwrap().atoms.get(name).unwrap()
        }

        fn properties(&self) -> usize {
            self.state.lock().unwrap().properties.len()
        }

        /// Block until the server has stored `n` properties.
        fn wait_properties(&self, n: usize) {
            for _ in 0..200 {
                if self.properties() >= n {
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
            panic!("the server did not receive {} properties", n);
        }

        /// Block until the server has processed everything the client sent.
        fn settle(&self, puts: usize) {
            for _ in 0..200 {
                {
                    let st = self.state.lock().unwrap();
                    if st.mapped.is_some() && st.puts >= puts && st.properties.len() >= 5 {
                        return;
                    }
                }
                thread::sleep(Duration::from_millis(10));
            }
            let st = self.state.lock().unwrap();
            panic!(
                "the server did not receive the window setup: created {:?}, mapped {:?}, gc {:?}, properties {}, puts {}",
                st.created,
                st.mapped,
                st.gc,
                st.properties.len(),
                st.puts
            );
        }
    }

    impl Drop for FakeServer {
        fn drop(&mut self) {
            self.state.lock().unwrap().stop = true;
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn setup_reply() -> Vec<u8> {
        let mut body = vec![0u8; 120];
        body[4..8].copy_from_slice(&0x200_000u32.to_le_bytes());
        body[8..12].copy_from_slice(&0x1f_ffffu32.to_le_bytes());
        body[18..20].copy_from_slice(&MAX_REQUEST.to_le_bytes());
        body[20] = 1; // screens
        body[21] = 2; // formats
        body[24] = 32;
        body[25] = 32;
        body[26] = 8;
        body[27] = 12;
        body[32..40].copy_from_slice(&[1, 1, 32, 0, 0, 0, 0, 0]);
        body[40..48].copy_from_slice(&[24, 32, 32, 0, 0, 0, 0, 0]);
        let s = 48;
        body[s..s + 4].copy_from_slice(&ROOT.to_le_bytes());
        body[s + 8..s + 12].copy_from_slice(&0x00ff_ffffu32.to_le_bytes());
        body[s + 20..s + 22].copy_from_slice(&1280u16.to_le_bytes());
        body[s + 22..s + 24].copy_from_slice(&1024u16.to_le_bytes());
        body[s + 32..s + 36].copy_from_slice(&0x21u32.to_le_bytes());
        body[s + 38] = 24;
        body[s + 39] = 1;
        let d = s + 40;
        body[d] = 24;
        body[d + 2..d + 4].copy_from_slice(&1u16.to_le_bytes());
        let v = d + 8;
        body[v..v + 4].copy_from_slice(&0x21u32.to_le_bytes());
        body[v + 4] = 4;
        body[v + 5] = 8;
        body[v + 6..v + 8].copy_from_slice(&256u16.to_le_bytes());
        body[v + 8..v + 12].copy_from_slice(&0x00ff_0000u32.to_le_bytes());
        body[v + 12..v + 16].copy_from_slice(&0x0000_ff00u32.to_le_bytes());
        body[v + 16..v + 20].copy_from_slice(&0x0000_00ffu32.to_le_bytes());
        let mut out = vec![1u8, 0];
        out.extend_from_slice(&11u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&((body.len() / 4) as u16).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }

    fn serve(listener: UnixListener, state: Arc<Mutex<ServerState>>, rx: mpsc::Receiver<Vec<u8>>) {
        let Ok((mut sock, _)) = listener.accept() else {
            return;
        };
        let _ = sock.set_read_timeout(Some(Duration::from_millis(10)));
        let mut buf: Vec<u8> = Vec::new();
        let mut tmp = [0u8; 65536];
        macro_rules! read_more {
            () => {
                match sock.read(&mut tmp) {
                    Ok(0) => return,
                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                    Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted) => {}
                    Err(_) => return,
                }
            };
        }
        while buf.len() < 12 {
            read_more!();
        }
        let name_len = u16_at(&buf, 6) as usize;
        let data_len = u16_at(&buf, 8) as usize;
        let total = 12 + pad4(name_len) + pad4(data_len);
        while buf.len() < total {
            read_more!();
        }
        {
            let mut st = state.lock().unwrap();
            st.auth = (
                String::from_utf8_lossy(&buf[12..12 + name_len]).into_owned(),
                buf[12 + pad4(name_len)..12 + pad4(name_len) + data_len].to_vec(),
            );
        }
        if sock.write_all(&setup_reply()).is_err() {
            return;
        }
        buf.drain(..total);
        loop {
            if state.lock().unwrap().stop {
                return;
            }
            while let Ok(ev) = rx.try_recv() {
                if sock.write_all(&ev).is_err() {
                    return;
                }
            }
            read_more!();
            loop {
                if buf.len() < 4 {
                    break;
                }
                let len = u16_at(&buf, 2) as usize * 4;
                if len < 4 {
                    return;
                }
                if buf.len() < len {
                    break;
                }
                let req: Vec<u8> = buf.drain(..len).collect();
                if handle(&req, &state, &mut sock).is_err() {
                    return;
                }
            }
        }
    }

    fn handle(req: &[u8], state: &Arc<Mutex<ServerState>>, sock: &mut UnixStream) -> io::Result<()> {
        let mut st = state.lock().unwrap();
        match req[0] {
            OP_CREATE_WINDOW => st.created = Some((u32_at(req, 4), u16_at(req, 16), u16_at(req, 18))),
            OP_MAP_WINDOW => st.mapped = Some(u32_at(req, 4)),
            OP_CREATE_GC => st.gc = Some(u32_at(req, 4)),
            OP_INTERN_ATOM => {
                let n = u16_at(req, 4) as usize;
                let name = String::from_utf8_lossy(&req[8..8 + n]).into_owned();
                let id = 300 + st.atoms.len() as u32;
                st.atoms.insert(name, id);
                let mut r = vec![1u8, 0, 0, 0, 0, 0, 0, 0];
                r.extend_from_slice(&id.to_le_bytes());
                r.resize(32, 0);
                drop(st);
                sock.write_all(&r)?;
            }
            OP_CHANGE_PROPERTY => {
                let format = req[16];
                let units = u32_at(req, 20) as usize;
                let bytes = units * (format as usize / 8);
                st.properties.push((u32_at(req, 4), u32_at(req, 8), u32_at(req, 12), format, req[24..24 + bytes].to_vec()));
            }
            OP_PUT_IMAGE => {
                let w = u16_at(req, 12) as usize;
                let h = u16_at(req, 14) as usize;
                let dy = u16_at(req, 18) as usize;
                let need = (dy + h) * w;
                if st.frame.len() < need {
                    st.frame.resize(need, 0);
                }
                for r in 0..h {
                    for c in 0..w {
                        st.frame[(dy + r) * w + c] = u32_at(req, 24 + (r * w + c) * 4);
                    }
                }
                st.puts += 1;
            }
            OP_GET_KEYBOARD_MAPPING => {
                let mut r = vec![1u8, 2, 0, 0];
                r.extend_from_slice(&(KEYSYMS.len() as u32).to_le_bytes());
                r.resize(32, 0);
                for s in KEYSYMS {
                    r.extend_from_slice(&s.to_le_bytes());
                }
                drop(st);
                sock.write_all(&r)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn event(code: u8, detail: u8) -> Vec<u8> {
        let mut e = vec![0u8; 32];
        e[0] = code;
        e[1] = detail;
        e[4..8].copy_from_slice(&1u32.to_le_bytes());
        e[8..12].copy_from_slice(&ROOT.to_le_bytes());
        e[12..16].copy_from_slice(&WINDOW.to_le_bytes());
        e[30] = 1;
        e
    }

    fn pointer(code: u8, button: u8, x: i16, y: i16) -> Vec<u8> {
        let mut e = event(code, button);
        e[24..26].copy_from_slice(&x.to_le_bytes());
        e[26..28].copy_from_slice(&y.to_le_bytes());
        e
    }

    fn key(code: u8, keycode: u8, state: u16, time: u32) -> Vec<u8> {
        let mut e = event(code, keycode);
        e[4..8].copy_from_slice(&time.to_le_bytes());
        e[28..30].copy_from_slice(&state.to_le_bytes());
        e
    }

    /// Send one event and wait for the client to report it.
    fn expect(w: &mut X11Window, server: &FakeServer, ev: Vec<u8>) -> Vec<InputEvent> {
        server.send(ev);
        for _ in 0..50 {
            w.wait(50);
            let got = w.poll();
            if !got.is_empty() {
                return got;
            }
        }
        panic!("the client did not report the event");
    }

    fn keymap() -> Keymap {
        Keymap { first: 8, per: 2, syms: KEYSYMS.to_vec() }
    }

    #[test]
    fn parses_display_names() {
        assert_eq!(parse_display(":0").unwrap(), (Target::Unix("/tmp/.X11-unix/X0".into()), 0));
        assert_eq!(parse_display("unix:1.0").unwrap(), (Target::Unix("/tmp/.X11-unix/X1".into()), 1));
        assert_eq!(parse_display("10.0.0.2:7").unwrap(), (Target::Tcp("10.0.0.2".into(), 6007), 7));
        assert!(parse_display("").is_err());
        assert!(parse_display("nonsense").is_err());
        assert!(parse_display(":x").is_err());
        assert_eq!(fallbacks(&Target::Unix("/tmp/.X11-unix/X3".into())).len(), 2);
    }

    fn entry(family: u16, address: &[u8], number: &[u8], name: &[u8], data: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&family.to_be_bytes());
        for f in [address, number, name, data] {
            b.extend_from_slice(&(f.len() as u16).to_be_bytes());
            b.extend_from_slice(f);
        }
        b
    }

    #[test]
    fn reads_xauthority_files() {
        let mut file = entry(0, b"10.0.0.9", b"1", b"MIT-MAGIC-COOKIE-1", b"other");
        file.extend(entry(65535, b"", b"0", b"MIT-MAGIC-COOKIE-1", b"wild"));
        file.extend(entry(256, b"host", b"0", b"MIT-MAGIC-COOKIE-1", b"local"));
        file.extend(entry(256, b"host", b"0", b"XDM-AUTHORIZATION-1", b"nope"));
        file.extend(entry(65535, b"", b"1", b"MIT-MAGIC-COOKIE-1", b"wild1"));
        let entries = parse_xauthority(&file);
        assert_eq!(entries.len(), 5);
        assert_eq!(entries[0].family, 0);
        assert_eq!(entries[1].data, b"wild");
        // The local entry wins for display 0; from another machine the
        // wildcard one does.
        assert_eq!(find_auth(&entries, 0, "10.0.0.9", "host").unwrap().1, b"local");
        assert_eq!(find_auth(&entries, 0, "10.0.0.9", "elsewhere").unwrap().1, b"wild");
        // For display 1 the entry for this host beats the wildcard one.
        assert_eq!(find_auth(&entries, 1, "10.0.0.9", "host").unwrap().1, b"other");
        assert_eq!(find_auth(&entries, 1, "", "host").unwrap().1, b"wild1");
        assert_eq!(find_auth(&entries, 2, "host", "host"), None);
        // A file that stops in the middle of an entry is not misread.
        assert_eq!(parse_xauthority(&file[..file.len() - 3]).len(), 4);
        assert!(parse_xauthority(b"\0\x01\0\x02").is_empty());
    }

    #[test]
    fn keysyms_become_keys() {
        assert_eq!(keysym_to_key(0x61), Some(Key::Char('a')));
        assert_eq!(keysym_to_key(0xe9), Some(Key::Char('é')));
        assert_eq!(keysym_to_key(0x0100_03b1), Some(Key::Char('α')));
        assert_eq!(keysym_to_key(0xff0d), Some(Key::Enter));
        assert_eq!(keysym_to_key(0xffc3), Some(Key::F(6)));
        assert_eq!(keysym_to_key(0xffb5), Some(Key::Char('5')));
        assert_eq!(keysym_to_key(0), None);
        assert_eq!(keysym_to_key(0xff23), None);

        let m = keymap();
        assert_eq!(m.key(8, 0), Some(Key::Char('a')));
        assert_eq!(m.key(8, STATE_SHIFT), Some(Key::Char('A')));
        assert_eq!(m.key(8, STATE_LOCK), Some(Key::Char('A')));
        assert_eq!(m.key(8, STATE_SHIFT | STATE_LOCK), Some(Key::Char('a')));
        assert_eq!(m.key(9, 0), Some(Key::Char('2')));
        assert_eq!(m.key(9, STATE_SHIFT), Some(Key::Char('@')));
        assert_eq!(m.key(10, 0), Some(Key::Enter));
        assert_eq!(m.key(11, 0), Some(Key::Left));
        assert_eq!(m.key(12, 0), Some(Key::Char('2')));
        assert_eq!(m.key(12, STATE_MOD2), Some(Key::Char('2')));
        assert_eq!(m.key(12, STATE_MOD2 | STATE_SHIFT), Some(Key::Char('2')));
        assert_eq!(m.key(7, 0), None);
        assert_eq!(m.key(40, 0), None);
    }

    #[test]
    fn packs_pixels_for_the_visual() {
        let setup = Setup::parse(&setup_reply()[8..]).unwrap();
        assert_eq!(setup.root, ROOT);
        assert_eq!(setup.root_depth, 24);
        assert!(setup.lsb_first);
        assert_eq!(setup.pack(0xff12_3456), 0x0012_3456);
        assert_eq!(setup.pack(0x0000_00ff), 0x0000_00ff);
    }

    #[test]
    fn window_opens_presents_and_reports_input() {
        let server = FakeServer::start("main");
        let mut w = X11Window::open_at(&server.path, Some(("MIT-MAGIC-COOKIE-1", b"cookie")), "Wraith 0.1.0", 40, 30).unwrap();
        server.settle(0);
        {
            let st = server.state.lock().unwrap();
            assert_eq!(st.auth, ("MIT-MAGIC-COOKIE-1".to_string(), b"cookie".to_vec()));
            assert_eq!(st.created, Some((WINDOW, 40, 30)));
            assert_eq!(st.mapped, Some(WINDOW));
            assert_eq!(st.gc, Some(WINDOW + 1));
            assert!(st.atoms.contains_key("_NET_WM_NAME"));
        }
        assert_eq!(w.size(), (40, 30));
        assert_eq!(w.scale(), 1.0);
        // Both the modern and the old title properties are set.
        let utf8 = server.atom("UTF8_STRING");
        let net_name = server.property(server.atom("_NET_WM_NAME")).unwrap();
        assert_eq!(net_name, b"Wraith 0.1.0");
        let st = server.state.lock().unwrap();
        assert!(st.properties.iter().any(|p| p.1 == ATOM_WM_NAME && p.2 == ATOM_STRING && p.4 == b"Wraith 0.1.0"));
        assert!(st.properties.iter().any(|p| p.1 == server_atom(&st, "WM_PROTOCOLS") && p.2 == ATOM_ATOM && p.4 == server_atom(&st, "WM_DELETE_WINDOW").to_le_bytes()));
        assert!(st.properties.iter().any(|p| p.1 == ATOM_WM_CLASS && p.4 == b"wraith\0Wraith\0"));
        assert!(st.properties.iter().any(|p| p.1 == ATOM_WM_NORMAL_HINTS && p.4.len() == 72));
        drop(st);
        let _ = utf8;

        // A frame arrives as a strip of PutImage requests that together
        // reproduce the canvas.
        let mut cv = Canvas::new(40, 30);
        for (i, p) in cv.px.iter_mut().enumerate() {
            let i = i as u32;
            *p = 0xff00_0000 | ((i * 7 % 256) << 16) | ((i * 3 % 256) << 8) | (i % 256);
        }
        w.present(&cv);
        server.settle(30);
        {
            let st = server.state.lock().unwrap();
            assert_eq!(st.puts, 30, "one request per row at this request limit");
            assert_eq!(st.frame.len(), 40 * 30);
            for (i, &px) in cv.px.iter().enumerate() {
                assert_eq!(st.frame[i], px & 0x00ff_ffff, "pixel {}", i);
            }
        }

        // Exposure asks for a redraw.
        let got = expect(&mut w, &server, event(EV_EXPOSE, 0));
        assert_eq!(got, vec![InputEvent::Resize { width: 40, height: 30, scale: 1.0 }]);

        // The keyboard.
        let plain = Mods::default();
        assert_eq!(expect(&mut w, &server, key(EV_KEY_PRESS, 8, 0, 100)), vec![InputEvent::KeyDown { key: Key::Char('a'), mods: plain, repeat: false }]);
        let shift = Mods { shift: true, ..plain };
        assert_eq!(expect(&mut w, &server, key(EV_KEY_PRESS, 8, STATE_SHIFT, 101)), vec![InputEvent::KeyDown { key: Key::Char('A'), mods: shift, repeat: false }]);
        let ctrl = Mods { ctrl: true, ..plain };
        assert_eq!(expect(&mut w, &server, key(EV_KEY_PRESS, 8, STATE_CTRL, 102)), vec![InputEvent::KeyDown { key: Key::Char('a'), mods: ctrl, repeat: false }]);
        assert_eq!(expect(&mut w, &server, key(EV_KEY_PRESS, 10, 0, 103)), vec![InputEvent::KeyDown { key: Key::Enter, mods: plain, repeat: false }]);
        assert_eq!(expect(&mut w, &server, key(EV_KEY_PRESS, 11, 0, 104)), vec![InputEvent::KeyDown { key: Key::Left, mods: plain, repeat: false }]);
        // A release followed by a press of the same key is auto-repeat.
        assert_eq!(expect(&mut w, &server, key(EV_KEY_RELEASE, 9, 0, 200)), vec![InputEvent::KeyUp { key: Key::Char('2'), mods: plain }]);
        assert_eq!(expect(&mut w, &server, key(EV_KEY_PRESS, 9, 0, 200)), vec![InputEvent::KeyDown { key: Key::Char('2'), mods: plain, repeat: true }]);
        // An unmapped key is not reported: only the pointer event that
        // follows it comes back.
        server.send(key(EV_KEY_PRESS, 40, 0, 300));

        // The pointer.
        assert_eq!(expect(&mut w, &server, pointer(EV_MOTION, 0, 5, 6)), vec![InputEvent::MouseMove { x: 5.0, y: 6.0 }]);
        assert_eq!(expect(&mut w, &server, pointer(EV_BUTTON_PRESS, 1, 10, 20)), vec![InputEvent::MouseDown { x: 10.0, y: 20.0, button: MouseButton::Left }]);
        assert_eq!(expect(&mut w, &server, pointer(EV_BUTTON_RELEASE, 1, 10, 20)), vec![InputEvent::MouseUp { x: 10.0, y: 20.0, button: MouseButton::Left }]);
        assert_eq!(expect(&mut w, &server, pointer(EV_BUTTON_PRESS, 3, 1, 2)), vec![InputEvent::MouseDown { x: 1.0, y: 2.0, button: MouseButton::Right }]);
        assert_eq!(expect(&mut w, &server, pointer(EV_BUTTON_PRESS, 4, 1, 2)), vec![InputEvent::Wheel { x: 1.0, y: 2.0, dx: 0.0, dy: 1.0 }]);
        assert_eq!(expect(&mut w, &server, pointer(EV_BUTTON_PRESS, 5, 1, 2)), vec![InputEvent::Wheel { x: 1.0, y: 2.0, dx: 0.0, dy: -1.0 }]);
        assert_eq!(expect(&mut w, &server, event(EV_FOCUS_OUT, 0)), vec![InputEvent::Focus(false)]);

        // A resize.
        let mut cfg = event(EV_CONFIGURE, 0);
        cfg[20..22].copy_from_slice(&50u16.to_le_bytes());
        cfg[22..24].copy_from_slice(&40u16.to_le_bytes());
        assert_eq!(expect(&mut w, &server, cfg), vec![InputEvent::Resize { width: 50, height: 40, scale: 1.0 }]);
        assert_eq!(w.size(), (50, 40));
        // The same size again is not worth a redraw.
        let mut same = event(EV_CONFIGURE, 0);
        same[20..22].copy_from_slice(&50u16.to_le_bytes());
        same[22..24].copy_from_slice(&40u16.to_le_bytes());
        server.send(same);
        w.wait(60);
        assert!(w.poll().is_empty());

        // The window manager asking the window to close.
        let mut bye = event(EV_CLIENT_MESSAGE, 32);
        bye[8..12].copy_from_slice(&server.atom("WM_PROTOCOLS").to_le_bytes());
        bye[12..16].copy_from_slice(&server.atom("WM_DELETE_WINDOW").to_le_bytes());
        assert_eq!(expect(&mut w, &server, bye), vec![InputEvent::Close]);

        let before = server.properties();
        w.set_title("Renamed");
        server.wait_properties(before + 2);
        assert_eq!(server.property(server.atom("_NET_WM_NAME")).unwrap(), b"Renamed");
        assert_eq!(server.property(ATOM_WM_NAME).unwrap(), b"Renamed");
        w.close();
        assert_eq!(w.poll(), vec![InputEvent::Close]);
    }

    fn server_atom(st: &ServerState, name: &str) -> u32 {
        *st.atoms.get(name).unwrap()
    }

    #[test]
    fn a_server_that_goes_away_closes_the_window() {
        let server = FakeServer::start("gone");
        let mut w = X11Window::open_at(&server.path, None, "Wraith", 20, 20).unwrap();
        server.settle(0);
        assert!(w.poll().is_empty());
        assert_eq!(server.state.lock().unwrap().auth, (String::new(), Vec::new()));
        server.state.lock().unwrap().stop = true;
        let mut closed = false;
        for _ in 0..100 {
            w.wait(50);
            if w.poll().contains(&InputEvent::Close) {
                closed = true;
                break;
            }
        }
        assert!(closed, "the client did not notice the closed connection");
        // The window is dead, and drawing into it is harmless.
        w.present(&Canvas::new(4, 4));
        assert!(w.poll().is_empty(), "the close is reported once");
    }

    #[test]
    fn opening_without_a_server_fails_cleanly() {
        let missing = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target").join("wraith-x11-missing");
        let err = X11Window::open_at(&missing, None, "Wraith", 20, 20).err().unwrap();
        assert!(err.contains("cannot connect"), "{}", err);
    }
}
