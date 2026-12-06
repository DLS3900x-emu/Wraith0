//! What a window can tell the application.

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Mods {
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
    pub meta: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MouseButton {
    Left,
    Right,
    Middle,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Key {
    Char(char),
    Enter,
    Escape,
    Backspace,
    Delete,
    Tab,
    Left,
    Right,
    Up,
    Down,
    Home,
    End,
    PageUp,
    PageDown,
    F(u8),
}

impl Key {
    /// The character this key produces on a plain press, if any.
    pub fn as_char(self) -> Option<char> {
        match self {
            Key::Char(c) => Some(c),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum InputEvent {
    /// Pointer position in logical pixels.
    MouseMove { x: f32, y: f32 },
    MouseDown { x: f32, y: f32, button: MouseButton },
    MouseUp { x: f32, y: f32, button: MouseButton },
    /// Wheel movement in lines; positive `dy` scrolls the content up.
    Wheel { x: f32, y: f32, dx: f32, dy: f32 },
    KeyDown { key: Key, mods: Mods, repeat: bool },
    KeyUp { key: Key, mods: Mods },
    /// A character produced by the keyboard or an input method.
    Text(char),
    /// New size in device pixels and the device pixels per logical pixel.
    Resize { width: u32, height: u32, scale: f32 },
    Focus(bool),
    Close,
}

/// The input gathered since the previous frame.
#[derive(Clone, Debug, Default)]
pub struct FrameInput {
    pub mouse: Option<(f32, f32)>,
    pub down: bool,
    pub pressed_at: Option<(f32, f32)>,
    pub released_at: Option<(f32, f32)>,
    pub wheel: f32,
    pub keys: Vec<(Key, Mods)>,
    pub text: String,
    pub right_click: Option<(f32, f32)>,
}

impl FrameInput {
    pub fn feed(&mut self, e: &InputEvent) {
        match *e {
            InputEvent::MouseMove { x, y } => self.mouse = Some((x, y)),
            InputEvent::MouseDown { x, y, button } => {
                self.mouse = Some((x, y));
                match button {
                    MouseButton::Left => {
                        self.down = true;
                        self.pressed_at = Some((x, y));
                    }
                    MouseButton::Right => self.right_click = Some((x, y)),
                    MouseButton::Middle => {}
                }
            }
            InputEvent::MouseUp { x, y, button } => {
                self.mouse = Some((x, y));
                if button == MouseButton::Left {
                    self.down = false;
                    self.released_at = Some((x, y));
                }
            }
            InputEvent::Wheel { x, y, dy, .. } => {
                self.mouse = Some((x, y));
                self.wheel += dy;
            }
            InputEvent::KeyDown { key, mods, .. } => self.keys.push((key, mods)),
            InputEvent::Text(c) => self.text.push(c),
            _ => {}
        }
    }

    pub fn mouse_pos(&self) -> (f32, f32) {
        self.mouse.unwrap_or((-1.0, -1.0))
    }

    /// Ctrl (or Cmd on macOS) is held.
    pub fn cmd(mods: Mods) -> bool {
        mods.ctrl || mods.meta
    }
}
