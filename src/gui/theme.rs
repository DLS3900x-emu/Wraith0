//! Colours and typefaces. One dark theme, tuned for long sessions in front
//! of a console full of file paths.

use super::canvas::Color;
use super::font::Font;
use std::sync::OnceLock;

pub struct Theme {
    pub bg: Color,
    pub sidebar: Color,
    pub surface: Color,
    pub surface_alt: Color,
    pub hover: Color,
    pub border: Color,
    pub text: Color,
    pub text_dim: Color,
    pub text_muted: Color,
    pub accent: Color,
    pub on_accent: Color,
    pub danger: Color,
    pub warning: Color,
    pub success: Color,
    pub info: Color,
}

impl Theme {
    fn dark() -> Theme {
        Theme {
            bg: Color::from_hex(0x0F1622),
            sidebar: Color::from_hex(0x0A0F18),
            surface: Color::from_hex(0x17202F),
            surface_alt: Color::from_hex(0x1E2A3D),
            hover: Color::from_hex(0x26344B),
            border: Color::from_hex(0x2B3A52),
            text: Color::from_hex(0xE6EAF2),
            text_dim: Color::from_hex(0xA3AEC2),
            text_muted: Color::from_hex(0x6E7B91),
            accent: Color::from_hex(0x4FD1C5),
            on_accent: Color::from_hex(0x06211F),
            danger: Color::from_hex(0xF87171),
            warning: Color::from_hex(0xFBBF24),
            success: Color::from_hex(0x34D399),
            info: Color::from_hex(0x60A5FA),
        }
    }
}

pub struct Fonts {
    pub regular: Font,
    pub medium: Font,
    pub semibold: Font,
    pub bold: Font,
    pub mono: Font,
}

impl Fonts {
    fn load() -> Fonts {
        let load = |bytes: &[u8]| Font::from_bytes(bytes.to_vec()).expect("the built-in fonts are valid");
        Fonts {
            regular: load(include_bytes!("../../assets/fonts/Barlow-Regular.ttf")),
            medium: load(include_bytes!("../../assets/fonts/Barlow-Medium.ttf")),
            semibold: load(include_bytes!("../../assets/fonts/Barlow-SemiBold.ttf")),
            bold: load(include_bytes!("../../assets/fonts/Barlow-Bold.ttf")),
            mono: load(include_bytes!("../../assets/fonts/IBMPlexMono-Regular.ttf")),
        }
    }
}

pub fn theme() -> &'static Theme {
    static THEME: OnceLock<Theme> = OnceLock::new();
    THEME.get_or_init(Theme::dark)
}

pub fn fonts() -> &'static Fonts {
    static FONTS: OnceLock<Fonts> = OnceLock::new();
    FONTS.get_or_init(Fonts::load)
}

/// Text sizes in logical pixels.
pub mod size {
    pub const TINY: f32 = 11.0;
    pub const SMALL: f32 = 12.5;
    pub const BODY: f32 = 14.0;
    pub const LARGE: f32 = 16.0;
    pub const TITLE: f32 = 22.0;
    pub const HERO: f32 = 30.0;
    pub const STAT: f32 = 26.0;
}

/// Layout measurements in logical pixels.
pub mod space {
    pub const SIDEBAR: f32 = 224.0;
    pub const HEADER: f32 = 68.0;
    pub const PAD: f32 = 24.0;
    pub const GAP: f32 = 16.0;
    pub const RADIUS: f32 = 10.0;
    pub const ROW: f32 = 38.0;
}
