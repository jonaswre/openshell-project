//! Colours of the dark theme.

use gpui::{Hsla, Rgba, rgb};

pub const BG: u32 = 0x16181d;
pub const PANEL: u32 = 0x1d2026;
pub const RAISED: u32 = 0x262a32;
pub const HOVER: u32 = 0x2d323b;
pub const SELECTED: u32 = 0x2b3a55;
pub const INPUT_BG: u32 = 0x121418;

pub fn text() -> Rgba {
    rgb(0xe6e8ec)
}
pub fn muted() -> Rgba {
    rgb(0x8b93a1)
}
pub fn border() -> Rgba {
    rgb(0x323743)
}
pub fn accent() -> Hsla {
    rgb(0x4f8cff).into()
}
pub fn danger() -> Rgba {
    rgb(0xe5534b)
}
pub fn success() -> Rgba {
    rgb(0x3fb950)
}
pub fn warning() -> Rgba {
    rgb(0xd29922)
}

/// Colour of a sandbox status (`running`, `stopped`, `creating`, `error`, …).
pub fn status(s: &str) -> Rgba {
    match s {
        "running" => success(),
        "creating" | "removing" | "starting" | "stopping" => warning(),
        "error" | "missing" => danger(),
        _ => muted(),
    }
}
