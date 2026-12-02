//! bacchetta-gui library: the compiled Slint surface plus the theme
//! and font application both the binary and the theme-agreement
//! test use. Colours come from `bacchetta_ui_core::theme` — the one
//! canonical definition — copied into the Slint `Theme` global at
//! startup; the `.slint` file's literals are standalone-preview
//! fallbacks only.
//!
//! No `#![forbid(unsafe_code)]` here, unlike the other bacchetta
//! crates: Slint's generated code annotates its vtable statics
//! with `#[allow(unsafe_code)]`, which a crate-level forbid
//! rejects (E0453). The handwritten code in this crate contains
//! no unsafe; the generated code is Slint's own.

use bacchetta_ui_core::settings::UiSettings;
use bacchetta_ui_core::theme::{Rgb, TOKENS};
use slint::Color;

slint::include_modules!();

fn color(rgb: Rgb) -> Color {
    Color::from_rgb_u8(rgb.r, rgb.g, rgb.b)
}

/// The GUI's effective theme tokens, read back from a window
/// after `apply_theme` — the readback the agreement test compares
/// against the canonical set.
pub fn effective_tokens(ui: &AppWindow) -> bacchetta_ui_core::theme::Tokens {
    let theme = ui.global::<Theme>();
    let read = |c: Color| Rgb::new(c.red(), c.green(), c.blue());
    bacchetta_ui_core::theme::Tokens {
        fg: read(theme.get_fg()),
        bg: read(theme.get_bg()),
        secondary: read(theme.get_secondary()),
        panel: read(theme.get_panel()),
        border: read(theme.get_border()),
    }
}

/// Copy the canonical tokens into the window's Theme global.
pub fn apply_theme(ui: &AppWindow) {
    let theme = ui.global::<Theme>();
    theme.set_fg(color(TOKENS.fg));
    theme.set_bg(color(TOKENS.bg));
    theme.set_secondary(color(TOKENS.secondary));
    theme.set_panel(color(TOKENS.panel));
    theme.set_border(color(TOKENS.border));
}

/// Apply a font family: the Theme global drives every text
/// element, and `current-font` records the choice for the
/// settings surface.
pub fn apply_font(ui: &AppWindow, family: &str) {
    ui.global::<Theme>().set_font_family(family.into());
    ui.set_current_font(family.into());
}

/// Create a window with the canonical theme and the persisted
/// font choice applied.
pub fn make_window(settings: &UiSettings) -> AppWindow {
    let ui = AppWindow::new().expect("AppWindow creation");
    apply_theme(&ui);
    apply_font(&ui, &settings.font_family);
    ui
}
