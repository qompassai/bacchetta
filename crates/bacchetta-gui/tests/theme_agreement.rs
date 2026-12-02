//! Theme-agreement gate for the GUI: after startup application,
//! the window's effective Theme values must equal bacchetta-ui-core's
//! canonical tokens — and the canonical tokens are pinned here to
//! the commissioned spec hex values, independently of the
//! implementation, so a token edit anywhere trips this test.
//!
//! The window is created on Slint's minimal software platform:
//! no display server is needed and nothing is drawn.

use std::rc::Rc;

use bacchetta_gui::{AppWindow, Theme};
use bacchetta_ui_core::settings::{DEFAULT_FONT_FAMILY, UiSettings};
use bacchetta_ui_core::theme::{TOKENS, agreement_errors};
use slint::ComponentHandle;
use slint::platform::WindowAdapter;
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};

struct SwPlatform {
    window: Rc<MinimalSoftwareWindow>,
}

impl slint::platform::Platform for SwPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.window.clone())
    }
}

#[test]
fn gui_effective_theme_agrees_with_the_canonical_tokens() {
    let window = MinimalSoftwareWindow::new(RepaintBufferType::ReusedBuffer);
    window.set_size(slint::PhysicalSize::new(1080, 700));
    slint::platform::set_platform(Box::new(SwPlatform { window }))
        .expect("software platform installs");

    // Pin the canonical tokens to the commissioned spec first:
    // #6EE7FF on #0A0E14 (census record, Owner 2026-11-28).
    assert_eq!(TOKENS.fg.to_hex(), "#6EE7FF");
    assert_eq!(TOKENS.bg.to_hex(), "#0A0E14");
    assert_eq!(TOKENS.secondary.to_hex(), "#7DD7FD");

    let ui: AppWindow = bacchetta_gui::make_window(&UiSettings::default());
    let errors = agreement_errors(&bacchetta_gui::effective_tokens(&ui));
    assert!(errors.is_empty(), "theme disagreement: {errors:?}");

    // The default font, applied from the default settings, is the
    // commissioned Daddy Time Mono Nerd Font.
    let theme = ui.global::<Theme>();
    assert_eq!(theme.get_font_family().as_str(), DEFAULT_FONT_FAMILY);
    assert_eq!(ui.get_current_font().as_str(), DEFAULT_FONT_FAMILY);
}
