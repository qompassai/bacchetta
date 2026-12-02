//! The bacchetta UI theme: ONE token definition, consumed by both
//! front ends. The TUI maps these tokens onto ratatui styles; the
//! GUI copies them into its Slint `Theme` global at startup. No
//! front end carries its own copy of the values — the agreement
//! tests pin these constants to the commissioned spec and assert
//! each front end's effective colours equal them.
//!
//! Spec (Owner commission 2026-11-28): icy electric blue text on a
//! dark background that contrasts well with it.
//!   fg        #6EE7FF  (icy electric blue)
//!   bg        #0A0E14  (dark blue-charcoal)
//!   secondary #7DD7FD  (a step dimmer, for secondary text)
//! Contrast, WCAG relative luminance: fg on bg = 13.39:1,
//! secondary on bg = 11.98:1 — both clear the 7:1 body-text bar.
//! `panel` and `border` are shades derived from `bg` for surfaces
//! and rules; text never sits on them at body size except in `fg`.

/// One RGB colour.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

impl Rgb {
    pub const fn new(r: u8, g: u8, b: u8) -> Rgb {
        Rgb { r, g, b }
    }

    /// The canonical `#RRGGBB` spelling (uppercase, as in the spec).
    pub fn to_hex(&self) -> String {
        format!("#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }

    /// WCAG relative luminance, 0.0 (black) to 1.0 (white).
    pub fn relative_luminance(&self) -> f64 {
        fn linear(channel: u8) -> f64 {
            let c = f64::from(channel) / 255.0;
            if c <= 0.03928 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * linear(self.r) + 0.7152 * linear(self.g) + 0.0722 * linear(self.b)
    }
}

/// The full token set both front ends render with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tokens {
    /// Primary text: icy electric blue.
    pub fg: Rgb,
    /// App background: dark blue-charcoal.
    pub bg: Rgb,
    /// Secondary text (labels, hints).
    pub secondary: Rgb,
    /// Panel surface, derived from `bg`.
    pub panel: Rgb,
    /// Borders and rules, derived from `bg`.
    pub border: Rgb,
}

/// The canonical tokens. This is the only definition; front ends
/// consume it, tests pin it to the spec hex values.
pub const TOKENS: Tokens = Tokens {
    fg: Rgb::new(0x6E, 0xE7, 0xFF),
    bg: Rgb::new(0x0A, 0x0E, 0x14),
    secondary: Rgb::new(0x7D, 0xD7, 0xFD),
    panel: Rgb::new(0x10, 0x18, 0x23),
    border: Rgb::new(0x1E, 0x3A, 0x4C),
};

/// WCAG contrast ratio between two colours, 1.0 to 21.0.
pub fn contrast_ratio(a: Rgb, b: Rgb) -> f64 {
    let (la, lb) = (a.relative_luminance(), b.relative_luminance());
    let (lighter, darker) = if la >= lb { (la, lb) } else { (lb, la) };
    (lighter + 0.05) / (darker + 0.05)
}

/// Compare a candidate token set (e.g. a front end's effective
/// colours read back after startup) against the canonical tokens.
/// Returns one human-readable line per disagreement; empty means
/// agreement. The empty/non-empty distinction is the mechanical
/// check the agreement tests and the planted-mismatch control use.
pub fn agreement_errors(candidate: &Tokens) -> Vec<String> {
    let mut errors = Vec::new();
    let fields: [(&str, Rgb, Rgb); 5] = [
        ("fg", TOKENS.fg, candidate.fg),
        ("bg", TOKENS.bg, candidate.bg),
        ("secondary", TOKENS.secondary, candidate.secondary),
        ("panel", TOKENS.panel, candidate.panel),
        ("border", TOKENS.border, candidate.border),
    ];
    for (name, want, got) in fields {
        if want != got {
            errors.push(format!(
                "{name}: canonical {} != effective {}",
                want.to_hex(),
                got.to_hex()
            ));
        }
    }
    errors
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_match_the_commissioned_spec() {
        // The spec hex values, pinned independently of the
        // constants above: editing a token without updating the
        // spec (or vice versa) fails here.
        assert_eq!(TOKENS.fg.to_hex(), "#6EE7FF");
        assert_eq!(TOKENS.bg.to_hex(), "#0A0E14");
        assert_eq!(TOKENS.secondary.to_hex(), "#7DD7FD");
    }

    #[test]
    fn contrast_clears_the_body_text_bar() {
        let fg = contrast_ratio(TOKENS.fg, TOKENS.bg);
        let secondary = contrast_ratio(TOKENS.secondary, TOKENS.bg);
        assert!((fg - 13.39).abs() < 0.05, "fg contrast {fg}");
        assert!(
            (secondary - 11.98).abs() < 0.05,
            "secondary contrast {secondary}"
        );
        assert!(fg >= 7.0 && secondary >= 7.0);
    }

    #[test]
    fn agreement_holds_for_the_canonical_tokens() {
        assert!(agreement_errors(&TOKENS).is_empty());
    }

    #[test]
    fn planted_mismatch_is_caught() {
        // Positive control (verifier clause): a deliberately
        // corrupted candidate MUST produce agreement errors, or
        // the check itself is blind.
        let mut planted = TOKENS;
        planted.fg = Rgb::new(0x00, 0xFF, 0x00);
        let errors = agreement_errors(&planted);
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("fg"), "{errors:?}");
    }
}
