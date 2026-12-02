//! UI settings shared by both front ends: today that is the font
//! family choice. Persisted as JSON at `ui-settings.json` in the
//! bacchetta home (the same directory as the inventory), so the TUI,
//! the GUI, and the server all agree on where per-installation
//! state lives.
//!
//! Loading never fails: a missing or corrupt settings file yields
//! the defaults. A UI must always start; a settings file is a
//! preference, not a gate.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The default typeface (Owner commission 2026-11-28): Daddy Time
/// Mono Nerd Font, installed system-wide on primo.
pub const DEFAULT_FONT_FAMILY: &str = "DaddyTimeMono Nerd Font";

/// The font-switcher candidates: families verified installed on
/// primo via fontconfig (`fc-list`) at build time. The switcher
/// offers exactly these; the setting itself is a free string so a
/// family installed later can be named by editing the file.
pub const FONT_CANDIDATES: &[&str] = &[
    "DaddyTimeMono Nerd Font",
    "DaddyTimeMono Nerd Font Mono",
    "DaddyTimeMono Nerd Font Propo",
    "JetBrainsMono Nerd Font Mono",
    "JetBrainsMonoNL Nerd Font",
    "InputMono Nerd Font",
    "iMWritingMono Nerd Font",
];

/// The persisted UI settings.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct UiSettings {
    pub font_family: String,
}

impl Default for UiSettings {
    fn default() -> UiSettings {
        UiSettings {
            font_family: DEFAULT_FONT_FAMILY.to_string(),
        }
    }
}

/// Where the settings live under a bacchetta home directory.
pub fn settings_path(home: &Path) -> PathBuf {
    home.join("ui-settings.json")
}

/// Load the settings from `home`, or the defaults when the file
/// is absent or unreadable. Never errors (see module docs).
pub fn load(home: &Path) -> UiSettings {
    let path = settings_path(home);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return UiSettings::default();
    };
    serde_json::from_str(&text).unwrap_or_default()
}

/// Persist the settings under `home`, creating the directory if
/// needed. Write-then-rename, matching the inventory store, so a
/// crash mid-write cannot tear the file.
pub fn save(home: &Path, settings: &UiSettings) -> std::io::Result<()> {
    std::fs::create_dir_all(home)?;
    let text = serde_json::to_string_pretty(settings)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let path = settings_path(home);
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, &path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_home(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("bacchetta-ui-test-{}-{tag}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn default_font_is_daddy_time_mono_nerd_font() {
        assert_eq!(UiSettings::default().font_family, "DaddyTimeMono Nerd Font");
        assert_eq!(FONT_CANDIDATES[0], DEFAULT_FONT_FAMILY);
    }

    #[test]
    fn missing_file_loads_defaults() {
        let home = temp_home("missing");
        assert_eq!(load(&home), UiSettings::default());
    }

    #[test]
    fn save_then_load_round_trips() {
        let home = temp_home("roundtrip");
        let chosen = UiSettings {
            font_family: "JetBrainsMono Nerd Font Mono".to_string(),
        };
        save(&home, &chosen).expect("save");
        // A fresh load — a new process's view — sees the choice:
        // this is the persistence-across-restarts property.
        assert_eq!(load(&home), chosen);
    }

    #[test]
    fn corrupt_file_falls_back_to_defaults() {
        let home = temp_home("corrupt");
        std::fs::create_dir_all(&home).expect("mkdir");
        std::fs::write(settings_path(&home), "{not json").expect("write corrupt");
        assert_eq!(load(&home), UiSettings::default());
    }
}
