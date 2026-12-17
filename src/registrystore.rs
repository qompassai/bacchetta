//! Persistence for the registry core: one JSON file beside the
//! inventory (`registry.json` in the server home), in the
//! inventory store's pattern — bounded on read, rewritten whole
//! on change, write-then-rename so a crash cannot tear it. A
//! corrupt registry is an error, never a silent reset: this
//! file is the accountability record, and losing it quietly is
//! the failure the registry exists to prevent.

use std::path::{Path, PathBuf};

use crate::registry::{MAX_ASSETS, MAX_EVENTS, MAX_SEATS, Registry};

/// Hard bound on the registry file. 2 MiB is thousands of
/// assets with their event chains; larger is corruption or
/// abuse.
pub const MAX_REGISTRY_BYTES: u64 = 2 * 1024 * 1024;

#[derive(Debug)]
pub struct RegistryStoreError {
    pub code: &'static str,
    pub message: String,
}

impl RegistryStoreError {
    fn new(code: &'static str, message: String) -> RegistryStoreError {
        RegistryStoreError { code, message }
    }
}

pub struct RegistryStore {
    path: PathBuf,
    pub registry: Registry,
}

impl RegistryStore {
    /// The registry file's place: beside `inventory.json` in
    /// the server home the inventory store already resolved.
    pub fn path_in_home(home: &Path) -> PathBuf {
        home.join("registry.json")
    }

    /// Load the registry, or start empty when the file does not
    /// exist yet. Oversize, unparseable, and over-bound files
    /// are errors.
    pub fn load(path: PathBuf) -> Result<RegistryStore, RegistryStoreError> {
        let registry = match std::fs::metadata(&path) {
            Ok(meta) => {
                if meta.len() > MAX_REGISTRY_BYTES {
                    return Err(RegistryStoreError::new(
                        "registry_too_large",
                        format!(
                            "registry file is {} bytes; bound is {MAX_REGISTRY_BYTES}",
                            meta.len()
                        ),
                    ));
                }
                let text = std::fs::read_to_string(&path).map_err(|e| {
                    RegistryStoreError::new(
                        "registry_read_failed",
                        format!("cannot read {}: {e}", path.display()),
                    )
                })?;
                serde_json::from_str::<Registry>(&text).map_err(|e| {
                    RegistryStoreError::new(
                        "registry_parse_failed",
                        format!("cannot parse {}: {e}", path.display()),
                    )
                })?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Registry::default(),
            Err(e) => {
                return Err(RegistryStoreError::new(
                    "registry_read_failed",
                    format!("cannot stat {}: {e}", path.display()),
                ));
            }
        };
        for (count, bound, what) in [
            (registry.assets.len(), MAX_ASSETS, "assets"),
            (registry.seats.len(), MAX_SEATS, "seats"),
            (registry.events.len(), MAX_EVENTS, "events"),
        ] {
            if count > bound {
                return Err(RegistryStoreError::new(
                    "registry_over_bound",
                    format!("registry holds {count} {what}; bound is {bound}"),
                ));
            }
        }
        Ok(RegistryStore { path, registry })
    }

    /// Persist the whole registry, write-then-rename.
    pub fn save(&self) -> Result<(), RegistryStoreError> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| {
                RegistryStoreError::new(
                    "registry_write_failed",
                    format!("cannot create {}: {e}", parent.display()),
                )
            })?;
        }
        let text = serde_json::to_string_pretty(&self.registry).map_err(|e| {
            RegistryStoreError::new(
                "registry_write_failed",
                format!("cannot serialize registry: {e}"),
            )
        })?;
        let tmp = self.path.with_extension("json.tmp");
        std::fs::write(&tmp, text).map_err(|e| {
            RegistryStoreError::new(
                "registry_write_failed",
                format!("cannot write {}: {e}", tmp.display()),
            )
        })?;
        std::fs::rename(&tmp, &self.path).map_err(|e| {
            RegistryStoreError::new(
                "registry_write_failed",
                format!("cannot replace {}: {e}", self.path.display()),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::{
        Acceptance, Asset, Category, FieldKind, FieldSpec, KeyKind, Lifecycle, Model, plan_define,
        plan_enroll,
    };
    use serde_json::{Map, json};

    fn at() -> &'static str {
        "2026-12-16T18:00:00Z"
    }

    fn acceptance(plan: String) -> Acceptance {
        Acceptance::new("operator", None, false, plan, at())
    }

    fn temp_store(tag: &str) -> (PathBuf, RegistryStore) {
        let dir = std::env::temp_dir().join(format!(
            "bacchetta-registry-test-{}-{tag}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("registry.json");
        let store = RegistryStore::load(path.clone()).expect("fresh registry loads");
        (path, store)
    }

    fn seed(store: &mut RegistryStore) {
        store
            .registry
            .define_category(
                Category {
                    id: "device".to_string(),
                    name: "Devices".to_string(),
                    fields: vec![FieldSpec {
                        name: "serial".to_string(),
                        kind: FieldKind::Text,
                        required: true,
                    }],
                },
                &acceptance(plan_define("category", "device")),
                at(),
            )
            .expect("define category");
        store
            .registry
            .define_model(
                Model {
                    id: "pixel-9".to_string(),
                    name: "Pixel 9".to_string(),
                    category_id: "device".to_string(),
                    manufacturer: None,
                },
                &acceptance(plan_define("model", "pixel-9")),
                at(),
            )
            .expect("define model");
        let mut fields = Map::new();
        fields.insert("serial".to_string(), json!("SN-1"));
        store
            .registry
            .enroll_asset(
                Asset {
                    key: "dev-1".to_string(),
                    key_kind: KeyKind::AssetTag,
                    label: "Asset dev-1".to_string(),
                    model_id: Some("pixel-9".to_string()),
                    status: Lifecycle::Enrolled,
                    location: None,
                    fields,
                    enrolled_on: "2026-12-01".to_string(),
                    warranty_until: None,
                    cert_expires_on: None,
                },
                &acceptance(plan_enroll("dev-1")),
                at(),
            )
            .expect("enroll");
    }

    #[test]
    fn registry_round_trips_through_disk_with_its_chain() {
        let (path, mut store) = temp_store("roundtrip");
        seed(&mut store);
        store.save().expect("save");
        let reloaded = RegistryStore::load(path).expect("reload");
        assert_eq!(reloaded.registry.assets.len(), 1);
        assert_eq!(
            reloaded.registry.asset("dev-1").map(|a| a.label.as_str()),
            Some("Asset dev-1")
        );
        assert!(reloaded.registry.verify_event_chain("dev-1"));
        assert!(reloaded.registry.verify_event_chain("device"));
    }

    #[test]
    fn corrupt_registry_is_an_error_not_a_reset() {
        let dir = std::env::temp_dir().join(format!(
            "bacchetta-registry-test-{}-corrupt",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("registry.json");
        std::fs::write(&path, "{not json").expect("write corrupt file");
        match RegistryStore::load(path) {
            Ok(_) => panic!("corrupt file must error, not load"),
            Err(e) => assert_eq!(e.code, "registry_parse_failed"),
        }
    }

    #[test]
    fn oversize_registry_is_refused() {
        let dir = std::env::temp_dir().join(format!(
            "bacchetta-registry-test-{}-oversize",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("registry.json");
        let padding = " ".repeat((MAX_REGISTRY_BYTES + 1) as usize);
        std::fs::write(&path, padding).expect("write oversize file");
        match RegistryStore::load(path) {
            Ok(_) => panic!("oversize file must error, not load"),
            Err(e) => assert_eq!(e.code, "registry_too_large"),
        }
    }
}
