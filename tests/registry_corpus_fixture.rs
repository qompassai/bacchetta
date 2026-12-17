//! Corpus fixture: the registry holding the night-school
//! tracker shape for three real titles.
//!
//! The RE corpus is a consumer of the registry, not a special
//! case: a game holding is an asset (key = the tracker key,
//! location = the holding path), a lane is a holder, and the
//! tracker's §3 / proof-state facts ride in the category
//! fieldset like any other free fields. The values below are
//! read from the register of record
//! (`REGISTER-v2.tsv`, re-consolidation phase 15): every row's
//! tracker state reads "§3=—; Extraction=not started" and every
//! proof state in DISTANCE-v2 reads "not proven". The tracker
//! itself is not modified; the registry stores the fixture.

use bacchetta::registry::{
    Acceptance, Asset, Category, FieldKind, FieldSpec, Holder, HolderKind, KeyKind, Lifecycle,
    Model, Registry, asset_json, plan_define, plan_enroll, plan_issue_asset, plan_lifecycle,
    plan_return_asset,
};
use serde_json::{Map, json};

const AT: &str = "2026-12-16T18:00:00Z";
const ENROLLED_ON: &str = "2026-12-16";

fn acceptance(plan: String) -> Acceptance {
    Acceptance::new("op", None, false, plan, AT)
}

fn game_holding_registry() -> Registry {
    let mut registry = Registry::default();
    registry
        .define_category(
            Category {
                id: "game_holding".to_string(),
                name: "Game holding".to_string(),
                fields: vec![
                    FieldSpec {
                        name: "tracker_key".to_string(),
                        kind: FieldKind::Text,
                        required: true,
                    },
                    FieldSpec {
                        name: "s3_status".to_string(),
                        kind: FieldKind::Text,
                        required: true,
                    },
                    FieldSpec {
                        name: "proof_state".to_string(),
                        kind: FieldKind::Text,
                        required: true,
                    },
                ],
            },
            &acceptance(plan_define("category", "game_holding")),
            AT,
        )
        .expect("define category");
    registry
}

/// One title's full pass: define its model, enroll the holding
/// as an asset, snapshot it, issue it to a lane holder, return
/// it — then prove the event chain verifies and the rendered
/// view carries the register facts.
fn exercise_title(registry: &mut Registry, title_key: &str, holding: &str) {
    registry
        .define_model(
            Model {
                id: title_key.to_string(),
                name: format!("{title_key} holding"),
                category_id: "game_holding".to_string(),
                manufacturer: None,
            },
            &acceptance(plan_define("model", title_key)),
            AT,
        )
        .expect("define model");
    let mut fields = Map::new();
    fields.insert("tracker_key".to_string(), json!(title_key));
    // The register's §3 token for this row: "—" (no
    // determination recorded), per REGISTER-v2.tsv.
    fields.insert("s3_status".to_string(), json!("—"));
    // DISTANCE-v2: every row's proof state is "not proven".
    fields.insert("proof_state".to_string(), json!("not proven"));
    registry
        .enroll_asset(
            Asset {
                key: title_key.to_string(),
                key_kind: KeyKind::AssetTag,
                label: format!("{title_key} holding"),
                model_id: Some(title_key.to_string()),
                status: Lifecycle::Enrolled,
                location: Some(holding.to_string()),
                fields,
                enrolled_on: ENROLLED_ON.to_string(),
                warranty_until: None,
                cert_expires_on: None,
            },
            &acceptance(plan_enroll(title_key)),
            AT,
        )
        .expect("enroll holding");
    registry
        .record_snapshot(
            title_key,
            &acceptance(plan_lifecycle(title_key, "snapshot")),
            AT,
        )
        .expect("snapshot");
    let lane = Holder {
        kind: HolderKind::Person,
        id: "pax-lane".to_string(),
    };
    registry
        .issue_asset(
            title_key,
            lane.clone(),
            Some("2027-01-15"),
            &acceptance(plan_issue_asset(title_key, &lane, Some("2027-01-15"))),
            AT,
        )
        .expect("issue to lane");
    let issued = registry.asset(title_key).expect("asset present");
    assert_eq!(issued.status, Lifecycle::Issued);
    assert_eq!(
        registry.custody_of(title_key).map(|c| c.holder.render()),
        Some("person:pax-lane".to_string())
    );
    registry
        .return_asset(title_key, &acceptance(plan_return_asset(title_key)), AT)
        .expect("return from lane");
    let asset = registry.asset(title_key).expect("asset present");
    assert_eq!(asset.status, Lifecycle::Ready);
    assert!(registry.custody_of(title_key).is_none());
    assert!(
        registry.verify_event_chain(title_key),
        "event chain for {title_key} must verify"
    );
    let view = asset_json(registry, asset);
    assert_eq!(view["fields"]["tracker_key"], json!(title_key));
    assert_eq!(view["fields"]["s3_status"], json!("—"));
    assert_eq!(view["fields"]["proof_state"], json!("not proven"));
    assert_eq!(view["location"], json!(holding));
    assert_eq!(view["model"]["category_id"], json!("game_holding"));
    assert_eq!(view["custody"], json!(null));
}

#[test]
fn ikisaw_holding_fits_the_registry() {
    // Register row: holding /mnt/bulk2/originals/Ikisaw;
    // duplicates "0 (single copy in inputs)".
    let mut registry = game_holding_registry();
    exercise_title(&mut registry, "ikisaw", "/mnt/bulk2/originals/Ikisaw");
}

#[test]
fn modification_app_holding_fits_the_registry() {
    // Register row: tracker state "§3=—; Extraction=not
    // started"; the vanguard title of the RE programme.
    let mut registry = game_holding_registry();
    exercise_title(
        &mut registry,
        "modification-app",
        "/mnt/bulk2/re-homes/modification-app",
    );
}

#[test]
fn project_exhibitionist_holding_fits_the_registry() {
    // Register row: holding /mnt/bulk2/originals/
    // Project_Exhibitionist; extracted trees under
    // /mnt/bulk2/cleanroom-archive-20261214/ (3 copies total).
    let mut registry = game_holding_registry();
    exercise_title(
        &mut registry,
        "project-exhibitionist",
        "/mnt/bulk2/originals/Project_Exhibitionist",
    );
}
